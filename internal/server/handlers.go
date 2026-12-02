package server

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/service"
	"github.com/tabhishekpaul/storeboard/internal/view"
)

// ---------------------------------------------------------------- setup & auth

func (s *Server) setupForm(c fiber.Ctx) error {
	if s.setupDone.Load() {
		return redirect(c, "/login")
	}
	return render(c, fiber.StatusOK, view.SetupPage(s.page(c, "Set up", ""), "", ""))
}

func (s *Server) setupSubmit(c fiber.Ctx) error {
	in := service.UserInput{Email: c.FormValue("email"), Name: c.FormValue("name"), Password: c.FormValue("password")}
	if _, err := s.svc.CreateFirstAdmin(c.Context(), in); err != nil {
		if errors.Is(err, service.ErrSetupDone) {
			s.setupDone.Store(true)
			return redirect(c, "/login")
		}
		p := s.page(c, "Set up", "")
		if !formError(&p, err) {
			return err
		}
		return render(c, fiber.StatusUnprocessableEntity, view.SetupPage(p, in.Email, in.Name))
	}
	s.setupDone.Store(true)
	tok, err := s.svc.Login(c.Context(), in.Email, in.Password, c.IP(), c.Get(fiber.HeaderUserAgent))
	if err != nil {
		return err
	}
	s.setSessionCookie(c, tok)
	s.setFlash(c, "Welcome to Storeboard. You're the first admin.")
	return redirect(c, "/")
}

func (s *Server) loginForm(c fiber.Ctx) error {
	if authOf(c) != nil {
		return redirect(c, "/")
	}
	return render(c, fiber.StatusOK, view.LoginPage(s.page(c, "Sign in", ""), "", ""))
}

func (s *Server) loginSubmit(c fiber.Ctx) error {
	email := c.FormValue("email")
	tok, err := s.svc.Login(c.Context(), email, c.FormValue("password"), c.IP(), c.Get(fiber.HeaderUserAgent))
	if errors.Is(err, service.ErrInvalidCredentials) {
		return render(c, fiber.StatusUnauthorized, view.LoginPage(s.page(c, "Sign in", ""), email, "Wrong email or password."))
	}
	if err != nil {
		return err
	}
	s.setSessionCookie(c, tok)
	return redirect(c, "/")
}

func (s *Server) logout(c fiber.Ctx) error {
	if err := s.svc.Logout(c.Context(), s.actor(c), c.Cookies(sessionCookie)); err != nil {
		s.log.Warn("logout", "err", err)
	}
	s.clearSessionCookie(c)
	return redirect(c, "/login")
}

// ---------------------------------------------------------------- dashboard

type chartSeries struct {
	X []int64 `json:"x"`
	Y []int64 `json:"y"`
}

func (s *Server) dashboard(c fiber.Ctx) error {
	d, err := s.svc.LoadDashboard(c.Context())
	if err != nil {
		return err
	}
	series := chartSeries{X: make([]int64, len(d.Daily)), Y: make([]int64, len(d.Daily))}
	for i, p := range d.Daily {
		series.X[i], series.Y[i] = p.Day.Unix(), p.N
	}
	rows, err := s.appRows(c)
	if err != nil {
		return err
	}
	var checked []service.AppView
	total := 0
	for _, r := range rows {
		if r.ListingScore.Valid && r.Hidden == 0 && !r.Removed() {
			checked = append(checked, r.AppView)
			total += int(r.ListingScore.Int64)
		}
	}
	slices.SortStableFunc(checked, func(a, b service.AppView) int { return cmp.Compare(a.ListingScore.Int64, b.ListingScore.Int64) })
	dv := view.DashboardView{
		Dashboard:    d,
		ShowUsers:    s.can(c, authz.UsersRead, authz.Resource{Type: authz.ResUser}),
		ShowActivity: s.can(c, authz.AuditRead, authz.Resource{Type: authz.ResAudit}),
		Now:          time.Now(),
		ChartJSON:    jsonx.MustString(series),
	}
	if len(checked) > 0 {
		dv.ListingChecked = len(checked)
		dv.ListingAvg = total / len(checked)
		dv.Lowest = checked[:min(3, len(checked))]
	}
	return render(c, fiber.StatusOK, view.Dashboard(s.page(c, "Overview", "overview"), dv))
}

// ---------------------------------------------------------------- apps

func (s *Server) appRows(c fiber.Ctx) ([]view.AppRow, error) {
	apps, err := s.svc.ListApps(c.Context())
	if err != nil {
		return nil, err
	}
	rows := make([]view.AppRow, 0, len(apps))
	for _, a := range apps {
		res := a.Resource()
		if !s.can(c, authz.AppsRead, res) {
			continue // ABAC: hide apps the user may not see
		}
		canEdit := s.can(c, authz.AppsUpdate, res)
		if a.Hidden == 1 && !canEdit {
			continue // hidden apps are only visible to editors
		}
		rows = append(rows, view.AppRow{AppView: a, CanEdit: canEdit})
	}
	return rows, nil
}

func (s *Server) appsList(c fiber.Ctx) error {
	if err := s.authorize(c, authz.AppsRead, authz.Resource{Type: authz.ResApp}); err != nil {
		return err
	}
	rows, err := s.appRows(c)
	if err != nil {
		return err
	}
	conns, err := s.svc.Connections(c.Context())
	if err != nil {
		return err
	}
	d := view.AppsData{
		Apps: rows, Conns: conns, Now: time.Now(),
		CanSync: s.can(c, authz.SettingsManage, authz.Resource{Type: authz.ResSettings}),
	}
	for _, cn := range conns {
		if cn.Connected {
			d.Connected++
		}
	}
	return render(c, fiber.StatusOK, view.AppsPage(s.page(c, "Apps", "apps"), d))
}

// editableApp loads an app and checks apps:update on it.
func (s *Server) editableApp(c fiber.Ctx) (view.AppRow, error) {
	app, err := s.svc.GetApp(c.Context(), paramID(c))
	if err != nil {
		return view.AppRow{}, err
	}
	if err := s.authorize(c, authz.AppsUpdate, app.Resource()); err != nil {
		return view.AppRow{}, err
	}
	return view.AppRow{AppView: app, CanEdit: true}, nil
}

func (s *Server) appRow(c fiber.Ctx) error {
	row, err := s.editableApp(c)
	if err != nil {
		return err
	}
	return render(c, fiber.StatusOK, view.AppRowView(row))
}

func (s *Server) appEdit(c fiber.Ctx) error {
	row, err := s.editableApp(c)
	if err != nil {
		return err
	}
	attrs := row.AttrsJSON()
	if attrs == "{}" {
		attrs = ""
	}
	return render(c, fiber.StatusOK, view.AppEditRow(row, attrs, ""))
}

func (s *Server) appAttributes(c fiber.Ctx) error {
	row, err := s.editableApp(c)
	if err != nil {
		return err
	}
	raw := c.FormValue("attributes")
	attrs, err := service.ParseAttributes("attributes", raw)
	if err == nil {
		// Re-authorize against the new attributes: a policy may forbid
		// moving an app to another team.
		next := row.AppView
		next.Attrs = attrs
		if err = s.authorize(c, authz.AppsUpdate, next.Resource()); err != nil {
			return err
		}
		err = s.svc.UpdateAppAttributes(c.Context(), s.actor(c), row.ID, attrs)
	}
	if err != nil {
		msg := userMessage(err)
		if msg == "" {
			return err
		}
		return render(c, fiber.StatusOK, view.AppEditRow(row, raw, msg))
	}
	return s.appRow(c)
}

func (s *Server) appHide(c fiber.Ctx) error { return s.setAppHidden(c, true) }
func (s *Server) appShow(c fiber.Ctx) error { return s.setAppHidden(c, false) }

func (s *Server) setAppHidden(c fiber.Ctx, hidden bool) error {
	row, err := s.editableApp(c)
	if err != nil {
		return err
	}
	if err := s.svc.SetAppHidden(c.Context(), s.actor(c), row.ID, hidden); err != nil {
		return err
	}
	if c.Get("HX-Request") != "true" {
		return redirect(c, "/apps")
	}
	return s.appRow(c)
}

func (s *Server) appDetail(c fiber.Ctx) error {
	app, err := s.svc.GetApp(c.Context(), paramID(c))
	if err != nil {
		return err
	}
	res := app.Resource()
	if err := s.authorize(c, authz.AppsRead, res); err != nil {
		return err
	}
	canEdit := s.can(c, authz.AppsUpdate, res)
	if app.Hidden == 1 && !canEdit {
		return fiber.ErrNotFound
	}
	v, err := s.svc.Listing(c.Context(), app.ID)
	if err != nil {
		return err
	}
	d := view.ListingPageData{ListingView: v, Selected: v.Locale(c.Query("locale")), CanSync: canEdit}
	return render(c, fiber.StatusOK, view.ListingPage(s.page(c, app.Name, "apps"), d, time.Now()))
}

func (s *Server) listingSync(c fiber.Ctx) error {
	row, err := s.editableApp(c)
	if err != nil {
		return err
	}
	back := "/apps/" + strconv.FormatInt(row.ID, 10)
	v, err := s.svc.SyncListing(c.Context(), s.actor(c), row.ID)
	if err != nil {
		msg := userMessage(err)
		if msg == "" {
			return err
		}
		s.setFlash(c, msg)
		return redirect(c, back)
	}
	s.setFlash(c, "Listing synced: "+strconv.Itoa(len(v.Listings))+" locale(s), score "+strconv.Itoa(v.Score)+".")
	return redirect(c, back)
}

// runBackground starts work that must not block a request. Tests replace
// it to run synchronously.
var runBackground = func(f func()) { go f() }

// syncListingsInBackground re-checks every listing without blocking the
// request; results land on each app and in the audit log.
func (s *Server) syncListingsInBackground(a service.Actor) {
	runBackground(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		n, err := s.svc.SyncAllListings(ctx, a)
		if err != nil {
			s.log.Warn("listing sync", "synced", n, "err", err)
			return
		}
		s.log.Info("listing sync", "synced", n)
	})
}

func (s *Server) appsSync(c fiber.Ctx) error {
	if err := s.authorize(c, authz.SettingsManage, authz.Resource{Type: authz.ResSettings}); err != nil {
		return err
	}
	results, err := s.svc.SyncAll(c.Context(), s.actor(c))
	var parts []string
	for _, r := range results {
		parts = append(parts, r.Summary())
	}
	if err != nil {
		parts = append(parts, err.Error())
	}
	if len(results) > 0 {
		s.syncListingsInBackground(s.actor(c))
		parts = append(parts, "Listings are being checked in the background.")
	}
	if len(parts) == 0 {
		parts = append(parts, "No stores are connected.")
	}
	s.setFlash(c, strings.Join(parts, " "))
	return redirect(c, "/apps")
}

// ---------------------------------------------------------------- admin: integrations

func (s *Server) renderIntegrations(c fiber.Ctx, p view.Page, status int, f view.IntegrationForm) error {
	conns, err := s.svc.Connections(c.Context())
	if err != nil {
		return err
	}
	return render(c, status, view.IntegrationsPage(p, conns, f, time.Now()))
}

func (s *Server) integrations(c fiber.Ctx) error {
	if err := s.authorize(c, authz.SettingsManage, authz.Resource{Type: authz.ResSettings}); err != nil {
		return err
	}
	return s.renderIntegrations(c, s.adminPage(c, "Integrations", "integrations"), fiber.StatusOK, view.IntegrationForm{})
}

func (s *Server) integrationConnect(c fiber.Ctx) error {
	if err := s.authorize(c, authz.SettingsManage, authz.Resource{Type: authz.ResSettings}); err != nil {
		return err
	}
	prov := c.Params("provider")
	f := view.IntegrationForm{IssuerID: c.FormValue("issuer_id"), KeyID: c.FormValue("key_id")}
	var (
		res service.SyncResult
		err error
	)
	switch prov {
	case service.ProviderAppStore:
		res, err = s.svc.ConnectAppStore(c.Context(), s.actor(c), f.IssuerID, f.KeyID, c.FormValue("private_key"))
	case service.ProviderGooglePlay:
		res, err = s.svc.ConnectGooglePlay(c.Context(), s.actor(c), c.FormValue("service_account"))
	default:
		return fiber.ErrNotFound
	}
	var ve *service.ValidationError
	if errors.As(err, &ve) {
		p := s.adminPage(c, "Integrations", "integrations")
		p.Errors[ve.Field] = ve.Msg
		return s.renderIntegrations(c, p, fiber.StatusUnprocessableEntity, f)
	}
	var se *service.SyncError
	switch {
	case errors.As(err, &se):
		// Credentials are saved; the card shows the error.
		s.setFlash(c, "Saved, but the first sync failed. See the details below.")
	case err != nil:
		return err
	default:
		s.syncListingsInBackground(s.actor(c))
		s.setFlash(c, "Connected. "+res.Summary()+" Listings are being checked in the background.")
	}
	return redirect(c, "/admin/integrations")
}

func (s *Server) integrationSync(c fiber.Ctx) error {
	if err := s.authorize(c, authz.SettingsManage, authz.Resource{Type: authz.ResSettings}); err != nil {
		return err
	}
	res, err := s.svc.SyncProvider(c.Context(), s.actor(c), c.Params("provider"))
	if err != nil {
		msg := userMessage(err)
		if msg == "" {
			return err
		}
		s.setFlash(c, msg)
	} else {
		s.syncListingsInBackground(s.actor(c))
		s.setFlash(c, res.Summary()+" Listings are being checked in the background.")
	}
	return redirect(c, "/admin/integrations")
}

func (s *Server) integrationDisconnect(c fiber.Ctx) error {
	if err := s.authorize(c, authz.SettingsManage, authz.Resource{Type: authz.ResSettings}); err != nil {
		return err
	}
	prov := c.Params("provider")
	err := s.svc.Disconnect(c.Context(), s.actor(c), prov)
	return s.flashResult(c, err, service.ProviderLabel(prov)+" disconnected. Its apps are kept.", "/admin/integrations")
}

// ---------------------------------------------------------------- admin: users

func (s *Server) adminIndex(c fiber.Ctx) error {
	tabs := s.page(c, "", "").AdminTabs()
	if len(tabs) == 0 {
		return fiber.NewError(fiber.StatusForbidden, "You don't have access to this.")
	}
	return redirect(c, tabs[0].Href)
}

func (s *Server) adminPage(c fiber.Ctx, title, sub string) view.Page {
	p := s.page(c, title, "admin")
	p.SubNav = sub
	return p
}

func (s *Server) renderUsers(c fiber.Ctx, p view.Page, status int, f view.UserForm) error {
	users, err := s.svc.ListUsers(c.Context())
	if err != nil {
		return err
	}
	roles, err := s.svc.ListRoles(c.Context())
	if err != nil {
		return err
	}
	canManage := s.can(c, authz.UsersManage, authz.Resource{Type: authz.ResUser})
	return render(c, status, view.UsersPage(p, users, roles, canManage, f))
}

func (s *Server) usersList(c fiber.Ctx) error {
	if err := s.authorize(c, authz.UsersRead, authz.Resource{Type: authz.ResUser}); err != nil {
		return err
	}
	return s.renderUsers(c, s.adminPage(c, "Users", "users"), fiber.StatusOK, view.UserForm{Roles: []string{"viewer"}})
}

func userForm(c fiber.Ctx) view.UserForm {
	return view.UserForm{
		Email: c.FormValue("email"), Name: c.FormValue("name"),
		Attrs: c.FormValue("attributes"), Roles: formValues(c, "roles"),
	}
}

func (s *Server) usersCreate(c fiber.Ctx) error {
	if err := s.authorize(c, authz.UsersManage, authz.Resource{Type: authz.ResUser}); err != nil {
		return err
	}
	f := userForm(c)
	attrs, err := service.ParseAttributes("attributes", f.Attrs)
	if err == nil {
		_, err = s.svc.CreateUser(c.Context(), s.actor(c), service.UserInput{
			Email: f.Email, Name: f.Name, Password: c.FormValue("password"), Roles: f.Roles, Attrs: attrs,
		})
	}
	if err != nil {
		p := s.adminPage(c, "Users", "users")
		if !formError(&p, err) {
			return err
		}
		return s.renderUsers(c, p, fiber.StatusUnprocessableEntity, f)
	}
	s.setFlash(c, "Created "+strings.TrimSpace(f.Email)+".")
	return redirect(c, "/admin/users")
}

func (s *Server) userResource(id int64) authz.Resource {
	return authz.Resource{Type: authz.ResUser, ID: strconv.FormatInt(id, 10)}
}

func (s *Server) renderUserEdit(c fiber.Ctx, p view.Page, status int, id int64, f *view.UserForm) error {
	u, err := s.svc.GetUser(c.Context(), id)
	if err != nil {
		return err
	}
	roles, err := s.svc.ListRoles(c.Context())
	if err != nil {
		return err
	}
	if f == nil {
		f = &view.UserForm{Name: u.Name, Roles: u.Roles, Attrs: u.AttrsJSON()}
		if f.Attrs == "{}" {
			f.Attrs = ""
		}
	}
	return render(c, status, view.UserEditPage(p, u, roles, *f, authOf(c).User.ID == id))
}

func (s *Server) userEdit(c fiber.Ctx) error {
	id := paramID(c)
	if err := s.authorize(c, authz.UsersManage, s.userResource(id)); err != nil {
		return err
	}
	return s.renderUserEdit(c, s.adminPage(c, "Edit user", "users"), fiber.StatusOK, id, nil)
}

func (s *Server) userUpdate(c fiber.Ctx) error {
	id := paramID(c)
	if err := s.authorize(c, authz.UsersManage, s.userResource(id)); err != nil {
		return err
	}
	f := userForm(c)
	attrs, err := service.ParseAttributes("attributes", f.Attrs)
	if err == nil {
		err = s.svc.UpdateUser(c.Context(), s.actor(c), id, service.UserInput{Name: f.Name, Roles: f.Roles, Attrs: attrs})
	}
	if err != nil {
		p := s.adminPage(c, "Edit user", "users")
		if !formError(&p, err) {
			return err
		}
		return s.renderUserEdit(c, p, fiber.StatusUnprocessableEntity, id, &f)
	}
	s.setFlash(c, "Saved.")
	return redirect(c, "/admin/users/"+strconv.FormatInt(id, 10))
}

func (s *Server) userPassword(c fiber.Ctx) error {
	id := paramID(c)
	if err := s.authorize(c, authz.UsersManage, s.userResource(id)); err != nil {
		return err
	}
	if err := s.svc.SetPassword(c.Context(), s.actor(c), id, c.FormValue("password")); err != nil {
		p := s.adminPage(c, "Edit user", "users")
		if !formError(&p, err) {
			return err
		}
		return s.renderUserEdit(c, p, fiber.StatusUnprocessableEntity, id, nil)
	}
	if authOf(c).User.ID == id {
		s.clearSessionCookie(c)
		return redirect(c, "/login")
	}
	s.setFlash(c, "Password changed. The user was signed out everywhere.")
	return redirect(c, "/admin/users/"+strconv.FormatInt(id, 10))
}

func (s *Server) userDisable(c fiber.Ctx) error { return s.setDisabled(c, true) }
func (s *Server) userEnable(c fiber.Ctx) error  { return s.setDisabled(c, false) }

func (s *Server) setDisabled(c fiber.Ctx, disabled bool) error {
	id := paramID(c)
	if err := s.authorize(c, authz.UsersManage, s.userResource(id)); err != nil {
		return err
	}
	back := "/admin/users/" + strconv.FormatInt(id, 10)
	if err := s.svc.SetUserDisabled(c.Context(), s.actor(c), id, disabled); err != nil {
		msg := userMessage(err)
		if msg == "" {
			return err
		}
		s.setFlash(c, msg)
		return redirect(c, back)
	}
	if disabled && authOf(c).User.ID == id {
		s.clearSessionCookie(c)
		return redirect(c, "/login")
	}
	s.setFlash(c, map[bool]string{true: "User disabled and signed out.", false: "User enabled."}[disabled])
	return redirect(c, back)
}

// ---------------------------------------------------------------- admin: roles

func (s *Server) rolesList(c fiber.Ctx) error {
	if err := s.authorize(c, authz.RolesManage, authz.Resource{Type: authz.ResRole}); err != nil {
		return err
	}
	return s.renderRoles(c, s.adminPage(c, "Roles", "roles"), fiber.StatusOK)
}

func (s *Server) renderRoles(c fiber.Ctx, p view.Page, status int) error {
	roles, err := s.svc.ListRoles(c.Context())
	if err != nil {
		return err
	}
	return render(c, status, view.RolesPage(p, roles))
}

func (s *Server) rolesCreate(c fiber.Ctx) error {
	if err := s.authorize(c, authz.RolesManage, authz.Resource{Type: authz.ResRole}); err != nil {
		return err
	}
	_, err := s.svc.CreateRole(c.Context(), s.actor(c), c.FormValue("name"), c.FormValue("description"), formValues(c, "permissions"))
	if err != nil {
		p := s.adminPage(c, "Roles", "roles")
		if !formError(&p, err) {
			return err
		}
		if msg := p.Errors["form"]; msg != "" {
			p.Errors["name"] = msg
		}
		return s.renderRoles(c, p, fiber.StatusUnprocessableEntity)
	}
	s.setFlash(c, "Role created.")
	return redirect(c, "/admin/roles")
}

func (s *Server) roleUpdate(c fiber.Ctx) error {
	id := paramID(c)
	if err := s.authorize(c, authz.RolesManage, authz.Resource{Type: authz.ResRole, ID: strconv.FormatInt(id, 10)}); err != nil {
		return err
	}
	err := s.svc.UpdateRole(c.Context(), s.actor(c), id, c.FormValue("description"), formValues(c, "permissions"))
	return s.flashResult(c, err, "Role saved.", "/admin/roles")
}

func (s *Server) roleDelete(c fiber.Ctx) error {
	id := paramID(c)
	if err := s.authorize(c, authz.RolesManage, authz.Resource{Type: authz.ResRole, ID: strconv.FormatInt(id, 10)}); err != nil {
		return err
	}
	return s.flashResult(c, s.svc.DeleteRole(c.Context(), s.actor(c), id), "Role deleted.", "/admin/roles")
}

// flashResult redirects with a success flash, or with the error as a flash
// when it is user-correctable.
func (s *Server) flashResult(c fiber.Ctx, err error, ok, back string) error {
	if err != nil {
		msg := userMessage(err)
		if msg == "" {
			return err
		}
		s.setFlash(c, msg)
		return redirect(c, back)
	}
	s.setFlash(c, ok)
	return redirect(c, back)
}

// ---------------------------------------------------------------- admin: policies

func (s *Server) renderPolicies(c fiber.Ctx, p view.Page, status int, f view.PolicyForm) error {
	pols, err := s.svc.ListPolicies(c.Context())
	if err != nil {
		return err
	}
	users, err := s.svc.ListUsers(c.Context())
	if err != nil {
		return err
	}
	return render(c, status, view.PoliciesPage(p, pols, users, f))
}

func (s *Server) policiesList(c fiber.Ctx) error {
	if err := s.authorize(c, authz.PoliciesManage, authz.Resource{Type: authz.ResPolicy}); err != nil {
		return err
	}
	return s.renderPolicies(c, s.adminPage(c, "Policies", "policies"), fiber.StatusOK, view.PolicyForm{Resources: []string{authz.ResApp}})
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" && !slices.Contains(out, part) {
			out = append(out, part)
		}
	}
	return out
}

func (s *Server) policiesCreate(c fiber.Ctx) error {
	if err := s.authorize(c, authz.PoliciesManage, authz.Resource{Type: authz.ResPolicy}); err != nil {
		return err
	}
	f := view.PolicyForm{
		Name: c.FormValue("name"), Description: c.FormValue("description"), Effect: c.FormValue("effect"),
		Condition: c.FormValue("condition"), Priority: c.FormValue("priority"),
		Actions: splitList(c.FormValue("actions")), Resources: formValues(c, "resources"),
	}
	prio, _ := strconv.ParseInt(strings.TrimSpace(f.Priority), 10, 64)
	_, err := s.svc.CreatePolicy(c.Context(), s.actor(c), service.PolicyInput{
		Name: f.Name, Description: f.Description, Effect: f.Effect, Actions: f.Actions,
		Resources: f.Resources, Condition: f.Condition, Priority: prio,
	})
	if err != nil {
		p := s.adminPage(c, "Policies", "policies")
		if !formError(&p, err) {
			return err
		}
		return s.renderPolicies(c, p, fiber.StatusUnprocessableEntity, f)
	}
	s.setFlash(c, "Policy created and active.")
	return redirect(c, "/admin/policies")
}

func (s *Server) policyToggle(c fiber.Ctx) error {
	if err := s.authorize(c, authz.PoliciesManage, authz.Resource{Type: authz.ResPolicy}); err != nil {
		return err
	}
	id := paramID(c)
	pols, err := s.svc.ListPolicies(c.Context())
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(pols, func(p service.PolicyView) bool { return p.ID == id })
	if idx < 0 {
		return service.ErrNotFound
	}
	enable := pols[idx].Enabled == 0
	err = s.svc.SetPolicyEnabled(c.Context(), s.actor(c), id, enable)
	return s.flashResult(c, err, map[bool]string{true: "Policy enabled.", false: "Policy disabled."}[enable], "/admin/policies")
}

func (s *Server) policyDelete(c fiber.Ctx) error {
	if err := s.authorize(c, authz.PoliciesManage, authz.Resource{Type: authz.ResPolicy}); err != nil {
		return err
	}
	return s.flashResult(c, s.svc.DeletePolicy(c.Context(), s.actor(c), paramID(c)), "Policy deleted.", "/admin/policies")
}

func (s *Server) policiesSimulate(c fiber.Ctx) error {
	if err := s.authorize(c, authz.PoliciesManage, authz.Resource{Type: authz.ResPolicy}); err != nil {
		return err
	}
	uid, _ := strconv.ParseInt(c.FormValue("user_id"), 10, 64)
	attrs, err := service.ParseAttributes("attributes", c.FormValue("attributes"))
	var d authz.Decision
	if err == nil {
		d, err = s.svc.Simulate(c.Context(), service.SimulateInput{
			UserID: uid, Action: c.FormValue("action"), ResourceType: c.FormValue("resource_type"),
			ResourceAttrs: attrs, IP: strings.TrimSpace(c.FormValue("ip")),
		})
	}
	if err != nil {
		msg := userMessage(err)
		if msg == "" {
			return err
		}
		return render(c, fiber.StatusOK, view.SimResult(d, msg))
	}
	return render(c, fiber.StatusOK, view.SimResult(d, ""))
}

// ---------------------------------------------------------------- admin: audit

const auditPage = 50

func (s *Server) auditList(c fiber.Ctx) error {
	if err := s.authorize(c, authz.AuditRead, authz.Resource{Type: authz.ResAudit}); err != nil {
		return err
	}
	offset, _ := strconv.ParseInt(c.Query("offset"), 10, 64)
	offset = max(offset, 0)
	entries, err := s.svc.ListAudit(c.Context(), auditPage+1, offset)
	if err != nil {
		return err
	}
	var next int64
	if len(entries) > auditPage {
		entries, next = entries[:auditPage], offset+auditPage
	}
	return render(c, fiber.StatusOK, view.AuditPage(s.adminPage(c, "Audit log", "audit"), entries, next))
}

// ---------------------------------------------------------------- JSON API

type meResponse struct {
	ID          int64          `json:"id"`
	Email       string         `json:"email"`
	Name        string         `json:"name"`
	Roles       []string       `json:"roles"`
	Permissions []string       `json:"permissions"`
	Attributes  map[string]any `json:"attributes,omitzero"`
	LastLogin   time.Time      `json:"last_login,omitzero"`
}

func (s *Server) apiMe(c fiber.Ctx) error {
	a := authOf(c)
	r := meResponse{
		ID: a.User.ID, Email: a.User.Email, Name: a.User.Name,
		Roles: a.Subject.Roles, Permissions: a.Subject.Permissions, Attributes: a.Subject.Attrs,
	}
	if a.User.LastLoginAt.Valid {
		r.LastLogin = time.Unix(a.User.LastLoginAt.Int64, 0).UTC()
	}
	return c.JSON(r)
}

type appResponse struct {
	ID         int64          `json:"id"`
	Platform   string         `json:"platform"`
	StoreID    string         `json:"store_id"`
	BundleID   string         `json:"bundle_id,omitzero"`
	Name       string         `json:"name"`
	Source     string         `json:"source"`
	Hidden     bool           `json:"hidden"`
	InStore    bool           `json:"in_store"`
	Attributes map[string]any `json:"attributes,omitzero"`
	CreatedAt  time.Time      `json:"created_at"`
	SyncedAt   time.Time      `json:"synced_at,omitzero"`
}

func (s *Server) apiApps(c fiber.Ctx) error {
	if err := s.authorize(c, authz.AppsRead, authz.Resource{Type: authz.ResApp}); err != nil {
		return err
	}
	rows, err := s.appRows(c)
	if err != nil {
		return err
	}
	out := make([]appResponse, len(rows))
	for i, r := range rows {
		out[i] = appResponse{
			ID: r.ID, Platform: r.Platform, StoreID: r.StoreID, BundleID: r.BundleID, Name: r.Name,
			Source: r.Source, Hidden: r.Hidden == 1, InStore: !r.Removed(),
			Attributes: r.Attrs, CreatedAt: time.Unix(r.CreatedAt, 0).UTC(),
		}
		if r.SyncedAt.Valid {
			out[i].SyncedAt = time.Unix(r.SyncedAt.Int64, 0).UTC()
		}
	}
	return c.JSON(map[string]any{"apps": out})
}
