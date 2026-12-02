package server

import (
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
	dv := view.DashboardView{
		Dashboard:    d,
		ShowUsers:    s.can(c, authz.UsersRead, authz.Resource{Type: authz.ResUser}),
		ShowActivity: s.can(c, authz.AuditRead, authz.Resource{Type: authz.ResAudit}),
		Now:          time.Now(),
		ChartJSON:    jsonx.MustString(series),
	}
	return render(c, fiber.StatusOK, view.Dashboard(s.page(c, "Overview", "overview"), dv))
}

// ---------------------------------------------------------------- apps

func (s *Server) visibleApps(c fiber.Ctx) ([]view.AppRow, error) {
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
		rows = append(rows, view.AppRow{AppView: a, CanDelete: s.can(c, authz.AppsDelete, res)})
	}
	return rows, nil
}

func (s *Server) appsList(c fiber.Ctx) error {
	if err := s.authorize(c, authz.AppsRead, authz.Resource{Type: authz.ResApp}); err != nil {
		return err
	}
	rows, err := s.visibleApps(c)
	if err != nil {
		return err
	}
	return render(c, fiber.StatusOK, view.AppsPage(s.page(c, "Apps", "apps"), rows, view.AppForm{}))
}

func (s *Server) appsCreate(c fiber.Ctx) error {
	f := view.AppForm{
		Platform: c.FormValue("platform"), StoreID: c.FormValue("store_id"),
		Name: c.FormValue("name"), Attrs: c.FormValue("attributes"),
	}
	p := s.page(c, "Apps", "apps")
	attrs, err := service.ParseAttributes("attributes", f.Attrs)
	if err == nil {
		// Authorize against the app as it would exist, so policies can
		// restrict which attributes (e.g. team) a user may create apps for.
		res := service.AppView{Attrs: attrs}
		res.Platform = f.Platform
		if err = s.authorize(c, authz.AppsCreate, res.Resource()); err != nil {
			return err
		}
		_, err = s.svc.CreateApp(c.Context(), s.actor(c), service.AppInput{
			Platform: f.Platform, StoreID: f.StoreID, Name: f.Name, Attrs: attrs,
		})
	}
	if err != nil {
		if !formError(&p, err) {
			return err
		}
		rows, lerr := s.visibleApps(c)
		if lerr != nil {
			return lerr
		}
		return render(c, fiber.StatusUnprocessableEntity, view.AppsPage(p, rows, f))
	}
	s.setFlash(c, "Now tracking "+strings.TrimSpace(f.Name)+".")
	return redirect(c, "/apps")
}

func (s *Server) appsDelete(c fiber.Ctx) error {
	app, err := s.svc.GetApp(c.Context(), paramID(c))
	if err != nil {
		return err
	}
	if err := s.authorize(c, authz.AppsDelete, app.Resource()); err != nil {
		return err
	}
	if err := s.svc.DeleteApp(c.Context(), s.actor(c), app.ID); err != nil {
		return err
	}
	if c.Get("HX-Request") == "true" {
		return c.SendString("") // htmx removes the row
	}
	s.setFlash(c, "Stopped tracking "+app.Name+".")
	return redirect(c, "/apps")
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
	Name       string         `json:"name"`
	Attributes map[string]any `json:"attributes,omitzero"`
	CreatedAt  time.Time      `json:"created_at"`
}

func (s *Server) apiApps(c fiber.Ctx) error {
	if err := s.authorize(c, authz.AppsRead, authz.Resource{Type: authz.ResApp}); err != nil {
		return err
	}
	rows, err := s.visibleApps(c)
	if err != nil {
		return err
	}
	out := make([]appResponse, len(rows))
	for i, r := range rows {
		out[i] = appResponse{
			ID: r.ID, Platform: r.Platform, StoreID: r.StoreID, Name: r.Name,
			Attributes: r.Attrs, CreatedAt: time.Unix(r.CreatedAt, 0).UTC(),
		}
	}
	return c.JSON(map[string]any{"apps": out})
}
