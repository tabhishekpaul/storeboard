// Package view contains templ components. Handlers render full pages for
// normal requests and fragments for htmx requests from the same components.
package view

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
)

// AssetVersion is appended to static URLs for cache busting. The server sets
// it to a hash of the embedded static files at startup.
var AssetVersion = "dev"

// Asset returns the versioned URL of a static file.
func Asset(path string) string { return "/static/" + path + "?v=" + AssetVersion }

// Page carries per-request data every page needs.
type Page struct {
	Title  string
	Nav    string // active top-level tab: overview, apps, admin
	SubNav string // active admin tab: users, roles, policies, audit
	CSRF   string
	Email  string
	Name   string
	Roles  []string
	Flash  string
	Errors map[string]string
	can    func(action, resourceType string) bool
}

// NewPage builds a Page. can may be nil for anonymous pages.
func NewPage(title, nav string, can func(action, resourceType string) bool) Page {
	return Page{Title: title, Nav: nav, can: can, Errors: map[string]string{}}
}

// Can reports whether the current user may perform action on resource type
// (collection-level). Used to hide tabs and buttons; handlers still enforce
// authorization on every request.
func (p Page) Can(action, resourceType string) bool {
	return p.can != nil && p.can(action, resourceType)
}

// AdminTabs lists the admin sections the user may open, in display order.
func (p Page) AdminTabs() []Tab {
	all := []Tab{
		{"users", "Users", "/admin/users", authz.UsersRead, authz.ResUser},
		{"roles", "Roles", "/admin/roles", authz.RolesManage, authz.ResRole},
		{"policies", "Policies", "/admin/policies", authz.PoliciesManage, authz.ResPolicy},
		{"integrations", "Integrations", "/admin/integrations", authz.SettingsManage, authz.ResSettings},
		{"audit", "Audit log", "/admin/audit", authz.AuditRead, authz.ResAudit},
	}
	var out []Tab
	for _, t := range all {
		if p.Can(t.Action, t.Resource) {
			out = append(out, t)
		}
	}
	return out
}

// Tab is a navigation entry guarded by a permission.
type Tab struct {
	Key, Label, Href, Action, Resource string
}

// LoggedIn reports whether a user is signed in.
func (p Page) LoggedIn() bool { return p.Email != "" }

// HXHeaders returns the hx-headers JSON that sends the CSRF token.
func (p Page) HXHeaders() string {
	return jsonx.MustString(map[string]string{"X-CSRF-Token": p.CSRF})
}

// Err returns the validation message for a field, if any.
func (p Page) Err(field string) string { return p.Errors[field] }

// Initials returns up to two initials for the avatar.
func (p Page) Initials() string {
	var out []rune
	for f := range strings.FieldsSeq(p.Name) {
		r := []rune(f)
		out = append(out, unicode.ToUpper(r[0]))
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 && p.Email != "" {
		out = append(out, unicode.ToUpper([]rune(p.Email)[0]))
	}
	return string(out)
}

// HTMXConfig is the htmx-config meta tag content: CSP-safe settings plus
// swapping of 422 validation responses.
const HTMXConfig = `{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,` +
	`"responseHandling":[{"code":"204","swap":false},{"code":"[23]..","swap":true},` +
	`{"code":"422","swap":true},{"code":"[45]..","swap":false,"error":true}]}`

func unix(ts int64) string {
	if ts == 0 {
		return "never"
	}
	return time.Unix(ts, 0).UTC().Format("Jan 2, 2006 · 15:04 UTC")
}

func ago(ts int64, now time.Time) string {
	d := now.Sub(time.Unix(ts, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func id(n int64) string { return strconv.FormatInt(n, 10) }

// compact formats a count like 200.9k / 1.2M.
func compact(n int64) string {
	switch {
	case n >= 1_000_000:
		return trimZero(fmt.Sprintf("%.1f", float64(n)/1e6)) + "M"
	case n >= 10_000:
		return trimZero(fmt.Sprintf("%.1f", float64(n)/1e3)) + "k"
	}
	return strconv.FormatInt(n, 10)
}

func trimZero(s string) string { return strings.TrimSuffix(s, ".0") }

func join(xs []string) string {
	if len(xs) == 0 {
		return "—"
	}
	return strings.Join(xs, ", ")
}

func has(xs []string, x string) bool { return slices.Contains(xs, x) }

// Catalog is exposed for the roles page.
func Catalog() []authz.PermissionInfo { return authz.Catalog }

// ResourceTypes lists resource types for the policy editor.
var ResourceTypes = []string{
	authz.ResApp, authz.ResReport, authz.ResAlert, authz.ResUser,
	authz.ResRole, authz.ResPolicy, authz.ResAudit, authz.ResSettings,
}
