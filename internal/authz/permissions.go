package authz

import (
	"fmt"
	"slices"
	"strings"
)

// Permission catalog. Actions are "<namespace>:<verb>". Roles grant
// permissions (RBAC); policies refine them per request (ABAC).
//
// Patterns: an exact action ("apps:read"), a namespace wildcard ("apps:*"),
// or the global wildcard "*" (admin).
const (
	AppsRead   = "apps:read"
	AppsCreate = "apps:create"
	AppsUpdate = "apps:update"
	AppsDelete = "apps:delete"

	ReportsRead   = "reports:read"
	ReportsExport = "reports:export"

	AlertsRead   = "alerts:read"
	AlertsManage = "alerts:manage"

	UsersRead   = "users:read"
	UsersManage = "users:manage"

	RolesManage    = "roles:manage"
	PoliciesManage = "policies:manage"
	AuditRead      = "audit:read"
	SettingsManage = "settings:manage"

	All = "*"
)

// Resource types used in requests and policies.
const (
	ResApp      = "app"
	ResReport   = "report"
	ResAlert    = "alert"
	ResUser     = "user"
	ResRole     = "role"
	ResPolicy   = "policy"
	ResAudit    = "audit"
	ResSettings = "settings"
)

// PermissionInfo describes a permission for the admin UI.
type PermissionInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Catalog lists every concrete permission, grouped by namespace order.
var Catalog = []PermissionInfo{
	{AppsRead, "View tracked apps and their data"},
	{AppsCreate, "Add apps to track"},
	{AppsUpdate, "Edit apps and their attributes"},
	{AppsDelete, "Stop tracking and delete apps"},
	{ReportsRead, "View reports and charts"},
	{ReportsExport, "Export data (CSV/JSON)"},
	{AlertsRead, "View alert rules and history"},
	{AlertsManage, "Create and edit alert rules"},
	{UsersRead, "View users"},
	{UsersManage, "Create, edit, disable users and assign roles"},
	{RolesManage, "Create and edit roles"},
	{PoliciesManage, "Create and edit ABAC policies"},
	{AuditRead, "View the audit log"},
	{SettingsManage, "Change instance settings and credentials"},
}

func namespaces() []string {
	var ns []string
	for _, p := range Catalog {
		n, _, _ := strings.Cut(p.Name, ":")
		if !slices.Contains(ns, n) {
			ns = append(ns, n)
		}
	}
	return ns
}

// ValidatePermission reports whether p is a known permission or pattern.
func ValidatePermission(p string) error {
	if p == All {
		return nil
	}
	ns, verb, ok := strings.Cut(p, ":")
	if !ok || ns == "" || verb == "" {
		return fmt.Errorf("permission %q: want \"namespace:verb\"", p)
	}
	if !slices.Contains(namespaces(), ns) {
		return fmt.Errorf("permission %q: unknown namespace %q", p, ns)
	}
	if verb == "*" {
		return nil
	}
	if !slices.ContainsFunc(Catalog, func(i PermissionInfo) bool { return i.Name == p }) {
		return fmt.Errorf("permission %q: unknown permission", p)
	}
	return nil
}

// MatchAction reports whether the pattern grants action.
func MatchAction(pattern, action string) bool {
	if pattern == All || pattern == action {
		return true
	}
	ns, verb, ok := strings.Cut(pattern, ":")
	if !ok || verb != "*" {
		return false
	}
	ans, _, _ := strings.Cut(action, ":")
	return ns == ans
}
