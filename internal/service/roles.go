package service

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// RoleView is a role with its permissions and member count.
type RoleView struct {
	store.Role
	Permissions []string
	Members     int64
}

// Editable reports whether the role's permissions may be changed.
// The built-in admin role is fixed so "*" always exists somewhere.
func (r RoleView) Editable() bool { return !(r.Builtin == 1 && r.Name == "admin") }

var roleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)

func normalizePerms(perms []string) ([]string, error) {
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := authz.ValidatePermission(p); err != nil {
			return nil, invalid("permissions", "%v", err)
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// ListRoles returns all roles with permissions and member counts.
func (s *Service) ListRoles(ctx context.Context) ([]RoleView, error) {
	roles, err := s.DB.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	perms, err := s.DB.ListAllRolePermissions(ctx)
	if err != nil {
		return nil, err
	}
	byRole := map[int64][]string{}
	for _, p := range perms {
		byRole[p.RoleID] = append(byRole[p.RoleID], p.Permission)
	}
	out := make([]RoleView, 0, len(roles))
	for _, r := range roles {
		n, err := s.DB.CountRoleMembers(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, RoleView{Role: r, Permissions: byRole[r.ID], Members: n})
	}
	return out, nil
}

// CreateRole creates a custom role.
func (s *Service) CreateRole(ctx context.Context, a Actor, name, desc string, perms []string) (store.Role, error) {
	name = strings.TrimSpace(strings.ToLower(name))
	if !roleNameRe.MatchString(name) {
		return store.Role{}, invalid("name", "must match %s", roleNameRe)
	}
	perms, err := normalizePerms(perms)
	if err != nil {
		return store.Role{}, err
	}
	if !a.covers(perms) {
		return store.Role{}, ErrEscalation
	}
	var r store.Role
	err = s.DB.InTx(ctx, func(q *store.Queries) error {
		if _, err := q.GetRoleByName(ctx, name); err == nil {
			return invalid("name", "role %q already exists", name)
		}
		r, err = q.CreateRole(ctx, store.CreateRoleParams{Name: name, Description: strings.TrimSpace(desc), CreatedAt: s.now()})
		if err != nil {
			return err
		}
		for _, p := range perms {
			if err := q.AddRolePermission(ctx, store.AddRolePermissionParams{RoleID: r.ID, Permission: p}); err != nil {
				return err
			}
		}
		return s.audit(ctx, q, a, "role.create", authz.ResRole, r.ID, map[string]any{"name": name, "permissions": perms})
	})
	return r, err
}

// UpdateRole replaces a role's description and permissions.
func (s *Service) UpdateRole(ctx context.Context, a Actor, id int64, desc string, perms []string) error {
	perms, err := normalizePerms(perms)
	if err != nil {
		return err
	}
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		r, err := q.GetRole(ctx, id)
		if err != nil {
			return notFound(err)
		}
		if !(RoleView{Role: r}).Editable() {
			return ErrBuiltinRole
		}
		old, err := q.ListRolePermissions(ctx, id)
		if err != nil {
			return err
		}
		if !a.covers(perms) || !a.covers(old) {
			return ErrEscalation
		}
		if err := q.UpdateRoleDescription(ctx, store.UpdateRoleDescriptionParams{Description: strings.TrimSpace(desc), ID: id}); err != nil {
			return err
		}
		if err := q.ClearRolePermissions(ctx, id); err != nil {
			return err
		}
		for _, p := range perms {
			if err := q.AddRolePermission(ctx, store.AddRolePermissionParams{RoleID: id, Permission: p}); err != nil {
				return err
			}
		}
		if err := ensureAdmin(ctx, q); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "role.update", authz.ResRole, id, map[string]any{"name": r.Name, "permissions": perms})
	})
}

// DeleteRole deletes a custom role. Built-in roles cannot be deleted.
func (s *Service) DeleteRole(ctx context.Context, a Actor, id int64) error {
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		r, err := q.GetRole(ctx, id)
		if err != nil {
			return notFound(err)
		}
		if r.Builtin == 1 {
			return ErrBuiltinRole
		}
		old, err := q.ListRolePermissions(ctx, id)
		if err != nil {
			return err
		}
		if !a.covers(old) {
			return ErrEscalation
		}
		if err := q.DeleteRole(ctx, id); err != nil {
			return err
		}
		if err := ensureAdmin(ctx, q); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "role.delete", authz.ResRole, id, map[string]any{"name": r.Name})
	})
}
