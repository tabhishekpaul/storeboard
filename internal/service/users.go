package service

import (
	"context"
	"errors"
	"net/mail"
	"slices"
	"strings"

	"github.com/tabhishekpaul/storeboard/internal/auth"
	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// UserView is a user with resolved roles and attributes.
type UserView struct {
	store.User
	Roles []string
	Attrs map[string]any
}

// AttrsJSON returns the attributes as compact JSON for display.
func (u UserView) AttrsJSON() string { return attrsString(u.Attrs) }

// UserInput is the editable part of a user.
type UserInput struct {
	Email    string
	Name     string
	Password string // only used on create
	Roles    []string
	Attrs    map[string]any
}

func (in *UserInput) normalize(create bool) error {
	in.Email = strings.TrimSpace(strings.ToLower(in.Email))
	in.Name = strings.TrimSpace(in.Name)
	if create {
		addr, err := mail.ParseAddress(in.Email)
		if err != nil || addr.Address != in.Email {
			return invalid("email", "must be a valid email address")
		}
		if err := auth.ValidatePassword(in.Password); err != nil {
			return invalid("password", "%v", err)
		}
	}
	if in.Name == "" {
		return invalid("name", "is required")
	}
	if len(in.Name) > 100 {
		return invalid("name", "is too long")
	}
	slices.Sort(in.Roles)
	in.Roles = slices.Compact(in.Roles)
	return nil
}

// NeedsSetup reports whether no users exist yet.
func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	n, err := s.DB.CountUsers(ctx)
	return n == 0, err
}

// CreateFirstAdmin creates the initial admin. It fails with ErrSetupDone if
// any user already exists (checked inside the transaction, so it is race-free).
func (s *Service) CreateFirstAdmin(ctx context.Context, in UserInput) (store.User, error) {
	in.Roles = []string{"admin"}
	if err := in.normalize(true); err != nil {
		return store.User{}, err
	}
	var u store.User
	err := s.DB.InTx(ctx, func(q *store.Queries) error {
		n, err := q.CountUsers(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			return ErrSetupDone
		}
		u, err = s.createUser(ctx, q, in)
		return err
	})
	return u, err
}

// CreateUser creates a user with the given roles.
func (s *Service) CreateUser(ctx context.Context, a Actor, in UserInput) (store.User, error) {
	if err := in.normalize(true); err != nil {
		return store.User{}, err
	}
	var u store.User
	err := s.DB.InTx(ctx, func(q *store.Queries) error {
		if _, err := q.GetUserByEmail(ctx, in.Email); err == nil {
			return invalid("email", "is already in use")
		}
		if err := checkRolesCovered(ctx, q, a, in.Roles); err != nil {
			return err
		}
		var err error
		u, err = s.createUser(ctx, q, in)
		if err != nil {
			return err
		}
		return s.audit(ctx, q, a, "user.create", authz.ResUser, u.ID, map[string]any{"email": u.Email, "roles": in.Roles})
	})
	return u, err
}

func (s *Service) createUser(ctx context.Context, q *store.Queries, in UserInput) (store.User, error) {
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return store.User{}, err
	}
	now := s.now()
	u, err := q.CreateUser(ctx, store.CreateUserParams{
		Email: in.Email, Name: in.Name, PasswordHash: hash,
		Attributes: attrsString(in.Attrs), CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return u, err
	}
	return u, setUserRoles(ctx, q, u.ID, in.Roles)
}

func setUserRoles(ctx context.Context, q *store.Queries, userID int64, roles []string) error {
	if err := q.ClearUserRoles(ctx, userID); err != nil {
		return err
	}
	for _, name := range roles {
		r, err := q.GetRoleByName(ctx, name)
		if err != nil {
			return invalid("roles", "unknown role %q", name)
		}
		if err := q.AssignRole(ctx, store.AssignRoleParams{UserID: userID, RoleID: r.ID}); err != nil {
			return err
		}
	}
	return nil
}

// UpdateUser changes a user's name, roles and attributes.
func (s *Service) UpdateUser(ctx context.Context, a Actor, id int64, in UserInput) error {
	if err := in.normalize(false); err != nil {
		return err
	}
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		if _, err := q.GetUser(ctx, id); err != nil {
			return notFound(err)
		}
		if err := checkUserCovered(ctx, q, a, id); err != nil {
			return err
		}
		if err := checkRolesCovered(ctx, q, a, in.Roles); err != nil {
			return err
		}
		if err := q.UpdateUserProfile(ctx, store.UpdateUserProfileParams{
			Name: in.Name, Attributes: attrsString(in.Attrs), UpdatedAt: s.now(), ID: id,
		}); err != nil {
			return err
		}
		if err := setUserRoles(ctx, q, id, in.Roles); err != nil {
			return err
		}
		if err := ensureAdmin(ctx, q); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "user.update", authz.ResUser, id, map[string]any{"roles": in.Roles, "attributes": in.Attrs})
	})
}

// SetUserDisabled enables or disables a user. Disabling ends their sessions.
func (s *Service) SetUserDisabled(ctx context.Context, a Actor, id int64, disabled bool) error {
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		if _, err := q.GetUser(ctx, id); err != nil {
			return notFound(err)
		}
		if err := checkUserCovered(ctx, q, a, id); err != nil {
			return err
		}
		if err := q.SetUserDisabled(ctx, store.SetUserDisabledParams{Disabled: boolInt(disabled), UpdatedAt: s.now(), ID: id}); err != nil {
			return err
		}
		if disabled {
			if err := q.DeleteUserSessions(ctx, id); err != nil {
				return err
			}
		}
		if err := ensureAdmin(ctx, q); err != nil {
			return err
		}
		action := "user.enable"
		if disabled {
			action = "user.disable"
		}
		return s.audit(ctx, q, a, action, authz.ResUser, id, nil)
	})
}

// SetPassword sets a new password and ends all of the user's sessions.
func (s *Service) SetPassword(ctx context.Context, a Actor, id int64, pw string) error {
	if err := auth.ValidatePassword(pw); err != nil {
		return invalid("password", "%v", err)
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		if _, err := q.GetUser(ctx, id); err != nil {
			return notFound(err)
		}
		if a.ID != id {
			if err := checkUserCovered(ctx, q, a, id); err != nil {
				return err
			}
		}
		if err := q.SetUserPassword(ctx, store.SetUserPasswordParams{PasswordHash: hash, UpdatedAt: s.now(), ID: id}); err != nil {
			return err
		}
		if err := q.DeleteUserSessions(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "user.password", authz.ResUser, id, nil)
	})
}

// DeleteUser removes a user permanently.
func (s *Service) DeleteUser(ctx context.Context, a Actor, id int64) error {
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		u, err := q.GetUser(ctx, id)
		if err != nil {
			return notFound(err)
		}
		if err := checkUserCovered(ctx, q, a, id); err != nil {
			return err
		}
		if err := q.DeleteUser(ctx, id); err != nil {
			return err
		}
		if err := ensureAdmin(ctx, q); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "user.delete", authz.ResUser, id, map[string]any{"email": u.Email})
	})
}

// ListUsers returns all users with their roles.
func (s *Service) ListUsers(ctx context.Context) ([]UserView, error) {
	users, err := s.DB.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.ListAllUserRoles(ctx)
	if err != nil {
		return nil, err
	}
	roles := map[int64][]string{}
	for _, r := range rows {
		roles[r.UserID] = append(roles[r.UserID], r.Name)
	}
	out := make([]UserView, 0, len(users))
	for _, u := range users {
		attrs, _ := jsonx.Object(u.Attributes)
		out = append(out, UserView{User: u, Roles: roles[u.ID], Attrs: attrs})
	}
	return out, nil
}

// GetUser returns one user with roles.
func (s *Service) GetUser(ctx context.Context, id int64) (UserView, error) {
	u, err := s.DB.GetUser(ctx, id)
	if err != nil {
		return UserView{}, notFound(err)
	}
	rs, err := s.DB.ListUserRoles(ctx, id)
	if err != nil {
		return UserView{}, err
	}
	v := UserView{User: u}
	for _, r := range rs {
		v.Roles = append(v.Roles, r.Name)
	}
	v.Attrs, err = jsonx.Object(u.Attributes)
	return v, err
}

// Subject builds the authorization subject for a user.
func (s *Service) Subject(ctx context.Context, u store.User) (*authz.Subject, error) {
	rs, err := s.DB.ListUserRoles(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	perms, err := s.DB.ListUserPermissions(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	attrs, err := jsonx.Object(u.Attributes)
	if err != nil {
		return nil, errors.Join(errors.New("corrupt user attributes"), err)
	}
	sub := &authz.Subject{
		ID: u.ID, Email: u.Email, Permissions: perms, Attrs: attrs, Disabled: u.Disabled == 1,
	}
	for _, r := range rs {
		sub.Roles = append(sub.Roles, r.Name)
	}
	return sub, nil
}
