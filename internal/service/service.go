// Package service holds Storeboard's business logic. Handlers authorize the
// caller first (via authz); the service enforces data invariants such as
// "at least one enabled admin must remain".
package service

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/secrets"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// Errors returned to handlers. Handlers map these to user-facing messages.
var (
	ErrNotFound           = errors.New("not found")
	ErrLastAdmin          = errors.New("at least one enabled admin must remain")
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrSetupDone          = errors.New("setup has already been completed")
	ErrBuiltinRole        = errors.New("built-in role cannot be changed this way")
	ErrSessionInvalid     = errors.New("session invalid or expired")
	ErrEscalation         = errors.New("you can only grant or manage permissions you hold yourself")
)

// ValidationError is a user-correctable input problem.
type ValidationError struct {
	Field string
	Msg   string
}

func (e *ValidationError) Error() string { return e.Field + ": " + e.Msg }

func invalid(field, format string, a ...any) error {
	return &ValidationError{Field: field, Msg: fmt.Sprintf(format, a...)}
}

// Service is the application core.
type Service struct {
	DB         *store.DB
	Authz      *authz.Engine
	Log        *slog.Logger
	SessionTTL time.Duration
	Now        func() time.Time

	// Secrets encrypts store credentials; required to connect stores.
	Secrets *secrets.Box
	// Stores builds store API clients; nil means DefaultStores.
	Stores StoreFactory
}

// New wires a Service and loads the current policy set.
func New(ctx context.Context, db *store.DB, log *slog.Logger, sessionTTL time.Duration) (*Service, error) {
	s := &Service{DB: db, Authz: authz.NewEngine(), Log: log, SessionTTL: sessionTTL, Now: time.Now}
	if err := s.ReloadPolicies(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Service) now() int64 { return s.Now().Unix() }

// Actor identifies who performs an action. Perms are the actor's own
// permissions, used to prevent privilege escalation. System actors (the CLI)
// bypass the escalation check.
type Actor struct {
	ID     int64
	Email  string
	IP     string
	Perms  []string
	System bool
}

// covers reports whether the actor holds every permission in perms.
func (a Actor) covers(perms []string) bool {
	if a.System {
		return true
	}
	for _, p := range perms {
		if !slices.ContainsFunc(a.Perms, func(h string) bool { return grants(h, p) }) {
			return false
		}
	}
	return true
}

// grants reports whether holding pattern have implies holding pattern want.
func grants(have, want string) bool {
	switch {
	case have == authz.All:
		return true
	case want == authz.All:
		return false
	case strings.HasSuffix(want, ":*"):
		return have == want
	}
	return authz.MatchAction(have, want)
}

// checkRolesCovered fails with ErrEscalation unless the actor covers every
// permission granted by the named roles.
func checkRolesCovered(ctx context.Context, q *store.Queries, a Actor, roles []string) error {
	for _, name := range roles {
		r, err := q.GetRoleByName(ctx, name)
		if err != nil {
			return invalid("roles", "unknown role %q", name)
		}
		perms, err := q.ListRolePermissions(ctx, r.ID)
		if err != nil {
			return err
		}
		if !a.covers(perms) {
			return ErrEscalation
		}
	}
	return nil
}

// checkUserCovered fails with ErrEscalation if the target user holds a
// permission the actor lacks (e.g. a manager resetting an admin's password).
func checkUserCovered(ctx context.Context, q *store.Queries, a Actor, userID int64) error {
	perms, err := q.ListUserPermissions(ctx, userID)
	if err != nil {
		return err
	}
	if !a.covers(perms) {
		return ErrEscalation
	}
	return nil
}

// ensureAdmin fails the surrounding transaction if no enabled admin remains.
func ensureAdmin(ctx context.Context, q *store.Queries) error {
	n, err := q.CountEnabledAdmins(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLastAdmin
	}
	return nil
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

var attrKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// ParseAttributes parses a JSON object of ABAC attributes from user input.
// Keys must be lower_snake_case; values may be any JSON.
func ParseAttributes(field, raw string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]any{}, nil
	}
	m := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, invalid(field, "must be a JSON object: %v", err)
	}
	for k := range m {
		if !attrKeyRe.MatchString(k) {
			return nil, invalid(field, "attribute key %q must match %s", k, attrKeyRe)
		}
	}
	return m, nil
}

func attrsString(m map[string]any) string {
	if m == nil {
		return "{}"
	}
	return jsonx.MustString(m)
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
