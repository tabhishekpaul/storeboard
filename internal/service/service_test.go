package service

import (
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

func newTestService(t *testing.T) *Service {
	t.Helper()
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := New(ctx, db, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const pw = "a long enough password"

func setup(t *testing.T, s *Service) store.User {
	t.Helper()
	u, err := s.CreateFirstAdmin(t.Context(), UserInput{Email: "Root@Example.com", Name: "Root", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestFirstAdminOnlyOnce(t *testing.T) {
	s := newTestService(t)
	u := setup(t, s)
	if u.Email != "root@example.com" {
		t.Fatalf("email not normalized: %q", u.Email)
	}
	_, err := s.CreateFirstAdmin(t.Context(), UserInput{Email: "b@example.com", Name: "B", Password: pw})
	if !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second setup: got %v, want ErrSetupDone", err)
	}
}

func TestLastAdminGuard(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	root := setup(t, s)
	a := Actor{ID: root.ID, Email: root.Email, Perms: []string{"*"}}

	if err := s.SetUserDisabled(ctx, a, root.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable last admin: got %v", err)
	}
	if err := s.UpdateUser(ctx, a, root.ID, UserInput{Name: "Root", Roles: []string{"viewer"}}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demote last admin: got %v", err)
	}
	if err := s.DeleteUser(ctx, a, root.ID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("delete last admin: got %v", err)
	}

	// With a second admin, the first may be demoted (multi-admin).
	second, err := s.CreateUser(ctx, a, UserInput{Email: "two@example.com", Name: "Two", Password: pw, Roles: []string{"admin"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUser(ctx, a, root.ID, UserInput{Name: "Root", Roles: []string{"viewer"}}); err != nil {
		t.Fatalf("demote with another admin present: %v", err)
	}
	if err := s.SetUserDisabled(ctx, a, second.ID, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable the now-last admin: got %v", err)
	}
}

func TestLoginAndAuthenticate(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	root := setup(t, s)

	if _, err := s.Login(ctx, "root@example.com", "wrong password!!", "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("bad password: %v", err)
	}
	if _, err := s.Login(ctx, "nobody@example.com", pw, "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user: %v", err)
	}
	tok, err := s.Login(ctx, "ROOT@example.com", pw, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	au, err := s.Authenticate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if au.User.ID != root.ID || !au.Subject.IsAdmin() {
		t.Fatalf("unexpected auth: %+v", au.Subject)
	}

	// Password change revokes sessions.
	if err := s.SetPassword(ctx, Actor{ID: root.ID, Perms: []string{"*"}}, root.ID, "another long password"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, tok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("session survived password change: %v", err)
	}
}

func TestSessionExpiry(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	setup(t, s)
	now := time.Now()
	s.Now = func() time.Time { return now }
	tok, err := s.Login(ctx, "root@example.com", pw, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s.Now = func() time.Time { return now.Add(2 * time.Hour) }
	if _, err := s.Authenticate(ctx, tok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expired session accepted: %v", err)
	}
}

func TestPolicyLifecycleAndSimulate(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	root := setup(t, s)
	a := Actor{ID: root.ID, Email: root.Email, Perms: []string{"*"}}

	analyst, err := s.CreateUser(ctx, a, UserInput{
		Email: "ana@example.com", Name: "Ana", Password: pw, Roles: []string{"analyst"},
		Attrs: map[string]any{"team": "growth"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.CreatePolicy(ctx, a, PolicyInput{Name: "bad", Effect: "deny", Actions: []string{"apps:read"}, Condition: `{"wat": 1}`}); err == nil {
		t.Fatal("invalid policy accepted")
	}

	p, err := s.CreatePolicy(ctx, a, PolicyInput{
		Name: "own-team-apps", Effect: "deny", Actions: []string{"apps:*"}, Resources: []string{"app"},
		Condition: `{"not": {"eq": ["$subject.team", "$resource.team"]}}`,
	})
	if err != nil {
		t.Fatal(err)
	}

	sim := func(team string) authz.Decision {
		d, err := s.Simulate(ctx, SimulateInput{UserID: analyst.ID, Action: authz.AppsRead, ResourceType: authz.ResApp,
			ResourceAttrs: map[string]any{"team": team}})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := sim("growth"); !d.Allowed {
		t.Fatalf("own team denied: %+v", d)
	}
	if d := sim("games"); d.Allowed || d.Policy != "own-team-apps" {
		t.Fatalf("other team allowed: %+v", d)
	}

	if err := s.SetPolicyEnabled(ctx, a, p.ID, false); err != nil {
		t.Fatal(err)
	}
	if d := sim("games"); !d.Allowed {
		t.Fatalf("disabled policy still enforced: %+v", d)
	}

	entries, err := s.ListAudit(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < 3 {
		t.Fatalf("expected audit entries, got %d", len(entries))
	}
}

func TestRoles(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	root := setup(t, s)
	a := Actor{ID: root.ID, Perms: []string{"*"}}

	admin, err := s.DB.GetRoleByName(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateRole(ctx, a, admin.ID, "x", nil); !errors.Is(err, ErrBuiltinRole) {
		t.Fatalf("edit admin role: %v", err)
	}
	if err := s.DeleteRole(ctx, a, admin.ID); !errors.Is(err, ErrBuiltinRole) {
		t.Fatalf("delete admin role: %v", err)
	}
	if _, err := s.CreateRole(ctx, a, "support", "", []string{"apps:fly"}); err == nil {
		t.Fatal("bad permission accepted")
	}
	r, err := s.CreateRole(ctx, a, "support", "Support staff", []string{"apps:read", "users:read", "apps:read"})
	if err != nil {
		t.Fatal(err)
	}
	roles, err := s.ListRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, rv := range roles {
		if rv.ID == r.ID && len(rv.Permissions) != 2 {
			t.Fatalf("permissions not deduplicated: %v", rv.Permissions)
		}
	}
	if err := s.DeleteRole(ctx, a, r.ID); err != nil {
		t.Fatal(err)
	}
}

func TestNoPrivilegeEscalation(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	root := setup(t, s)
	admin := Actor{ID: root.ID, Perms: []string{"*"}}

	// A "people-ops" role may manage users but holds nothing else.
	if _, err := s.CreateRole(ctx, admin, "people-ops", "", []string{"users:read", "users:manage"}); err != nil {
		t.Fatal(err)
	}
	ops, err := s.CreateUser(ctx, admin, UserInput{Email: "ops@example.com", Name: "Ops", Password: pw, Roles: []string{"people-ops"}})
	if err != nil {
		t.Fatal(err)
	}
	actor := Actor{ID: ops.ID, Perms: []string{"users:read", "users:manage"}}

	if err := s.UpdateUser(ctx, actor, ops.ID, UserInput{Name: "Ops", Roles: []string{"admin"}}); !errors.Is(err, ErrEscalation) {
		t.Fatalf("self-promotion to admin: got %v", err)
	}
	if _, err := s.CreateUser(ctx, actor, UserInput{Email: "x@example.com", Name: "X", Password: pw, Roles: []string{"viewer"}}); !errors.Is(err, ErrEscalation) {
		t.Fatalf("granting viewer (apps:read) without holding it: got %v", err)
	}
	if err := s.SetPassword(ctx, actor, root.ID, "hijacked password!"); !errors.Is(err, ErrEscalation) {
		t.Fatalf("resetting an admin's password: got %v", err)
	}
	if _, err := s.CreateRole(ctx, actor, "sneaky", "", []string{"*"}); !errors.Is(err, ErrEscalation) {
		t.Fatalf("creating a wildcard role: got %v", err)
	}
	// Peers are fine: ops can create another people-ops user.
	if _, err := s.CreateUser(ctx, actor, UserInput{Email: "ops2@example.com", Name: "Ops 2", Password: pw, Roles: []string{"people-ops"}}); err != nil {
		t.Fatalf("creating a peer: %v", err)
	}
	// And may change their own password.
	if err := s.SetPassword(ctx, actor, ops.ID, "my new long password"); err != nil {
		t.Fatalf("own password: %v", err)
	}
}

func TestGrants(t *testing.T) {
	cases := []struct {
		have, want string
		ok         bool
	}{
		{"*", "*", true}, {"apps:*", "*", false}, {"apps:*", "apps:*", true},
		{"apps:read", "apps:*", false}, {"apps:*", "apps:read", true}, {"apps:read", "apps:read", true},
	}
	for _, c := range cases {
		if got := grants(c.have, c.want); got != c.ok {
			t.Errorf("grants(%q,%q) = %v", c.have, c.want, got)
		}
	}
}
