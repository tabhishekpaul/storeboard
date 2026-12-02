package authz

import (
	"testing"
	"time"
)

func mustPolicy(t *testing.T, s PolicySpec) *Policy {
	t.Helper()
	p, err := CompilePolicy(s)
	if err != nil {
		t.Fatalf("CompilePolicy(%s): %v", s.Name, err)
	}
	return p
}

func TestMatchAction(t *testing.T) {
	cases := []struct {
		pattern, action string
		want            bool
	}{
		{"*", "apps:read", true},
		{"apps:read", "apps:read", true},
		{"apps:*", "apps:delete", true},
		{"apps:*", "reports:read", false},
		{"apps:read", "apps:update", false},
		{"apps", "apps:read", false},
	}
	for _, c := range cases {
		if got := MatchAction(c.pattern, c.action); got != c.want {
			t.Errorf("MatchAction(%q, %q) = %v, want %v", c.pattern, c.action, got, c.want)
		}
	}
}

func TestValidatePermission(t *testing.T) {
	for _, ok := range []string{"*", "apps:read", "apps:*", "policies:manage", "settings:manage"} {
		if err := ValidatePermission(ok); err != nil {
			t.Errorf("ValidatePermission(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "apps", "apps:", "nope:read", "apps:fly", "apps:create", "apps:delete"} {
		if ValidatePermission(bad) == nil {
			t.Errorf("ValidatePermission(%q) = nil, want error", bad)
		}
	}
}

func TestParseConditionErrors(t *testing.T) {
	bad := []string{
		`[]`,
		`{"eq": [1]}`,
		`{"eq": [1, 2], "ne": [1, 2]}`,
		`{"nope": [1, 2]}`,
		`{"all": []}`,
		`{"exists": "literal"}`,
		`{"eq": ["$user.team", "x"]}`,
		`{"eq": ["$subject", "x"]}`,
		`{"cidr": ["$env.ip", "not-a-cidr"]}`,
		`{"eq": [1, 2]`,
	}
	for _, s := range bad {
		if _, err := ParseCondition([]byte(s)); err == nil {
			t.Errorf("ParseCondition(%s) = nil error, want error", s)
		}
	}
}

func TestConditionEval(t *testing.T) {
	r := &Request{
		Subject: &Subject{
			ID: 7, Email: "a@example.com", Roles: []string{"analyst"},
			Attrs: map[string]any{"team": "growth", "level": 3.0, "org": map[string]any{"region": "eu"}},
		},
		Action: AppsRead,
		Resource: Resource{Type: ResApp, ID: "42", Attrs: map[string]any{
			"team": "growth", "platform": "ios", "tags": []any{"games", "kids"},
		}},
		Env: Env{IP: "10.1.2.3", Now: time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)}, // Wednesday
	}
	cases := []struct {
		cond string
		want bool
	}{
		{`{}`, true},
		{`{"eq": ["$subject.team", "$resource.team"]}`, true},
		{`{"ne": ["$subject.team", "$resource.team"]}`, false},
		{`{"eq": ["$subject.id", 7]}`, true},
		{`{"eq": ["$subject.org.region", "eu"]}`, true},
		{`{"in": ["$resource.platform", ["ios", "android"]]}`, true},
		{`{"contains": ["$resource.tags", "kids"]}`, true},
		{`{"contains": ["$subject.roles", "analyst"]}`, true},
		{`{"contains": ["$subject.email", "@example.com"]}`, true},
		{`{"prefix": ["$resource.id", "4"]}`, true},
		{`{"gte": ["$subject.level", 3]}`, true},
		{`{"lt": ["$subject.level", 3]}`, false},
		{`{"cidr": ["$env.ip", ["192.168.0.0/16", "10.0.0.0/8"]]}`, true},
		{`{"cidr": ["$env.ip", "192.168.0.0/16"]}`, false},
		{`{"all": [{"gte": ["$env.hour", 9]}, {"lt": ["$env.hour", 18]}]}`, true},
		{`{"eq": ["$env.weekday", "wed"]}`, true},
		{`{"any": [{"eq": [1, 2]}, {"eq": ["$resource.type", "app"]}]}`, true},
		{`{"not": {"eq": ["$resource.platform", "ios"]}}`, false},
		{`{"exists": "$subject.team"}`, true},
		{`{"exists": "$subject.missing"}`, false},
		// Missing attributes make comparisons false, both eq and ne.
		{`{"eq": ["$subject.missing", "x"]}`, false},
		{`{"ne": ["$subject.missing", "x"]}`, false},
		{`{"not": {"eq": ["$subject.missing", "x"]}}`, true},
		// "$$" escapes a literal dollar.
		{`{"eq": ["$$subject.team", "$subject.team"]}`, false},
	}
	for _, c := range cases {
		cond, err := ParseCondition([]byte(c.cond))
		if err != nil {
			t.Fatalf("ParseCondition(%s): %v", c.cond, err)
		}
		if got := cond.Eval(r); got != c.want {
			t.Errorf("Eval(%s) = %v, want %v", c.cond, got, c.want)
		}
	}
}

func TestAuthorize(t *testing.T) {
	admin := &Subject{ID: 1, Roles: []string{"admin"}, Permissions: []string{All}}
	analyst := &Subject{ID: 2, Roles: []string{"analyst"}, Permissions: []string{AppsRead, ReportsRead},
		Attrs: map[string]any{"team": "growth"}}
	viewer := &Subject{ID: 3, Roles: []string{"viewer"}, Permissions: []string{AppsRead},
		Attrs: map[string]any{"team": "games"}}
	disabledAdmin := &Subject{ID: 4, Permissions: []string{All}, Disabled: true}

	growthApp := Resource{Type: ResApp, ID: "1", Attrs: map[string]any{"team": "growth"}}
	gamesApp := Resource{Type: ResApp, ID: "2", Attrs: map[string]any{"team": "games"}}

	e := NewEngine()
	e.SetPolicies([]*Policy{
		// Non-admins may only read apps owned by their own team.
		mustPolicy(t, PolicySpec{
			Name: "team-scoped-apps", Effect: "deny", Actions: []string{"apps:*"}, Resources: []string{ResApp},
			Condition: []byte(`{"all": [{"exists": "$resource.team"}, {"not": {"eq": ["$subject.team", "$resource.team"]}}]}`),
		}),
		// Growth team members may edit their own team's apps even without apps:update in a role.
		mustPolicy(t, PolicySpec{
			Name: "growth-edits-own", Effect: "allow", Actions: []string{AppsUpdate}, Resources: []string{ResApp},
			Condition: []byte(`{"all": [{"eq": ["$subject.team", "growth"]}, {"eq": ["$resource.team", "growth"]}]}`),
		}),
		// Deny everything from outside the office network for one specific user.
		mustPolicy(t, PolicySpec{
			Name: "user3-office-only", Effect: "deny", Actions: []string{"*"}, Priority: 10,
			Condition: []byte(`{"all": [{"eq": ["$subject.id", 3]}, {"not": {"cidr": ["$env.ip", "10.0.0.0/8"]}}]}`),
		}),
	})

	office := Env{IP: "10.0.0.5"}
	home := Env{IP: "203.0.113.9"}

	cases := []struct {
		name       string
		s          *Subject
		action     string
		res        Resource
		env        Env
		want       bool
		wantPolicy string
	}{
		{"nil subject", nil, AppsRead, growthApp, office, false, ""},
		{"disabled admin", disabledAdmin, AppsRead, growthApp, office, false, ""},
		{"admin bypasses deny policies", admin, AppsUpdate, gamesApp, home, true, ""},
		{"analyst reads own team", analyst, AppsRead, growthApp, office, true, ""},
		{"analyst denied other team", analyst, AppsRead, gamesApp, office, false, "team-scoped-apps"},
		{"analyst reads untagged app", analyst, AppsRead, Resource{Type: ResApp, ID: "9"}, office, true, ""},
		{"allow policy grants update", analyst, AppsUpdate, growthApp, office, true, "growth-edits-own"},
		{"no grant without role or policy", analyst, AppsUpdate, Resource{Type: ResApp, ID: "9"}, office, false, ""},
		{"viewer from office", viewer, AppsRead, gamesApp, office, true, ""},
		{"viewer from home denied", viewer, AppsRead, gamesApp, home, false, "user3-office-only"},
		{"rbac miss", viewer, UsersManage, Resource{Type: ResUser}, office, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := e.Authorize(&Request{Subject: c.s, Action: c.action, Resource: c.res, Env: c.env})
			if d.Allowed != c.want {
				t.Fatalf("Allowed = %v (%s %s), want %v", d.Allowed, d.Reason, d.Policy, c.want)
			}
			if c.wantPolicy != "" && d.Policy != c.wantPolicy {
				t.Fatalf("Policy = %q, want %q", d.Policy, c.wantPolicy)
			}
		})
	}
}

func TestCompilePolicyValidation(t *testing.T) {
	bad := []PolicySpec{
		{Name: "", Effect: "allow", Actions: []string{AppsRead}},
		{Name: "x", Effect: "maybe", Actions: []string{AppsRead}},
		{Name: "x", Effect: "allow"},
		{Name: "x", Effect: "allow", Actions: []string{"apps:fly"}},
		{Name: "x", Effect: "allow", Actions: []string{AppsRead}, Condition: []byte(`{"bogus": 1}`)},
	}
	for _, s := range bad {
		if _, err := CompilePolicy(s); err == nil {
			t.Errorf("CompilePolicy(%+v) = nil error, want error", s)
		}
	}
}
