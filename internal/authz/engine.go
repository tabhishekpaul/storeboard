// Package authz implements Storeboard's authorization model:
//
//   - RBAC: users hold roles; roles grant permissions ("apps:read", "apps:*", "*").
//   - ABAC: policies match (action, resource type) and evaluate a condition over
//     subject, resource and environment attributes.
//
// Decision order for a request:
//
//  1. Unauthenticated or disabled subject: deny.
//  2. Subject holds "*" (admin): allow. Admins are exempt from policies so a
//     bad policy can never lock every admin out.
//  3. Any matching deny policy whose condition holds: deny (deny overrides).
//  4. A role grants the action: allow.
//  5. Any matching allow policy whose condition holds: allow.
//  6. Otherwise: deny.
package authz

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Subject is the authenticated user making the request.
type Subject struct {
	ID          int64
	Email       string
	Roles       []string
	Permissions []string
	Attrs       map[string]any
	Disabled    bool
}

// HasPermission reports whether the subject's roles grant action (RBAC only).
func (s *Subject) HasPermission(action string) bool {
	return slices.ContainsFunc(s.Permissions, func(p string) bool { return MatchAction(p, action) })
}

// IsAdmin reports whether the subject holds the global wildcard.
func (s *Subject) IsAdmin() bool { return slices.Contains(s.Permissions, All) }

// Resource is the object being acted on. ID and Attrs may be empty for
// collection-level checks (e.g. "may this user create apps at all").
type Resource struct {
	Type  string
	ID    string
	Attrs map[string]any
}

// Env carries request context attributes.
type Env struct {
	IP  string
	Now time.Time
}

// Request is a single authorization question.
type Request struct {
	Subject  *Subject
	Action   string
	Resource Resource
	Env      Env
}

func (r *Request) lookup(ref []string) any {
	root, key, rest := ref[0], ref[1], ref[2:]
	switch root {
	case "subject":
		if r.Subject == nil {
			return nil
		}
		if len(rest) == 0 {
			switch key {
			case "id":
				return float64(r.Subject.ID)
			case "email":
				return r.Subject.Email
			case "roles":
				return normalize(r.Subject.Roles)
			}
		}
		return dig(r.Subject.Attrs, append([]string{key}, rest...))
	case "resource":
		if len(rest) == 0 {
			switch key {
			case "type":
				return r.Resource.Type
			case "id":
				if r.Resource.ID == "" {
					return nil
				}
				return r.Resource.ID
			}
		}
		return dig(r.Resource.Attrs, append([]string{key}, rest...))
	case "env":
		if len(rest) != 0 {
			return nil
		}
		now := r.Env.Now
		if now.IsZero() {
			now = time.Now()
		}
		now = now.UTC()
		switch key {
		case "ip":
			if r.Env.IP == "" {
				return nil
			}
			return r.Env.IP
		case "hour":
			return float64(now.Hour())
		case "weekday":
			return strings.ToLower(now.Weekday().String()[:3])
		case "now":
			return float64(now.Unix())
		}
	}
	return nil
}

func dig(m map[string]any, path []string) any {
	var cur any = m
	for _, k := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = mm[k]
		if !ok {
			return nil
		}
	}
	return normalize(cur)
}

// Effect is a policy outcome.
type Effect string

const (
	Allow Effect = "allow"
	Deny  Effect = "deny"
)

// Policy is a compiled ABAC rule.
type Policy struct {
	ID        int64
	Name      string
	Effect    Effect
	Actions   []string // action patterns; empty means none
	Resources []string // resource types; empty or "*" means any
	Condition Condition
	Priority  int64
}

// PolicySpec is the raw, storable form of a policy.
type PolicySpec struct {
	ID        int64
	Name      string
	Effect    string
	Actions   []string
	Resources []string
	Condition []byte // JSON
	Priority  int64
}

// CompilePolicy validates and compiles a policy spec.
func CompilePolicy(s PolicySpec) (*Policy, error) {
	if strings.TrimSpace(s.Name) == "" {
		return nil, fmt.Errorf("policy: name is required")
	}
	eff := Effect(s.Effect)
	if eff != Allow && eff != Deny {
		return nil, fmt.Errorf("policy %q: effect must be \"allow\" or \"deny\"", s.Name)
	}
	if len(s.Actions) == 0 {
		return nil, fmt.Errorf("policy %q: at least one action is required", s.Name)
	}
	for _, a := range s.Actions {
		if err := ValidatePermission(a); err != nil {
			return nil, fmt.Errorf("policy %q: %w", s.Name, err)
		}
	}
	cond, err := ParseCondition(s.Condition)
	if err != nil {
		return nil, fmt.Errorf("policy %q: %w", s.Name, err)
	}
	return &Policy{
		ID: s.ID, Name: s.Name, Effect: eff,
		Actions: s.Actions, Resources: s.Resources,
		Condition: cond, Priority: s.Priority,
	}, nil
}

func (p *Policy) matches(r *Request) bool {
	if !slices.ContainsFunc(p.Actions, func(a string) bool { return MatchAction(a, r.Action) }) {
		return false
	}
	if len(p.Resources) > 0 && !slices.ContainsFunc(p.Resources, func(t string) bool {
		return t == "*" || t == r.Resource.Type
	}) {
		return false
	}
	return p.Condition.Eval(r)
}

// Decision is the result of Authorize.
type Decision struct {
	Allowed bool
	Reason  string // human-readable, safe to log; never shown to end users verbatim
	Policy  string // name of the deciding policy, if any
}

// Engine evaluates requests against the current policy set. It is safe for
// concurrent use; SetPolicies swaps the set atomically.
type Engine struct {
	policies atomic.Pointer[[]*Policy]
}

// NewEngine returns an engine with no policies (pure RBAC).
func NewEngine() *Engine {
	e := &Engine{}
	e.SetPolicies(nil)
	return e
}

// SetPolicies replaces the active policy set.
func (e *Engine) SetPolicies(ps []*Policy) {
	ps = slices.Clone(ps)
	slices.SortStableFunc(ps, func(a, b *Policy) int { return cmp.Compare(b.Priority, a.Priority) })
	e.policies.Store(&ps)
}

// Policies returns the active policy set (sorted by priority, high first).
func (e *Engine) Policies() []*Policy { return *e.policies.Load() }

// Authorize decides a request. See the package doc for the decision order.
func (e *Engine) Authorize(r *Request) Decision {
	s := r.Subject
	if s == nil || s.Disabled {
		return Decision{Reason: "unauthenticated"}
	}
	if s.IsAdmin() {
		return Decision{Allowed: true, Reason: "admin"}
	}
	ps := e.Policies()
	for _, p := range ps {
		if p.Effect == Deny && p.matches(r) {
			return Decision{Reason: "denied by policy", Policy: p.Name}
		}
	}
	if s.HasPermission(r.Action) {
		return Decision{Allowed: true, Reason: "role"}
	}
	for _, p := range ps {
		if p.Effect == Allow && p.matches(r) {
			return Decision{Allowed: true, Reason: "allowed by policy", Policy: p.Name}
		}
	}
	return Decision{Reason: "no role or policy grants " + r.Action}
}

// Can is shorthand for Authorize(...).Allowed.
func (e *Engine) Can(r *Request) bool { return e.Authorize(r).Allowed }
