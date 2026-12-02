package service

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// PolicyView is a stored policy with its JSON columns decoded.
type PolicyView struct {
	store.Policy
	ActionList   []string
	ResourceList []string
}

// ConditionPretty returns the condition JSON indented for display.
func (p PolicyView) ConditionPretty() string {
	v := jsontext.Value(p.Condition)
	if err := v.Indent(jsontext.WithIndent("  ")); err != nil {
		return p.Condition
	}
	return string(v)
}

func toSpec(p store.Policy) (authz.PolicySpec, error) {
	spec := authz.PolicySpec{
		ID: p.ID, Name: p.Name, Effect: p.Effect,
		Condition: []byte(p.Condition), Priority: p.Priority,
	}
	if err := json.Unmarshal([]byte(p.Actions), &spec.Actions); err != nil {
		return spec, fmt.Errorf("policy %d actions: %w", p.ID, err)
	}
	if err := json.Unmarshal([]byte(p.Resources), &spec.Resources); err != nil {
		return spec, fmt.Errorf("policy %d resources: %w", p.ID, err)
	}
	return spec, nil
}

// ReloadPolicies recompiles enabled policies into the authz engine. A policy
// that fails to compile is skipped and logged rather than taking the
// instance down; such policies can only exist if edited outside the app.
func (s *Service) ReloadPolicies(ctx context.Context) error {
	rows, err := s.DB.ListEnabledPolicies(ctx)
	if err != nil {
		return err
	}
	compiled := make([]*authz.Policy, 0, len(rows))
	for _, r := range rows {
		spec, err := toSpec(r)
		if err == nil {
			var p *authz.Policy
			if p, err = authz.CompilePolicy(spec); err == nil {
				compiled = append(compiled, p)
				continue
			}
		}
		s.Log.Error("skipping invalid policy", "policy", r.Name, "err", err)
	}
	s.Authz.SetPolicies(compiled)
	return nil
}

// ListPolicies returns all policies, enabled or not.
func (s *Service) ListPolicies(ctx context.Context) ([]PolicyView, error) {
	rows, err := s.DB.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PolicyView, 0, len(rows))
	for _, r := range rows {
		spec, err := toSpec(r)
		if err != nil {
			return nil, err
		}
		out = append(out, PolicyView{Policy: r, ActionList: spec.Actions, ResourceList: spec.Resources})
	}
	return out, nil
}

// PolicyInput is the user-editable form of a policy.
type PolicyInput struct {
	Name        string
	Description string
	Effect      string
	Actions     []string
	Resources   []string
	Condition   string
	Priority    int64
}

// CreatePolicy validates, stores and activates a policy.
func (s *Service) CreatePolicy(ctx context.Context, a Actor, in PolicyInput) (store.Policy, error) {
	in.Name = strings.TrimSpace(in.Name)
	cond := strings.TrimSpace(in.Condition)
	if cond == "" {
		cond = "{}"
	}
	resources := in.Resources
	if len(resources) == 0 {
		resources = []string{"*"}
	}
	spec := authz.PolicySpec{
		Name: in.Name, Effect: in.Effect, Actions: in.Actions,
		Resources: resources, Condition: []byte(cond), Priority: in.Priority,
	}
	if _, err := authz.CompilePolicy(spec); err != nil {
		return store.Policy{}, invalid("policy", "%v", err)
	}
	// Store the condition in canonical compact form.
	cv := jsontext.Value(cond)
	if err := cv.Compact(); err != nil {
		return store.Policy{}, invalid("condition", "%v", err)
	}
	var p store.Policy
	err := s.DB.InTx(ctx, func(q *store.Queries) error {
		now := s.now()
		var err error
		p, err = q.CreatePolicy(ctx, store.CreatePolicyParams{
			Name: in.Name, Description: strings.TrimSpace(in.Description), Effect: in.Effect,
			Actions: jsonx.MustString(in.Actions), Resources: jsonx.MustString(resources),
			Condition: string(cv), Priority: in.Priority, Enabled: 1,
			CreatedBy: nullInt(a.ID), CreatedAt: now, UpdatedAt: now,
		})
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return invalid("name", "a policy named %q already exists", in.Name)
			}
			return err
		}
		return s.audit(ctx, q, a, "policy.create", authz.ResPolicy, p.ID, map[string]any{
			"name": p.Name, "effect": p.Effect, "actions": in.Actions, "resources": resources, "condition": cv, // jsontext.Value embeds as raw JSON
		})
	})
	if err != nil {
		return p, err
	}
	return p, s.ReloadPolicies(ctx)
}

// SetPolicyEnabled toggles a policy.
func (s *Service) SetPolicyEnabled(ctx context.Context, a Actor, id int64, enabled bool) error {
	err := s.DB.InTx(ctx, func(q *store.Queries) error {
		p, err := q.GetPolicy(ctx, id)
		if err != nil {
			return notFound(err)
		}
		if err := q.SetPolicyEnabled(ctx, store.SetPolicyEnabledParams{Enabled: boolInt(enabled), UpdatedAt: s.now(), ID: id}); err != nil {
			return err
		}
		action := "policy.disable"
		if enabled {
			action = "policy.enable"
		}
		return s.audit(ctx, q, a, action, authz.ResPolicy, id, map[string]any{"name": p.Name})
	})
	if err != nil {
		return err
	}
	return s.ReloadPolicies(ctx)
}

// DeletePolicy removes a policy.
func (s *Service) DeletePolicy(ctx context.Context, a Actor, id int64) error {
	err := s.DB.InTx(ctx, func(q *store.Queries) error {
		p, err := q.GetPolicy(ctx, id)
		if err != nil {
			return notFound(err)
		}
		if err := q.DeletePolicy(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "policy.delete", authz.ResPolicy, id, map[string]any{"name": p.Name})
	})
	if err != nil {
		return err
	}
	return s.ReloadPolicies(ctx)
}

// SimulateInput describes a what-if authorization check.
type SimulateInput struct {
	UserID        int64
	Action        string
	ResourceType  string
	ResourceAttrs map[string]any
	IP            string
}

// Simulate evaluates an authorization request for any user against the live
// policy set, so admins can test policies before relying on them.
func (s *Service) Simulate(ctx context.Context, in SimulateInput) (authz.Decision, error) {
	u, err := s.DB.GetUser(ctx, in.UserID)
	if err != nil {
		return authz.Decision{}, notFound(err)
	}
	sub, err := s.Subject(ctx, u)
	if err != nil {
		return authz.Decision{}, err
	}
	if err := authz.ValidatePermission(in.Action); err != nil || strings.Contains(in.Action, "*") {
		return authz.Decision{}, invalid("action", "choose a concrete action")
	}
	return s.Authz.Authorize(&authz.Request{
		Subject: sub, Action: in.Action,
		Resource: authz.Resource{Type: in.ResourceType, Attrs: in.ResourceAttrs},
		Env:      authz.Env{IP: in.IP, Now: s.Now()},
	}), nil
}
