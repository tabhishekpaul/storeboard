package service

import (
	"context"
	"database/sql"
	"strconv"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// AppView is a tracked app with decoded attributes.
type AppView struct {
	store.App
	Attrs map[string]any
}

// AttrsJSON returns the attributes as compact JSON for display.
func (a AppView) AttrsJSON() string { return attrsString(a.Attrs) }

// Resource returns the app as an authorization resource.
func (a AppView) Resource() authz.Resource {
	m := make(map[string]any, len(a.Attrs)+2)
	for k, v := range a.Attrs {
		m[k] = v
	}
	// Derived attributes, so policies can match $resource.platform/source.
	m["platform"] = a.Platform
	m["source"] = a.Source
	return authz.Resource{Type: authz.ResApp, ID: strconv.FormatInt(a.ID, 10), Attrs: m}
}

// Removed reports whether the store account no longer lists the app.
func (a AppView) Removed() bool { return a.RemovedAt.Valid }

// SourceLabel names where the app came from.
func (a AppView) SourceLabel() string { return ProviderLabel(a.Source) }

// ListApps returns all apps. Callers filter by authorization.
func (s *Service) ListApps(ctx context.Context) ([]AppView, error) {
	rows, err := s.DB.ListApps(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]AppView, 0, len(rows))
	for _, r := range rows {
		attrs, _ := jsonx.Object(r.Attributes)
		out = append(out, AppView{App: r, Attrs: attrs})
	}
	return out, nil
}

// GetApp returns one app.
func (s *Service) GetApp(ctx context.Context, id int64) (AppView, error) {
	r, err := s.DB.GetApp(ctx, id)
	if err != nil {
		return AppView{}, notFound(err)
	}
	attrs, err := jsonx.Object(r.Attributes)
	return AppView{App: r, Attrs: attrs}, err
}

// UpdateAppAttributes replaces an app's ABAC attributes (e.g. team, tags).
// "platform" and "source" are derived and cannot be set.
func (s *Service) UpdateAppAttributes(ctx context.Context, a Actor, id int64, attrs map[string]any) error {
	for _, k := range []string{"platform", "source"} {
		if _, ok := attrs[k]; ok {
			return invalid("attributes", "%q is set automatically", k)
		}
	}
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		if _, err := q.GetApp(ctx, id); err != nil {
			return notFound(err)
		}
		if err := q.UpdateAppAttributes(ctx, store.UpdateAppAttributesParams{Attributes: attrsString(attrs), ID: id}); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "app.attributes", authz.ResApp, id, map[string]any{"attributes": attrs})
	})
}

// SetAppHidden hides an app from dashboards and lists (or shows it again).
func (s *Service) SetAppHidden(ctx context.Context, a Actor, id int64, hidden bool) error {
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		if _, err := q.GetApp(ctx, id); err != nil {
			return notFound(err)
		}
		if err := q.SetAppHidden(ctx, store.SetAppHiddenParams{Hidden: boolInt(hidden), ID: id}); err != nil {
			return err
		}
		action := "app.show"
		if hidden {
			action = "app.hide"
		}
		return s.audit(ctx, q, a, action, authz.ResApp, id, nil)
	})
}

// audit records an action within the caller's transaction.
func (s *Service) audit(ctx context.Context, q *store.Queries, a Actor, action, resType string, resID int64, details map[string]any) error {
	d := "{}"
	if len(details) > 0 {
		d = jsonx.MustString(details)
	}
	return q.InsertAudit(ctx, store.InsertAuditParams{
		At: s.now(), ActorID: nullInt(a.ID), ActorEmail: a.Email, Action: action,
		ResourceType: resType, ResourceID: strconv.FormatInt(resID, 10), Ip: a.IP, Details: d,
	})
}

// ListAudit returns a page of audit entries, newest first.
func (s *Service) ListAudit(ctx context.Context, limit, offset int64) ([]store.AuditLog, error) {
	return s.DB.ListAudit(ctx, store.ListAuditParams{Limit: limit, Offset: offset})
}

func nullInt(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: v != 0} }
