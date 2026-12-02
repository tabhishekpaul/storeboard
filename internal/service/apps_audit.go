package service

import (
	"context"
	"database/sql"
	"regexp"
	"strconv"
	"strings"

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
	return authz.Resource{Type: authz.ResApp, ID: strconv.FormatInt(a.ID, 10), Attrs: withPlatform(a.Attrs, a.Platform)}
}

// withPlatform exposes the platform column as a resource attribute too, so
// policies can match on $resource.platform.
func withPlatform(attrs map[string]any, platform string) map[string]any {
	m := make(map[string]any, len(attrs)+1)
	for k, v := range attrs {
		m[k] = v
	}
	m["platform"] = platform
	return m
}

var (
	appleIDRe     = regexp.MustCompile(`^[0-9]{6,12}$`)
	androidPkgRe  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$`)
	errBadPlatfrm = invalid("platform", "must be ios or android")
)

// AppInput is the editable part of an app.
type AppInput struct {
	Platform string
	StoreID  string
	Name     string
	Attrs    map[string]any
}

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

// CreateApp starts tracking an app.
func (s *Service) CreateApp(ctx context.Context, a Actor, in AppInput) (store.App, error) {
	in.StoreID = strings.TrimSpace(in.StoreID)
	in.Name = strings.TrimSpace(in.Name)
	switch in.Platform {
	case "ios":
		if !appleIDRe.MatchString(in.StoreID) {
			return store.App{}, invalid("store_id", "Apple app IDs are numeric, e.g. 284882215")
		}
	case "android":
		if !androidPkgRe.MatchString(in.StoreID) {
			return store.App{}, invalid("store_id", "Android package names look like com.example.app")
		}
	default:
		return store.App{}, errBadPlatfrm
	}
	if in.Name == "" {
		return store.App{}, invalid("name", "is required")
	}
	var app store.App
	err := s.DB.InTx(ctx, func(q *store.Queries) error {
		var err error
		app, err = q.CreateApp(ctx, store.CreateAppParams{
			Platform: in.Platform, StoreID: in.StoreID, Name: in.Name,
			Attributes: attrsString(in.Attrs), CreatedBy: nullInt(a.ID), CreatedAt: s.now(),
		})
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return invalid("store_id", "this app is already tracked")
			}
			return err
		}
		return s.audit(ctx, q, a, "app.create", authz.ResApp, app.ID, map[string]any{"platform": in.Platform, "store_id": in.StoreID})
	})
	return app, err
}

// DeleteApp stops tracking an app.
func (s *Service) DeleteApp(ctx context.Context, a Actor, id int64) error {
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		app, err := q.GetApp(ctx, id)
		if err != nil {
			return notFound(err)
		}
		if err := q.DeleteApp(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "app.delete", authz.ResApp, id, map[string]any{"name": app.Name})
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
