package service

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/provider"
	"github.com/tabhishekpaul/storeboard/internal/provider/appstore"
	"github.com/tabhishekpaul/storeboard/internal/provider/googleplay"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// Store providers. The provider name is also the apps.source value.
const (
	ProviderGooglePlay = "google_play"
	ProviderAppStore   = "app_store"
)

// Providers lists supported providers in display order.
var Providers = []string{ProviderGooglePlay, ProviderAppStore}

// ProviderLabel is the human name of a provider.
func ProviderLabel(p string) string {
	switch p {
	case ProviderGooglePlay:
		return "Google Play"
	case ProviderAppStore:
		return "App Store Connect"
	case "manual":
		return "Added manually"
	}
	return p
}

func providerPlatform(p string) string {
	if p == ProviderGooglePlay {
		return "android"
	}
	return "ios"
}

var (
	ErrNoSecrets     = errors.New("credential encryption is not configured")
	ErrSyncRunning   = errors.New("a store sync is already running; try again in a moment")
	ErrNotConnected  = errors.New("this store is not connected")
	errUnknownSource = errors.New("unknown store provider")
)

// SyncError is a failed sync, with a message safe to show to admins.
type SyncError struct {
	Provider string
	Err      error
}

func (e *SyncError) Error() string {
	return ProviderLabel(e.Provider) + " sync failed: " + e.Err.Error()
}
func (e *SyncError) Unwrap() error { return e.Err }

// StoreFactory builds store API clients from stored credentials. Tests
// replace it with fakes.
type StoreFactory interface {
	AppStore(c appstore.Credentials) (provider.AppLister, error)
	GooglePlay(serviceAccountJSON []byte) (provider.AppLister, error)
}

// DefaultStores talks to the real Apple and Google APIs.
type DefaultStores struct{}

func (DefaultStores) AppStore(c appstore.Credentials) (provider.AppLister, error) {
	return appstore.New(c)
}
func (DefaultStores) GooglePlay(sa []byte) (provider.AppLister, error) { return googleplay.New(sa) }

// syncMu serializes syncs (scheduler vs. "Sync now").
var syncMu sync.Mutex

// ConnectionView is a store connection without its secret.
type ConnectionView struct {
	Provider   string
	Connected  bool
	Status     string // pending, ok, error
	LastError  string
	LastSyncAt int64
	AppCount   int64
	UpdatedAt  int64
	Config     map[string]string
}

// Label returns the provider's display name.
func (c ConnectionView) Label() string { return ProviderLabel(c.Provider) }

// Connections returns every provider's state, connected or not.
func (s *Service) Connections(ctx context.Context) ([]ConnectionView, error) {
	rows, err := s.DB.ListStoreConnections(ctx)
	if err != nil {
		return nil, err
	}
	byProvider := map[string]store.StoreConnection{}
	for _, r := range rows {
		byProvider[r.Provider] = r
	}
	out := make([]ConnectionView, 0, len(Providers))
	for _, p := range Providers {
		v := ConnectionView{Provider: p, Config: map[string]string{}}
		if r, ok := byProvider[p]; ok {
			v.Connected, v.Status, v.LastError = true, r.Status, r.LastError
			v.LastSyncAt, v.AppCount, v.UpdatedAt = r.LastSyncAt.Int64, r.AppCount, r.UpdatedAt
			_ = json.Unmarshal([]byte(r.Config), &v.Config, jsonx.Lenient)
		}
		out = append(out, v)
	}
	return out, nil
}

// ConnectAppStore stores an App Store Connect API key and runs a first sync.
// Invalid keys are rejected before anything is stored.
func (s *Service) ConnectAppStore(ctx context.Context, a Actor, issuerID, keyID, p8 string) (SyncResult, error) {
	creds := appstore.Credentials{IssuerID: strings.TrimSpace(issuerID), KeyID: strings.TrimSpace(keyID), PrivateKey: strings.TrimSpace(p8)}
	if _, err := appstore.New(creds); err != nil {
		return SyncResult{}, invalid(ProviderAppStore, "%v", err)
	}
	secret, err := json.Marshal(creds)
	if err != nil {
		return SyncResult{}, err
	}
	cfg := map[string]string{"issuer_id": creds.IssuerID, "key_id": creds.KeyID}
	if err := s.saveConnection(ctx, a, ProviderAppStore, cfg, secret); err != nil {
		return SyncResult{}, err
	}
	return s.SyncProvider(ctx, a, ProviderAppStore)
}

// ConnectGooglePlay stores a service-account JSON key and runs a first sync.
func (s *Service) ConnectGooglePlay(ctx context.Context, a Actor, serviceAccountJSON string) (SyncResult, error) {
	raw := []byte(strings.TrimSpace(serviceAccountJSON))
	sa, _, err := googleplay.ParseServiceAccount(raw)
	if err != nil {
		return SyncResult{}, invalid(ProviderGooglePlay, "%v", err)
	}
	cfg := map[string]string{"client_email": sa.ClientEmail, "project_id": sa.ProjectID}
	if err := s.saveConnection(ctx, a, ProviderGooglePlay, cfg, raw); err != nil {
		return SyncResult{}, err
	}
	return s.SyncProvider(ctx, a, ProviderGooglePlay)
}

func (s *Service) saveConnection(ctx context.Context, a Actor, p string, cfg map[string]string, secret []byte) error {
	if s.Secrets == nil {
		return ErrNoSecrets
	}
	sealed, err := s.Secrets.Seal(secret, []byte(p))
	if err != nil {
		return err
	}
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		if err := q.UpsertStoreConnection(ctx, store.UpsertStoreConnectionParams{
			Provider: p, Config: jsonx.MustString(cfg), Secret: sealed, CreatedBy: nullInt(a.ID), Now: s.now(),
		}); err != nil {
			return err
		}
		// Audit the non-secret config only.
		return s.audit(ctx, q, a, "store.connect", authz.ResSettings, 0, map[string]any{"provider": p, "config": cfg})
	})
}

// Disconnect deletes a provider's credentials. Synced apps are kept.
func (s *Service) Disconnect(ctx context.Context, a Actor, p string) error {
	if !isProvider(p) {
		return errUnknownSource
	}
	return s.DB.InTx(ctx, func(q *store.Queries) error {
		if err := q.DeleteStoreConnection(ctx, p); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "store.disconnect", authz.ResSettings, 0, map[string]any{"provider": p})
	})
}

func isProvider(p string) bool { return p == ProviderGooglePlay || p == ProviderAppStore }

// SyncResult summarizes one provider sync.
type SyncResult struct {
	Provider string
	Seen     int
	Added    int
	Removed  int64
}

// Summary is a one-line human description of the result.
func (r SyncResult) Summary() string {
	msg := fmt.Sprintf("%s: %d %s found", ProviderLabel(r.Provider), r.Seen, plural(r.Seen, "app", "apps"))
	if r.Added > 0 {
		msg += fmt.Sprintf(", %d new", r.Added)
	}
	if r.Removed > 0 {
		msg += fmt.Sprintf(", %d no longer listed", r.Removed)
	}
	return msg + "."
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (s *Service) lister(conn store.StoreConnection) (provider.AppLister, error) {
	if s.Secrets == nil {
		return nil, ErrNoSecrets
	}
	raw, err := s.Secrets.Open(conn.Secret, []byte(conn.Provider))
	if err != nil {
		return nil, err
	}
	stores := s.Stores
	if stores == nil {
		stores = DefaultStores{}
	}
	switch conn.Provider {
	case ProviderAppStore:
		var c appstore.Credentials
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		return stores.AppStore(c)
	case ProviderGooglePlay:
		return stores.GooglePlay(raw)
	}
	return nil, errUnknownSource
}

// SyncProvider pulls the app list for one provider and upserts it.
func (s *Service) SyncProvider(ctx context.Context, a Actor, p string) (SyncResult, error) {
	res := SyncResult{Provider: p}
	if !isProvider(p) {
		return res, errUnknownSource
	}
	if !syncMu.TryLock() {
		return res, ErrSyncRunning
	}
	defer syncMu.Unlock()

	conn, err := s.DB.GetStoreConnection(ctx, p)
	if err != nil {
		return res, ErrNotConnected
	}
	now := s.now()
	fail := func(err error) (SyncResult, error) {
		if dbErr := s.DB.SetStoreConnectionResult(ctx, store.SetStoreConnectionResultParams{
			Status: "error", LastError: err.Error(), LastSyncAt: nullInt(now), AppCount: conn.AppCount, Provider: p,
		}); dbErr != nil {
			s.Log.Error("record sync failure", "err", dbErr)
		}
		return res, &SyncError{Provider: p, Err: err}
	}

	lister, err := s.lister(conn)
	if err != nil {
		return fail(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	apps, err := lister.ListApps(cctx)
	if err != nil {
		return fail(err)
	}

	err = s.DB.InTx(ctx, func(q *store.Queries) error {
		for _, app := range apps {
			if app.StoreID == "" || app.Platform != providerPlatform(p) {
				continue
			}
			row, err := q.UpsertSyncedApp(ctx, store.UpsertSyncedAppParams{
				Platform: app.Platform, StoreID: app.StoreID, Name: app.Name,
				BundleID: app.BundleID, ExternalID: app.ExternalID, Source: p, Now: now,
			})
			if err != nil {
				return err
			}
			res.Seen++
			if row.CreatedAt == now {
				res.Added++
			}
		}
		res.Removed, err = q.MarkMissingAppsRemoved(ctx, store.MarkMissingAppsRemovedParams{SyncTime: nullInt(now), Source: p})
		if err != nil {
			return err
		}
		if err := q.SetStoreConnectionResult(ctx, store.SetStoreConnectionResultParams{
			Status: "ok", LastError: "", LastSyncAt: nullInt(now), AppCount: int64(res.Seen), Provider: p,
		}); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "store.sync", authz.ResSettings, 0, map[string]any{
			"provider": p, "seen": res.Seen, "added": res.Added, "removed": res.Removed,
		})
	})
	if err != nil {
		return res, err
	}
	return res, nil
}

// SyncAll syncs every connected provider, collecting per-provider errors.
func (s *Service) SyncAll(ctx context.Context, a Actor) ([]SyncResult, error) {
	conns, err := s.DB.ListStoreConnections(ctx)
	if err != nil {
		return nil, err
	}
	var results []SyncResult
	var errs []error
	for _, c := range conns {
		r, err := s.SyncProvider(ctx, a, c.Provider)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		results = append(results, r)
	}
	return results, errors.Join(errs...)
}
