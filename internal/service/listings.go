package service

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/aso"
	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/provider"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// listingMu serializes bulk listing syncs.
var listingMu sync.Mutex

// ListingView is an app's synced listing with its quality check.
type ListingView struct {
	App         AppView
	Listings    []aso.Listing // one per locale, sorted with the default first
	Reports     []aso.Report  // aligned with Listings
	AppFindings []aso.Finding
	Score       int
	SyncedAt    int64
}

// Synced reports whether the listing has been fetched at least once.
func (v ListingView) Synced() bool { return v.App.ListingSyncedAt.Valid && v.App.ListingScore.Valid }

// Locale returns the index of a locale in Listings, or the default (0).
func (v ListingView) Locale(locale string) int {
	for i, l := range v.Listings {
		if l.Locale == locale {
			return i
		}
	}
	return 0
}

func toASO(platform string, l store.Listing) aso.Listing {
	return aso.Listing{
		Platform: platform, Locale: l.Locale, Title: l.Title, Subtitle: l.Subtitle,
		Description: l.Description, Keywords: l.Keywords, PromoText: l.PromoText, WhatsNew: l.WhatsNew,
	}
}

// Listing loads an app's listing and runs the quality check.
func (s *Service) Listing(ctx context.Context, appID int64) (ListingView, error) {
	app, err := s.GetApp(ctx, appID)
	if err != nil {
		return ListingView{}, err
	}
	rows, err := s.DB.ListListings(ctx, appID)
	if err != nil {
		return ListingView{}, err
	}
	v := ListingView{App: app, SyncedAt: app.ListingSyncedAt.Int64}
	for _, r := range rows {
		l := toASO(app.Platform, r)
		if r.Locale == app.DefaultLocale {
			v.Listings = append([]aso.Listing{l}, v.Listings...)
		} else {
			v.Listings = append(v.Listings, l)
		}
	}
	if len(rows) > 0 {
		v.Reports, v.AppFindings = aso.CheckApp(v.Listings, app.DefaultLocale)
		v.Score = aso.AppScore(v.Reports, v.AppFindings, app.DefaultLocale)
	}
	return v, nil
}

// SyncListing fetches one app's live listing from its store and re-scores it.
func (s *Service) SyncListing(ctx context.Context, a Actor, appID int64) (ListingView, error) {
	app, err := s.GetApp(ctx, appID)
	if err != nil {
		return ListingView{}, err
	}
	if !isProvider(app.Source) {
		return ListingView{}, invalid("listing", "this app isn't linked to a store account")
	}
	conn, err := s.DB.GetStoreConnection(ctx, app.Source)
	if err != nil {
		return ListingView{}, ErrNotConnected
	}
	now := s.now()
	fail := func(err error) (ListingView, error) {
		if dbErr := s.DB.SetAppListingError(ctx, store.SetAppListingErrorParams{
			Error: err.Error(), SyncedAt: nullInt(now), ID: appID,
		}); dbErr != nil {
			s.Log.Error("record listing failure", "err", dbErr)
		}
		return ListingView{}, &SyncError{Provider: app.Source, Err: err}
	}
	client, err := s.storeClient(conn)
	if err != nil {
		return fail(err)
	}
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	listing, err := client.FetchListing(cctx, provider.App{
		Platform: app.Platform, StoreID: app.StoreID, BundleID: app.BundleID, ExternalID: app.ExternalID,
	})
	if err != nil {
		return fail(err)
	}

	asoListings := make([]aso.Listing, 0, len(listing.Localizations))
	for _, l := range listing.Localizations {
		asoListings = append(asoListings, aso.Listing{
			Platform: app.Platform, Locale: l.Locale, Title: l.Title, Subtitle: l.Subtitle,
			Description: l.Description, Keywords: l.Keywords, PromoText: l.PromoText, WhatsNew: l.WhatsNew,
		})
	}
	reports, appFindings := aso.CheckApp(asoListings, listing.DefaultLocale)
	score := aso.AppScore(reports, appFindings, listing.DefaultLocale)

	err = s.DB.InTx(ctx, func(q *store.Queries) error {
		if err := q.DeleteListings(ctx, appID); err != nil {
			return err
		}
		for _, l := range listing.Localizations {
			if l.Locale == "" {
				continue
			}
			if err := q.InsertListing(ctx, store.InsertListingParams{
				AppID: appID, Locale: l.Locale, Title: l.Title, Subtitle: l.Subtitle, Description: l.Description,
				Keywords: l.Keywords, PromoText: l.PromoText, WhatsNew: l.WhatsNew, SyncedAt: now,
			}); err != nil {
				return err
			}
		}
		if err := q.SetAppListingResult(ctx, store.SetAppListingResultParams{
			DefaultLocale: listing.DefaultLocale, LiveVersion: listing.Version,
			SyncedAt: nullInt(now), Score: sql.NullInt64{Int64: int64(score), Valid: true}, ID: appID,
		}); err != nil {
			return err
		}
		return s.audit(ctx, q, a, "listing.sync", authz.ResApp, appID, map[string]any{
			"locales": len(listing.Localizations), "score": score, "version": listing.Version,
		})
	})
	if err != nil {
		return ListingView{}, err
	}
	return s.Listing(ctx, appID)
}

// SyncAllListings refreshes listings for every visible, store-linked app.
// Per-app failures are recorded on the app and summarized in the error.
func (s *Service) SyncAllListings(ctx context.Context, a Actor) (ok int, err error) {
	if !listingMu.TryLock() {
		return 0, ErrSyncRunning
	}
	defer listingMu.Unlock()
	apps, err := s.DB.ListApps(ctx)
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, app := range apps {
		if app.RemovedAt.Valid || app.Hidden == 1 || !isProvider(app.Source) {
			continue
		}
		if _, err := s.DB.GetStoreConnection(ctx, app.Source); err != nil {
			continue // store disconnected
		}
		if _, err := s.SyncListing(ctx, a, app.ID); err != nil {
			errs = append(errs, errors.New(app.Name+": "+err.Error()))
			continue
		}
		ok++
	}
	if len(errs) > 0 {
		return ok, errors.New(strconv.Itoa(len(errs)) + " listing sync(s) failed: " + errors.Join(errs...).Error())
	}
	return ok, nil
}
