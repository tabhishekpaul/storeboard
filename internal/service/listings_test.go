package service

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/tabhishekpaul/storeboard/internal/provider"
	"github.com/tabhishekpaul/storeboard/internal/secrets"
)

func TestSyncListing(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	root := setup(t, s)
	a := Actor{ID: root.ID, Perms: []string{"*"}}
	s.Secrets, _ = secrets.Load("", filepath.Join(t.TempDir(), "k"))
	fake := &fakeStores{ios: &fakeLister{apps: []provider.App{{Platform: "ios", StoreID: "111", Name: "One"}}}}
	s.Stores = fake
	if _, err := s.ConnectAppStore(ctx, a, "iss", "KEY", p8(t)); err != nil {
		t.Fatal(err)
	}
	apps, _ := s.ListApps(ctx)
	id := apps[0].ID

	// Never synced yet.
	v, err := s.Listing(ctx, id)
	if err != nil || v.Synced() || len(v.Listings) != 0 {
		t.Fatalf("before sync: %+v %v", v, err)
	}

	fake.ios.listing = provider.AppListing{DefaultLocale: "en-US", Version: "2.1", Localizations: []provider.Localization{
		{Locale: "de-DE", Title: "Eins", Subtitle: "Planer", Keywords: "a,b"},
		{Locale: "en-US", Title: "One: Meal Planner", Subtitle: "Recipes & lists", Keywords: "meal, planner,app", Description: "Short."},
	}}
	v, err = s.SyncListing(ctx, a, id)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Synced() || len(v.Listings) != 2 || v.Listings[0].Locale != "en-US" || v.App.LiveVersion != "2.1" {
		t.Fatalf("after sync: synced=%v listings=%+v version=%q", v.Synced(), v.Listings, v.App.LiveVersion)
	}
	if v.Score <= 0 || v.Score >= 90 || int64(v.Score) != v.App.ListingScore.Int64 {
		t.Fatalf("score %d cached %v", v.Score, v.App.ListingScore)
	}
	if len(v.Reports) != 2 || len(v.Reports[0].Keywords) != 3 {
		t.Fatalf("reports %+v", v.Reports)
	}

	// Re-sync replaces locales.
	fake.ios.listing.Localizations = fake.ios.listing.Localizations[1:]
	if v, _ = s.SyncListing(ctx, a, id); len(v.Listings) != 1 {
		t.Fatalf("stale locales kept: %d", len(v.Listings))
	}

	// Failures are recorded on the app and keep the last good listing.
	fake.ios.listingErr = errors.New("boom")
	if _, err := s.SyncListing(ctx, a, id); err == nil {
		t.Fatal("want error")
	}
	v, _ = s.Listing(ctx, id)
	if v.App.ListingError != "boom" || len(v.Listings) != 1 {
		t.Fatalf("after failure: err=%q listings=%d", v.App.ListingError, len(v.Listings))
	}

	fake.ios.listingErr = nil
	if n, err := s.SyncAllListings(ctx, a); err != nil || n != 1 {
		t.Fatalf("sync all: %d %v", n, err)
	}
	if v, _ = s.Listing(ctx, id); v.App.ListingError != "" {
		t.Fatal("error not cleared after a good sync")
	}
}
