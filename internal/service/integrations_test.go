package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/provider"
	"github.com/tabhishekpaul/storeboard/internal/provider/appstore"
	"github.com/tabhishekpaul/storeboard/internal/secrets"
)

type fakeLister struct {
	apps       []provider.App
	err        error
	listing    provider.AppListing
	listingErr error
}

func (f *fakeLister) ListApps(context.Context) ([]provider.App, error) { return f.apps, f.err }
func (f *fakeLister) FetchListing(context.Context, provider.App) (provider.AppListing, error) {
	return f.listing, f.listingErr
}

type fakeStores struct {
	ios     *fakeLister
	gotCred appstore.Credentials
}

func (f *fakeStores) AppStore(c appstore.Credentials) (provider.Store, error) {
	f.gotCred = c
	return f.ios, nil
}
func (f *fakeStores) GooglePlay([]byte) (provider.Store, error) { return nil, errors.New("unused") }

func p8(t *testing.T) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestAppStoreConnectAndSync(t *testing.T) {
	ctx := t.Context()
	s := newTestService(t)
	root := setup(t, s)
	a := Actor{ID: root.ID, Perms: []string{"*"}}
	box, err := secrets.Load("", filepath.Join(t.TempDir(), "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	s.Secrets = box
	fake := &fakeStores{ios: &fakeLister{apps: []provider.App{
		{Platform: "ios", StoreID: "111", BundleID: "com.ex.one", Name: "One"},
		{Platform: "ios", StoreID: "222", BundleID: "com.ex.two", Name: "Two"},
		{Platform: "android", StoreID: "com.wrong", Name: "Ignored: wrong platform"},
	}}}
	s.Stores = fake

	// Invalid keys are rejected before anything is stored.
	if _, err := s.ConnectAppStore(ctx, a, "iss", "KEY", "garbage"); err == nil {
		t.Fatal("bad key accepted")
	}
	key := p8(t)
	res, err := s.ConnectAppStore(ctx, a, " iss ", "KEY", key)
	if err != nil {
		t.Fatal(err)
	}
	if res.Seen != 2 || res.Added != 2 || fake.gotCred.IssuerID != "iss" {
		t.Fatalf("first sync %+v cred=%+v", res, fake.gotCred.IssuerID)
	}

	// The private key is encrypted at rest.
	conn, err := s.DB.GetStoreConnection(ctx, ProviderAppStore)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(conn.Secret, []byte("PRIVATE KEY")) || strings.Contains(conn.Config, "PRIVATE") {
		t.Fatal("credentials stored in plaintext")
	}

	// Give app 111 an ABAC attribute; it must survive re-syncs.
	apps, _ := s.ListApps(ctx)
	if err := s.UpdateAppAttributes(ctx, a, apps[0].ID, map[string]any{"team": "growth"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateAppAttributes(ctx, a, apps[0].ID, map[string]any{"platform": "x"}); err == nil {
		t.Fatal("derived attribute accepted")
	}

	// Second sync: 111 renamed, 222 gone, 333 new.
	later := time.Now().Add(time.Hour)
	s.Now = func() time.Time { return later }
	fake.ios.apps = []provider.App{
		{Platform: "ios", StoreID: "111", BundleID: "com.ex.one", Name: "One Renamed"},
		{Platform: "ios", StoreID: "333", BundleID: "com.ex.three", Name: "Three"},
	}
	res, err = s.SyncProvider(ctx, a, ProviderAppStore)
	if err != nil {
		t.Fatal(err)
	}
	if res.Seen != 2 || res.Added != 1 || res.Removed != 1 {
		t.Fatalf("second sync %+v", res)
	}
	apps, _ = s.ListApps(ctx)
	byID := map[string]AppView{}
	for _, ap := range apps {
		byID[ap.StoreID] = ap
	}
	if byID["111"].Name != "One Renamed" || byID["111"].Attrs["team"] != "growth" {
		t.Fatalf("rename/attrs lost: %+v", byID["111"])
	}
	if !byID["222"].Removed() || byID["333"].Removed() {
		t.Fatal("removed flags wrong")
	}

	// Failures are recorded on the connection and returned as SyncError.
	fake.ios.err = &provider.APIError{Provider: "App Store Connect", Status: 401, Message: "bad key"}
	_, err = s.SyncProvider(ctx, a, ProviderAppStore)
	var se *SyncError
	if !errors.As(err, &se) {
		t.Fatalf("want SyncError, got %v", err)
	}
	conns, _ := s.Connections(ctx)
	for _, c := range conns {
		if c.Provider == ProviderAppStore && (c.Status != "error" || !strings.Contains(c.LastError, "bad key") || c.AppCount != 2) {
			t.Fatalf("connection after failure: %+v", c)
		}
		if c.Provider == ProviderGooglePlay && c.Connected {
			t.Fatal("google play should not be connected")
		}
	}

	// Disconnect keeps the apps.
	if err := s.Disconnect(ctx, a, ProviderAppStore); err != nil {
		t.Fatal(err)
	}
	if apps, _ := s.ListApps(ctx); len(apps) != 3 {
		t.Fatalf("apps after disconnect = %d", len(apps))
	}
	if _, err := s.SyncProvider(ctx, a, ProviderAppStore); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("sync after disconnect: %v", err)
	}
}

func TestConnectWithoutSecrets(t *testing.T) {
	s := newTestService(t)
	root := setup(t, s)
	_, err := s.ConnectAppStore(t.Context(), Actor{ID: root.ID, Perms: []string{"*"}}, "i", "k", p8(t))
	if !errors.Is(err, ErrNoSecrets) {
		t.Fatalf("got %v", err)
	}
}
