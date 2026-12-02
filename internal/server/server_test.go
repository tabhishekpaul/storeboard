package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/tabhishekpaul/storeboard/internal/config"
	"github.com/tabhishekpaul/storeboard/internal/provider"
	"github.com/tabhishekpaul/storeboard/internal/provider/appstore"
	"github.com/tabhishekpaul/storeboard/internal/secrets"
	"github.com/tabhishekpaul/storeboard/internal/service"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

type client struct {
	t       *testing.T
	app     *fiber.App
	cookies map[string]string
	csrf    string
}

func newApp(t *testing.T) (*fiber.App, *service.Service) {
	t.Helper()
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, err := service.New(ctx, db, log, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Auth.LoginRateLimit = 1000
	return New(cfg, svc, log), svc
}

func (c *client) do(method, path string, form url.Values) (*http.Response, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range c.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp, err := c.app.Test(req)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, ck := range resp.Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck.Value
		}
	}
	b, _ := io.ReadAll(resp.Body)
	if m := regexp.MustCompile(`name="_csrf" value="([^"]+)"`).FindSubmatch(b); m != nil {
		c.csrf = string(m[1])
	}
	return resp, string(b)
}

func TestEndToEnd(t *testing.T) {
	runBackground = func(f func()) { f() }
	t.Cleanup(func() { runBackground = func(f func()) { go f() } })
	app, svc := newApp(t)
	admin := &client{t: t, app: app, cookies: map[string]string{}}

	// Before setup, everything redirects to /setup.
	if resp, _ := admin.do("GET", "/", nil); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/setup" {
		t.Fatalf("pre-setup: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ := admin.do("POST", "/setup", url.Values{"email": {"root@example.com"}, "name": {"Root"}, "password": {"root password 123"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup: %d", resp.StatusCode)
	}
	if resp, _ := admin.do("GET", "/", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("dashboard: %d", resp.StatusCode)
	}

	// State-changing requests without the CSRF token are rejected.
	if resp, _ := admin.do("POST", "/apps/sync", url.Values{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf: %d", resp.StatusCode)
	}

	post := func(c *client, path string, v url.Values) *http.Response {
		v.Set("_csrf", c.csrf)
		r, _ := c.do("POST", path, v)
		return r
	}

	// Connect App Store Connect (fake API) through the integrations page.
	box, err := secrets.Load("", filepath.Join(t.TempDir(), "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	svc.Secrets = box
	svc.Stores = fakeStores{apps: []provider.App{
		{Platform: "ios", StoreID: "111111", BundleID: "com.ex.growth", Name: "Growth App"},
		{Platform: "ios", StoreID: "222222", BundleID: "com.ex.games", Name: "Games App"},
	}}
	if _, body := admin.do("GET", "/admin/integrations", nil); !strings.Contains(body, "App Store Connect") {
		t.Fatal("integrations page missing provider")
	}
	if r := post(admin, "/admin/integrations/app_store", url.Values{"issuer_id": {"iss"}, "key_id": {"KID"}, "private_key": {"nope"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad key: %d", r.StatusCode)
	}
	if r := post(admin, "/admin/integrations/app_store", url.Values{"issuer_id": {"iss"}, "key_id": {"KID"}, "private_key": {testP8(t)}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("connect: %d", r.StatusCode)
	}
	apps, _ := svc.ListApps(t.Context())
	if len(apps) != 2 {
		t.Fatalf("synced apps = %d", len(apps))
	}

	// The connect flow also checked every listing.
	_, body := admin.do("GET", "/apps/"+strconv.FormatInt(apps[0].ID, 10), nil)
	for _, want := range []string{"Listing score", "What to improve", "keyword_spaces", "Keywords"} {
		if want == "keyword_spaces" {
			want = "spent on spaces around commas"
		}
		if !strings.Contains(body, want) {
			t.Fatalf("listing page missing %q", want)
		}
	}
	if _, body := admin.do("GET", "/apps", nil); !strings.Contains(body, `class="score-dot`) {
		t.Fatal("apps list missing listing score")
	}
	if r := post(admin, "/apps/"+strconv.FormatInt(apps[0].ID, 10)+"/listing/sync", url.Values{}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("listing sync: %d", r.StatusCode)
	}

	// Set team attributes inline (htmx fragment endpoints).
	for _, a := range apps {
		team := map[string]string{"111111": "growth", "222222": "games"}[a.StoreID]
		path := "/apps/" + strconv.FormatInt(a.ID, 10) + "/attributes"
		r := post(admin, path, url.Values{"attributes": {`{"team":"` + team + `"}`}})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("set attributes: %d", r.StatusCode)
		}
	}

	if r := post(admin, "/admin/users", url.Values{
		"email": {"ana@example.com"}, "name": {"Ana"}, "password": {"analyst password 1"},
		"roles": {"analyst"}, "attributes": {`{"team":"growth"}`},
	}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create user: %d", r.StatusCode)
	}
	if r := post(admin, "/admin/policies", url.Values{
		"name": {"own-team"}, "effect": {"deny"}, "actions": {"apps:*"}, "resources": {"app"},
		"condition": {`{"all":[{"exists":"$resource.team"},{"not":{"eq":["$subject.team","$resource.team"]}}]}`},
	}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create policy: %d", r.StatusCode)
	}
	if n := len(svc.Authz.Policies()); n != 1 {
		t.Fatalf("policies loaded = %d", n)
	}

	// The analyst sees only their team's app (ABAC), and no admin pages (RBAC).
	ana := &client{t: t, app: app, cookies: map[string]string{}}
	if r, _ := ana.do("POST", "/login", url.Values{"email": {"ana@example.com"}, "password": {"analyst password 1"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", r.StatusCode)
	}
	_, body = ana.do("GET", "/api/v1/apps", nil)
	var out struct {
		Apps []struct {
			Name string `json:"name"`
		} `json:"apps"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	if len(out.Apps) != 1 || out.Apps[0].Name != "Growth App" {
		t.Fatalf("analyst apps = %+v", out.Apps)
	}
	for _, a := range apps {
		want := map[string]int{"111111": http.StatusOK, "222222": http.StatusForbidden}[a.StoreID]
		if r, _ := ana.do("GET", "/apps/"+strconv.FormatInt(a.ID, 10), nil); r.StatusCode != want {
			t.Fatalf("analyst listing %s: %d, want %d", a.StoreID, r.StatusCode, want)
		}
	}
	if r, _ := ana.do("GET", "/admin/users", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("analyst admin access: %d", r.StatusCode)
	}

	// Last-admin guard surfaces as a flash, not a crash.
	if r := post(admin, "/admin/users/1/disable", url.Values{}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable last admin: %d", r.StatusCode)
	}
	if _, body := admin.do("GET", "/admin/users/1", nil); !strings.Contains(body, "least one enabled admin must remain") {
		t.Fatal("expected last-admin flash message")
	}

	// Analysts can't edit apps or open integrations.
	if r, _ := ana.do("GET", "/admin/integrations", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("analyst integrations: %d", r.StatusCode)
	}

	// Cross-origin POSTs are blocked even with a valid token.
	req := httptest.NewRequest("POST", "/logout", strings.NewReader("_csrf="+admin.csrf))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	for k, v := range admin.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	if r, _ := app.Test(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", r.StatusCode)
	}
}

type fakeLister []provider.App

func (f fakeLister) ListApps(context.Context) ([]provider.App, error) { return f, nil }
func (f fakeLister) FetchListing(_ context.Context, app provider.App) (provider.AppListing, error) {
	return provider.AppListing{DefaultLocale: "en-US", Version: "1.0", Localizations: []provider.Localization{{
		Locale: "en-US", Title: app.StoreID + " Planner", Subtitle: "Plan it", Keywords: "plan, meals,app",
		Description: "Short.",
	}}}, nil
}

type fakeStores struct{ apps []provider.App }

func (f fakeStores) AppStore(appstore.Credentials) (provider.Store, error) {
	return fakeLister(f.apps), nil
}
func (f fakeStores) GooglePlay([]byte) (provider.Store, error) { return fakeLister(nil), nil }

func testP8(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}
