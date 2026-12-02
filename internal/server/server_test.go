package server

import (
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/tabhishekpaul/storeboard/internal/config"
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
	if resp, _ := admin.do("POST", "/apps", url.Values{"platform": {"ios"}, "store_id": {"284882215"}, "name": {"A"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf: %d", resp.StatusCode)
	}

	post := func(c *client, path string, v url.Values) *http.Response {
		v.Set("_csrf", c.csrf)
		r, _ := c.do("POST", path, v)
		return r
	}
	for _, a := range []url.Values{
		{"platform": {"ios"}, "store_id": {"284882215"}, "name": {"Growth App"}, "attributes": {`{"team":"growth"}`}},
		{"platform": {"android"}, "store_id": {"com.example.games"}, "name": {"Games App"}, "attributes": {`{"team":"games"}`}},
	} {
		if r := post(admin, "/apps", a); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("create app: %d", r.StatusCode)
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
	_, body := ana.do("GET", "/api/v1/apps", nil)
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
