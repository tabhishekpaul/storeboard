package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadMissingFileUsesDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != ":3000" || cfg.Auth.SessionTTL.Std() != 7*24*time.Hour {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestLoadOverridesAndDuration(t *testing.T) {
	p := write(t, `{"server":{"addr":":8080"},"auth":{"session_ttl":"12h","secure_cookies":true,"login_rate_limit":5}}`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != ":8080" || cfg.Auth.SessionTTL.Std() != 12*time.Hour || !cfg.Auth.SecureCookies {
		t.Fatalf("got %+v", cfg)
	}
	if cfg.Database.Path != "data/storeboard.db" {
		t.Fatalf("unset field lost its default: %q", cfg.Database.Path)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	p := write(t, `{"server":{"adr":":8080"}}`)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "adr") {
		t.Fatalf("want unknown-member error mentioning adr, got %v", err)
	}
}

func TestEnvOverride(t *testing.T) {
	t.Setenv("STOREBOARD_ADDR", ":9999")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Addr != ":9999" {
		t.Fatalf("addr = %q", cfg.Server.Addr)
	}
}
