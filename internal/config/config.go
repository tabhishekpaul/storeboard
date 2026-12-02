// Package config loads Storeboard's runtime configuration from an optional
// JSON file (decoded strictly with encoding/json/v2) plus environment
// variable overrides.
package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/jsonx"
)

// Config is the full runtime configuration.
type Config struct {
	Server   Server   `json:"server"`
	Database Database `json:"database"`
	Auth     Auth     `json:"auth"`
	Secrets  Secrets  `json:"secrets,omitzero"`
	Sync     Sync     `json:"sync,omitzero"`
	Log      Log      `json:"log"`
}

// Secrets configures encryption of stored store credentials. The key is
// read from STOREBOARD_SECRET_KEY (base64, 32 bytes) or KeyFile, which is
// created on first start. Default KeyFile: secret.key next to the database.
type Secrets struct {
	KeyFile string `json:"key_file,omitzero"`
}

// Sync configures background store syncs.
type Sync struct {
	Interval jsonx.Duration `json:"interval,omitzero"` // default 6h; minimum 15m
}

// Server configures the HTTP listener.
type Server struct {
	Addr string `json:"addr"`
	// TrustedProxies lists proxy IPs/CIDRs whose X-Forwarded-For is honored.
	TrustedProxies []string `json:"trusted_proxies,omitzero"`
}

// Database configures SQLite.
type Database struct {
	Path string `json:"path"`
}

// Auth configures sessions and login.
type Auth struct {
	SessionTTL     jsonx.Duration `json:"session_ttl"`
	SecureCookies  bool           `json:"secure_cookies"`
	LoginRateLimit int            `json:"login_rate_limit"` // attempts per minute per IP
}

// Log configures slog output.
type Log struct {
	Level  string `json:"level"`  // debug, info, warn, error
	Format string `json:"format"` // text or json
}

// Default returns the built-in defaults.
func Default() Config {
	return Config{
		Server:   Server{Addr: ":3000"},
		Database: Database{Path: "data/storeboard.db"},
		Auth: Auth{
			SessionTTL:     jsonx.Duration(7 * 24 * time.Hour),
			LoginRateLimit: 10,
		},
		Sync: Sync{Interval: jsonx.Duration(6 * time.Hour)},
		Log:  Log{Level: "info", Format: "text"},
	}
}

// SecretKeyFile returns the configured key file or the default next to
// the database.
func (c Config) SecretKeyFile() string {
	if c.Secrets.KeyFile != "" {
		return c.Secrets.KeyFile
	}
	return filepath.Join(filepath.Dir(c.Database.Path), "secret.key")
}

// Load reads path (if it exists) over the defaults, then applies
// STOREBOARD_* environment overrides. A missing file is not an error.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return cfg, err
		default:
			if err := json.Unmarshal(data, &cfg, jsonx.Strict); err != nil {
				return cfg, fmt.Errorf("config %s: %w", path, err)
			}
		}
	}
	if err := applyEnv(&cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.Validate()
}

func applyEnv(c *Config) error {
	if v := os.Getenv("STOREBOARD_ADDR"); v != "" {
		c.Server.Addr = v
	}
	if v := os.Getenv("STOREBOARD_DB"); v != "" {
		c.Database.Path = v
	}
	if v := os.Getenv("STOREBOARD_SECURE_COOKIES"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("STOREBOARD_SECURE_COOKIES: %w", err)
		}
		c.Auth.SecureCookies = b
	}
	if v := os.Getenv("STOREBOARD_LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
	if v := os.Getenv("STOREBOARD_LOG_FORMAT"); v != "" {
		c.Log.Format = v
	}
	return nil
}

// Validate checks invariants.
func (c Config) Validate() error {
	var errs []error
	if c.Server.Addr == "" {
		errs = append(errs, errors.New("server.addr is required"))
	}
	if c.Database.Path == "" {
		errs = append(errs, errors.New("database.path is required"))
	}
	if c.Auth.SessionTTL.Std() < time.Minute {
		errs = append(errs, errors.New("auth.session_ttl must be at least 1m"))
	}
	if c.Sync.Interval.Std() < 15*time.Minute {
		errs = append(errs, errors.New("sync.interval must be at least 15m"))
	}
	if c.Auth.LoginRateLimit < 1 {
		errs = append(errs, errors.New("auth.login_rate_limit must be >= 1"))
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		errs = append(errs, fmt.Errorf("log.format %q: want text or json", c.Log.Format))
	}
	return errors.Join(errs...)
}
