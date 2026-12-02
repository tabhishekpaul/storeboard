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
	"strconv"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/jsonx"
)

// Config is the full runtime configuration.
type Config struct {
	Server   Server   `json:"server"`
	Database Database `json:"database"`
	Auth     Auth     `json:"auth"`
	Log      Log      `json:"log"`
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
		Log: Log{Level: "info", Format: "text"},
	}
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
