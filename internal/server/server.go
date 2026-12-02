// Package server builds the Fiber application: middleware, routes and
// handlers. Handlers authorize every request through the authz engine
// before calling the service layer.
package server

import (
	"encoding/json/v2"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/compress"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/gofiber/fiber/v3/middleware/limiter"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"github.com/gofiber/fiber/v3/middleware/static"

	"github.com/tabhishekpaul/storeboard/internal/config"
	"github.com/tabhishekpaul/storeboard/internal/jsonx"
	"github.com/tabhishekpaul/storeboard/internal/service"
	"github.com/tabhishekpaul/storeboard/internal/view"
	"github.com/tabhishekpaul/storeboard/web"
)

// csp allows only same-origin scripts and styles (no inline code). Alpine
// runs as its CSP build; htmx is configured not to inject styles or eval.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; " +
	"img-src 'self' data: https://*.mzstatic.com https://play-lh.googleusercontent.com; " +
	"font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; " +
	"base-uri 'none'; object-src 'none'"

// Server holds handler dependencies.
type Server struct {
	cfg       config.Config
	svc       *service.Service
	log       *slog.Logger
	setupDone atomic.Bool
}

// New builds the Fiber app.
func New(cfg config.Config, svc *service.Service, log *slog.Logger) *fiber.App {
	s := &Server{cfg: cfg, svc: svc, log: log}
	view.AssetVersion = web.Version()

	app := fiber.New(fiber.Config{
		AppName:      "storeboard",
		ErrorHandler: s.errorHandler,
		BodyLimit:    1 << 20,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
		// encoding/json/v2 for every c.JSON / c.Bind().JSON.
		JSONEncoder: func(v any) ([]byte, error) { return json.Marshal(v) },
		JSONDecoder: func(b []byte, v any) error { return json.Unmarshal(b, v, jsonx.Strict) },
		TrustProxy:  len(cfg.Server.TrustedProxies) > 0,
		TrustProxyConfig: fiber.TrustProxyConfig{
			Proxies: cfg.Server.TrustedProxies,
		},
		ProxyHeader: proxyHeader(cfg),
	})

	app.Use(recover.New())
	app.Use(requestid.New())
	app.Use(s.accessLog)
	app.Use(helmet.New(helmet.Config{
		ContentSecurityPolicy: csp,
		XFrameOptions:         "DENY",
		ReferrerPolicy:        "same-origin",
		PermissionPolicy:      "camera=(), microphone=(), geolocation=()",
		HSTSMaxAge:            hstsMaxAge(cfg),
	}))
	app.Use(compress.New())

	app.Use("/static", static.New("", static.Config{
		FS:            web.Static,
		MaxAge:        365 * 24 * 3600, // URLs carry ?v=<content hash>
		CacheDuration: time.Hour,
	}))
	app.Get("/healthz", func(c fiber.Ctx) error { return c.SendString("ok") })

	app.Use(s.originCheck)
	app.Use(s.loadSession)
	app.Use(s.csrfCheck)
	app.Use(s.setupGate)

	// Public.
	app.Get("/setup", s.setupForm)
	app.Post("/setup", s.setupSubmit)
	app.Get("/login", s.loginForm)
	app.Post("/login", limiter.New(limiter.Config{
		Max:        cfg.Auth.LoginRateLimit,
		Expiration: time.Minute,
		LimitReached: func(c fiber.Ctx) error {
			return fiber.NewError(fiber.StatusTooManyRequests, "Too many sign-in attempts. Wait a minute and try again.")
		},
	}), s.loginSubmit)

	// Authenticated.
	auth := app.Group("", s.requireAuth)
	auth.Post("/logout", s.logout)
	auth.Get("/", s.dashboard)

	auth.Get("/apps", s.appsList)
	auth.Post("/apps/sync", s.appsSync)
	auth.Get("/apps/:id<int>", s.appDetail)
	auth.Post("/apps/:id<int>/listing/sync", s.listingSync)
	auth.Get("/apps/:id<int>/row", s.appRow)
	auth.Get("/apps/:id<int>/edit", s.appEdit)
	auth.Post("/apps/:id<int>/attributes", s.appAttributes)
	auth.Post("/apps/:id<int>/hide", s.appHide)
	auth.Post("/apps/:id<int>/show", s.appShow)

	admin := auth.Group("/admin")
	admin.Get("/", s.adminIndex)
	admin.Get("/users", s.usersList)
	admin.Post("/users", s.usersCreate)
	admin.Get("/users/:id<int>", s.userEdit)
	admin.Post("/users/:id<int>", s.userUpdate)
	admin.Post("/users/:id<int>/password", s.userPassword)
	admin.Post("/users/:id<int>/disable", s.userDisable)
	admin.Post("/users/:id<int>/enable", s.userEnable)
	admin.Get("/roles", s.rolesList)
	admin.Post("/roles", s.rolesCreate)
	admin.Post("/roles/:id<int>", s.roleUpdate)
	admin.Post("/roles/:id<int>/delete", s.roleDelete)
	admin.Get("/policies", s.policiesList)
	admin.Post("/policies", s.policiesCreate)
	admin.Post("/policies/simulate", s.policiesSimulate)
	admin.Post("/policies/:id<int>/toggle", s.policyToggle)
	admin.Post("/policies/:id<int>/delete", s.policyDelete)
	admin.Get("/integrations", s.integrations)
	admin.Post("/integrations/:provider", s.integrationConnect)
	admin.Post("/integrations/:provider/sync", s.integrationSync)
	admin.Post("/integrations/:provider/disconnect", s.integrationDisconnect)
	admin.Get("/audit", s.auditList)

	api := auth.Group("/api/v1")
	api.Get("/me", s.apiMe)
	api.Get("/apps", s.apiApps)

	return app
}

func proxyHeader(cfg config.Config) string {
	if len(cfg.Server.TrustedProxies) > 0 {
		return fiber.HeaderXForwardedFor
	}
	return ""
}

func hstsMaxAge(cfg config.Config) int {
	if cfg.Auth.SecureCookies {
		return 180 * 24 * 3600
	}
	return 0
}

func (s *Server) accessLog(c fiber.Ctx) error {
	start := time.Now()
	err := c.Next()
	if strings.HasPrefix(c.Path(), "/static/") {
		return err
	}
	status := c.Response().StatusCode()
	var fe *fiber.Error
	if errors.As(err, &fe) {
		status = fe.Code
	}
	s.log.Info("http",
		"method", c.Method(), "path", c.Path(), "status", status,
		"dur", time.Since(start).Round(time.Microsecond), "ip", c.IP(),
		"rid", requestid.FromContext(c))
	return err
}
