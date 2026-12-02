package server

import (
	"crypto/subtle"
	"net/url"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/service"
)

const (
	sessionCookie = "sb_session"
	flashCookie   = "sb_flash"
	authKey       = "sb.auth"
)

func unsafeMethod(m string) bool {
	switch m {
	case fiber.MethodGet, fiber.MethodHead, fiber.MethodOptions:
		return false
	}
	return true
}

// originCheck rejects cross-origin state-changing requests, the same way
// net/http.CrossOriginProtection does: trust Sec-Fetch-Site when present,
// else compare Origin to Host. Requests with neither (curl, CLI) pass.
func (s *Server) originCheck(c fiber.Ctx) error {
	if !unsafeMethod(c.Method()) {
		return c.Next()
	}
	switch c.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return c.Next()
	case "":
	default:
		return fiber.NewError(fiber.StatusForbidden, "Cross-origin request blocked.")
	}
	if origin := c.Get(fiber.HeaderOrigin); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host != c.Host() {
			return fiber.NewError(fiber.StatusForbidden, "Cross-origin request blocked.")
		}
	}
	return c.Next()
}

// loadSession resolves the session cookie, if any, into request locals.
func (s *Server) loadSession(c fiber.Ctx) error {
	tok := c.Cookies(sessionCookie)
	if tok == "" {
		return c.Next()
	}
	a, err := s.svc.Authenticate(c.Context(), tok)
	if err != nil {
		s.clearSessionCookie(c)
		return c.Next()
	}
	c.Locals(authKey, a)
	return c.Next()
}

// csrfCheck requires the session's CSRF token on every state-changing
// request made with a session (header from htmx, or form field).
func (s *Server) csrfCheck(c fiber.Ctx) error {
	a := authOf(c)
	if a == nil || !unsafeMethod(c.Method()) {
		return c.Next()
	}
	got := c.Get("X-CSRF-Token")
	if got == "" {
		got = c.FormValue("_csrf")
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(a.Session.CsrfToken)) != 1 {
		return fiber.NewError(fiber.StatusForbidden, "Your form expired. Reload the page and try again.")
	}
	return c.Next()
}

// setupGate sends every request to /setup until the first admin exists.
func (s *Server) setupGate(c fiber.Ctx) error {
	if s.setupDone.Load() {
		return c.Next()
	}
	needs, err := s.svc.NeedsSetup(c.Context())
	if err != nil {
		return err
	}
	if !needs {
		s.setupDone.Store(true)
		return c.Next()
	}
	if c.Path() == "/setup" {
		return c.Next()
	}
	return redirect(c, "/setup")
}

func (s *Server) requireAuth(c fiber.Ctx) error {
	if authOf(c) == nil {
		if c.Get("HX-Request") == "true" {
			c.Set("HX-Redirect", "/login")
			return c.SendStatus(fiber.StatusUnauthorized)
		}
		return redirect(c, "/login")
	}
	return c.Next()
}

func authOf(c fiber.Ctx) *service.Auth {
	a, _ := c.Locals(authKey).(*service.Auth)
	return a
}

func (s *Server) setSessionCookie(c fiber.Ctx, token string) {
	c.Cookie(&fiber.Cookie{
		Name: sessionCookie, Value: token, Path: "/",
		Expires:  time.Now().Add(s.cfg.Auth.SessionTTL.Std()),
		HTTPOnly: true, Secure: s.cfg.Auth.SecureCookies, SameSite: fiber.CookieSameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(c fiber.Ctx) {
	c.Cookie(&fiber.Cookie{
		Name: sessionCookie, Value: "", Path: "/", Expires: time.Unix(1, 0), MaxAge: -1,
		HTTPOnly: true, Secure: s.cfg.Auth.SecureCookies, SameSite: fiber.CookieSameSiteLaxMode,
	})
}

// setFlash stores a one-shot message shown on the next page.
func (s *Server) setFlash(c fiber.Ctx, msg string) {
	c.Cookie(&fiber.Cookie{
		Name: flashCookie, Value: url.QueryEscape(msg), Path: "/", MaxAge: 60,
		HTTPOnly: true, Secure: s.cfg.Auth.SecureCookies, SameSite: fiber.CookieSameSiteLaxMode,
	})
}

func (s *Server) takeFlash(c fiber.Ctx) string {
	v := c.Cookies(flashCookie)
	if v == "" {
		return ""
	}
	c.Cookie(&fiber.Cookie{Name: flashCookie, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0)})
	msg, _ := url.QueryUnescape(v)
	return msg
}

// redirect performs a See Other redirect, or an htmx client-side navigation
// for htmx requests so the URL bar updates correctly.
func redirect(c fiber.Ctx, to string) error {
	if c.Get("HX-Request") == "true" {
		c.Set("HX-Location", to)
		return c.SendStatus(fiber.StatusNoContent)
	}
	return c.Redirect().Status(fiber.StatusSeeOther).To(to)
}

// can authorizes the current user for an action on a resource.
func (s *Server) can(c fiber.Ctx, action string, res authz.Resource) bool {
	a := authOf(c)
	if a == nil {
		return false
	}
	d := s.svc.Authz.Authorize(&authz.Request{
		Subject: a.Subject, Action: action, Resource: res,
		Env: authz.Env{IP: c.IP(), Now: time.Now()},
	})
	if !d.Allowed && d.Policy != "" {
		s.log.Debug("authz deny", "user", a.User.Email, "action", action, "policy", d.Policy)
	}
	return d.Allowed
}

// authorize returns a 403 error unless the user may perform action.
func (s *Server) authorize(c fiber.Ctx, action string, res authz.Resource) error {
	if !s.can(c, action, res) {
		return fiber.NewError(fiber.StatusForbidden, "You don't have access to this.")
	}
	return nil
}

func (s *Server) actor(c fiber.Ctx) service.Actor {
	a := authOf(c)
	if a == nil {
		return service.Actor{IP: c.IP()}
	}
	return service.Actor{ID: a.User.ID, Email: a.User.Email, IP: c.IP(), Perms: a.Subject.Permissions}
}

func paramID(c fiber.Ctx) int64 {
	n, _ := strconv.ParseInt(c.Params("id"), 10, 64)
	return n
}

// formValues returns every value of a repeated form field (checkboxes).
func formValues(c fiber.Ctx, key string) []string {
	var out []string
	for _, v := range c.RequestCtx().PostArgs().PeekMulti(key) {
		out = append(out, string(v))
	}
	return out
}
