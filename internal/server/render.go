package server

import (
	"errors"
	"strings"

	"github.com/a-h/templ"
	"github.com/gofiber/fiber/v3"

	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/service"
	"github.com/tabhishekpaul/storeboard/internal/view"
)

func render(c fiber.Ctx, status int, comp templ.Component) error {
	c.Status(status).Type("html", "utf-8")
	return comp.Render(c.Context(), c.Response().BodyWriter())
}

// page builds the common page model for the current request.
func (s *Server) page(c fiber.Ctx, title, nav string) view.Page {
	p := view.NewPage(title, nav, func(action, resType string) bool {
		return s.can(c, action, authz.Resource{Type: resType})
	})
	if a := authOf(c); a != nil {
		p.CSRF = a.Session.CsrfToken
		p.Email = a.User.Email
		p.Name = a.User.Name
		p.Roles = a.Subject.Roles
		p.Flash = s.takeFlash(c)
	}
	return p
}

// formError maps a service error to field errors on the page. It returns
// false if the error is not user-correctable.
func formError(p *view.Page, err error) bool {
	var ve *service.ValidationError
	switch {
	case errors.As(err, &ve):
		p.Errors[ve.Field] = ve.Msg
	case errors.Is(err, service.ErrLastAdmin),
		errors.Is(err, service.ErrEscalation),
		errors.Is(err, service.ErrBuiltinRole),
		errors.Is(err, service.ErrSetupDone),
		errors.Is(err, service.ErrSyncRunning),
		errors.Is(err, service.ErrNotConnected),
		errors.Is(err, service.ErrNoSecrets):
		p.Errors["form"] = err.Error()
	case errors.As(err, new(*service.SyncError)):
		p.Errors["form"] = err.Error()
	default:
		return false
	}
	return true
}

// userMessage turns a service error into a flash-friendly message, or "" if
// it should be treated as an internal error.
func userMessage(err error) string {
	p := view.NewPage("", "", nil)
	if !formError(&p, err) {
		if errors.Is(err, service.ErrNotFound) {
			return "That item no longer exists."
		}
		return ""
	}
	for _, v := range p.Errors {
		return capitalize(v)
	}
	return ""
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (s *Server) errorHandler(c fiber.Ctx, err error) error {
	code := fiber.StatusInternalServerError
	msg := "Something went wrong. The error has been logged."
	var fe *fiber.Error
	switch {
	case errors.As(err, &fe):
		code, msg = fe.Code, fe.Message
		if code == fiber.StatusNotFound {
			msg = "That page doesn't exist."
		}
	case errors.Is(err, service.ErrNotFound):
		code, msg = fiber.StatusNotFound, "That item doesn't exist."
	default:
		s.log.Error("request failed", "path", c.Path(), "err", err)
	}
	if strings.HasPrefix(c.Path(), "/api/") {
		return c.Status(code).JSON(map[string]any{"error": msg})
	}
	if c.Get("HX-Request") == "true" {
		c.Set("HX-Reswap", "none")
		return c.Status(code).SendString(msg)
	}
	return render(c, code, view.ErrorPage(s.page(c, "Error", ""), code, msg))
}
