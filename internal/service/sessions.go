package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/tabhishekpaul/storeboard/internal/auth"
	"github.com/tabhishekpaul/storeboard/internal/authz"
	"github.com/tabhishekpaul/storeboard/internal/store"
)

// touchInterval limits how often a session's sliding expiry is written.
const touchInterval = time.Minute

// Login verifies credentials and creates a session, returning the raw
// cookie token. The token itself is never stored, only its hash.
func (s *Service) Login(ctx context.Context, email, password, ip, ua string) (string, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	u, err := s.DB.GetUserByEmail(ctx, email)
	if err != nil {
		auth.BurnVerify(password)
		return "", ErrInvalidCredentials
	}
	if err := auth.VerifyPassword(password, u.PasswordHash); err != nil || u.Disabled == 1 {
		return "", ErrInvalidCredentials
	}
	token := auth.NewToken()
	now := s.now()
	if len(ua) > 256 {
		ua = ua[:256]
	}
	err = s.DB.InTx(ctx, func(q *store.Queries) error {
		if err := q.CreateSession(ctx, store.CreateSessionParams{
			IDHash: auth.HashToken(token), UserID: u.ID, CsrfToken: auth.NewToken(),
			Ip: ip, UserAgent: ua, CreatedAt: now, LastSeenAt: now,
			ExpiresAt: now + int64(s.SessionTTL/time.Second),
		}); err != nil {
			return err
		}
		if err := q.TouchUserLogin(ctx, store.TouchUserLoginParams{LastLoginAt: nullInt(now), ID: u.ID}); err != nil {
			return err
		}
		return s.audit(ctx, q, Actor{ID: u.ID, Email: u.Email, IP: ip}, "auth.login", authz.ResUser, u.ID, nil)
	})
	return token, err
}

// Auth is the resolved identity for a request.
type Auth struct {
	Session store.Session
	User    store.User
	Subject *authz.Subject
}

// Authenticate resolves a session token. It extends the sliding expiry at
// most once per touchInterval.
func (s *Service) Authenticate(ctx context.Context, token string) (*Auth, error) {
	if token == "" {
		return nil, ErrSessionInvalid
	}
	id := auth.HashToken(token)
	sess, err := s.DB.GetSession(ctx, id)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	now := s.now()
	if sess.ExpiresAt <= now {
		_ = s.DB.DeleteSession(ctx, id)
		return nil, ErrSessionInvalid
	}
	u, err := s.DB.GetUser(ctx, sess.UserID)
	if err != nil || u.Disabled == 1 {
		_ = s.DB.DeleteSession(ctx, id)
		return nil, ErrSessionInvalid
	}
	if now-sess.LastSeenAt >= int64(touchInterval/time.Second) {
		sess.LastSeenAt, sess.ExpiresAt = now, now+int64(s.SessionTTL/time.Second)
		if err := s.DB.TouchSession(ctx, store.TouchSessionParams{
			LastSeenAt: sess.LastSeenAt, ExpiresAt: sess.ExpiresAt, IDHash: id,
		}); err != nil {
			s.Log.Warn("touch session", "err", err)
		}
	}
	sub, err := s.Subject(ctx, u)
	if err != nil {
		return nil, err
	}
	return &Auth{Session: sess, User: u, Subject: sub}, nil
}

// Logout deletes the session for token.
func (s *Service) Logout(ctx context.Context, a Actor, token string) error {
	return errors.Join(
		s.DB.DeleteSession(ctx, auth.HashToken(token)),
		s.audit(ctx, s.DB.Queries, a, "auth.logout", authz.ResUser, a.ID, nil),
	)
}

// PurgeExpiredSessions deletes expired sessions; run periodically.
func (s *Service) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	return s.DB.DeleteExpiredSessions(ctx, s.now())
}
