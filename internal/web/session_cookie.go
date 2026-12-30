// Package web hosts the small, server-rendered login and password-reset UI,
// shared with the OIDC authorization endpoint via the same web session
// cookie and the same internal/auth.Authenticator used by LDAP bind.
package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"declarativeauth/internal/auth"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"

	"github.com/google/uuid"
)

const sessionCookieName = "da_session"

// SessionManager issues and validates the web login session cookie, backed
// by the same `sessions` table OIDC refresh tokens use (shared
// revocation/audit infrastructure).
type SessionManager struct {
	Sessions       *store.SessionStore
	Snapshot       func() *identity.Snapshot
	TrustedProxies *auth.TrustedProxies // whether a request came over HTTPS, and from where
	TTL            time.Duration
	Logger         *slog.Logger
}

// ErrInactiveUser is returned by Issue for an unknown or disabled user.
var ErrInactiveUser = errors.New("user is not active")

// Issue creates a new session row and sets the session cookie on w, replacing
// the browser's current session if there is one.
func (m *SessionManager) Issue(ctx context.Context, w http.ResponseWriter, r *http.Request, username string) error {
	if _, active := m.Snapshot().ActiveUser(username); !active {
		return ErrInactiveUser
	}
	if old, ok := m.lookup(r); ok {
		if err := m.Sessions.Revoke(ctx, old.ID); err != nil {
			return err
		}
	}
	raw, err := randomToken(32)
	if err != nil {
		return err
	}
	id := uuid.New()
	ttl := m.TTL
	if ttl == 0 {
		ttl = 12 * time.Hour
	}
	if err := m.Sessions.Create(ctx, store.Session{
		ID:               id,
		Username:         username,
		RefreshTokenHash: hashToken(raw),
		ClientID:         store.WebClientID,
		AuthTime:         time.Now(),
		ExpiresAt:        time.Now().Add(ttl),
		UserAgent:        r.UserAgent(),
		IPAddress:        m.TrustedProxies.ClientIP(r),
	}); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    id.String() + "." + raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.TrustedProxies.IsForwardedHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(ttl),
	})
	return nil
}

// CurrentUser returns the authenticated username for the session cookie on
// r, if any valid, unrevoked, unexpired session exists.
func (m *SessionManager) CurrentUser(r *http.Request) (string, bool) {
	sess, ok := m.lookup(r)
	if !ok {
		return "", false
	}
	return sess.Username, true
}

// CurrentUserWithAuthTime is like CurrentUser but also returns when the
// underlying session was first created -- i.e. when the user actually
// authenticated (store.Session.AuthTime), used by the OIDC provider to
// honor the authorize request's max_age parameter.
func (m *SessionManager) CurrentUserWithAuthTime(r *http.Request) (username string, authTime time.Time, ok bool) {
	sess, ok := m.lookup(r)
	if !ok {
		return "", time.Time{}, false
	}
	return sess.Username, sess.AuthTime, true
}

// Clear revokes the session and expires the cookie ("log out"). On error the
// user is still logged in: the cookie is kept, for them to try again.
func (m *SessionManager) Clear(w http.ResponseWriter, r *http.Request) error {
	if sess, ok := m.lookup(r); ok {
		if err := m.Sessions.Revoke(r.Context(), sess.ID); err != nil {
			if m.Logger != nil {
				m.Logger.Error("failed to revoke session on logout", "component", "web", "error", err)
			}
			return err
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1,
	})
	return nil
}

func (m *SessionManager) lookup(r *http.Request) (*store.Session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	id, raw, ok := strings.Cut(c.Value, ".")
	if !ok {
		return nil, false
	}
	sessionID, err := uuid.Parse(id)
	if err != nil {
		return nil, false
	}
	sess, err := m.Sessions.GetByID(r.Context(), sessionID)
	if err != nil {
		return nil, false
	}
	// An OIDC refresh token has the same shape, but is held by a client: it
	// must not let that client into the user's account pages.
	if sess.ClientID != store.WebClientID || sess.RevokedAt != nil || time.Now().After(sess.ExpiresAt) {
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(hashToken(raw)), []byte(sess.RefreshTokenHash)) != 1 {
		return nil, false
	}
	if _, active := m.Snapshot().ActiveUser(sess.Username); !active {
		return nil, false
	}
	return sess, true
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
