package web

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"time"

	"declarativeauth/internal/appshell"
	"declarativeauth/internal/auth"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/mail"
	"declarativeauth/internal/store"
)

const (
	mfaPendingCookieName = "da_mfa_pending"
	mfaCodeTTL           = 10 * time.Minute
	mfaEnrollTTL         = 15 * time.Minute
)

// SignIn is everything that happens between a user proving a first factor --
// password, passkey, or the link of a password reset email -- and their
// session. Every way of logging in goes through it, so that none can skip
// what another one requires.
type SignIn struct {
	UI             *appshell.UI
	Snapshot       func() *identity.Snapshot
	Sessions       *SessionManager
	TrustedProxies *auth.TrustedProxies
	Audit          *store.AuditStore
	Logger         *slog.Logger

	Policy     *auth.MFAPolicy
	Challenges *store.EmailChallengeStore
	Accounts   *store.AccountStore
	Limiter    *auth.MFALimiter
	Mail       *mail.Client
	// TOTP is nil when authenticator apps aren't configured.
	TOTP *store.TOTPStore
}

// errMFALimited is returned when a user has asked for too many codes.
var errMFALimited = errors.New("too many MFA emails")

// Continue follows a successful first factor. It returns where to send the
// browser: to returnTo with a session, or to the MFA step still to pass.
//
// provenEmail means that the first factor was a link sent to the user's
// mailbox, so a code sent there too would prove nothing more.
func (s *SignIn) Continue(ctx context.Context, w http.ResponseWriter, r *http.Request, username, returnTo string, provenEmail bool) (next string, err error) {
	required, err := s.Policy.Required(ctx, username)
	if err != nil {
		return "", err
	}
	if !required {
		return returnTo, s.Sessions.Issue(ctx, w, r, username)
	}
	enrolled, err := s.hasApp(ctx, username)
	if err != nil {
		return "", err
	}
	if provenEmail && !enrolled {
		return s.finishMFA(ctx, w, r, username, returnTo)
	}
	if err := s.startChallenge(ctx, w, r, username, returnTo, !enrolled); err != nil {
		return "", err
	}
	return "/login/mfa", nil
}

// finishMFA follows the MFA step: a user subject to MFA must have an
// authenticator app, so if they don't yet, signing in continues into setting
// one up. This runs only once MFA was passed, so a stolen password alone can't
// be used to enrol an attacker's app.
func (s *SignIn) finishMFA(ctx context.Context, w http.ResponseWriter, r *http.Request, username, returnTo string) (next string, err error) {
	if s.TOTP != nil {
		required, err := s.Policy.Required(ctx, username)
		if err != nil {
			return "", err
		}
		enrolled, err := s.hasApp(ctx, username)
		if err != nil {
			return "", err
		}
		if required && !enrolled {
			if err := s.saveChallenge(ctx, w, r, username, returnTo, store.ChallengeStageEnroll, "", mfaEnrollTTL); err != nil {
				return "", err
			}
			return "/login/mfa/enroll", nil
		}
	}
	return returnTo, s.Sessions.Issue(ctx, w, r, username)
}

func (s *SignIn) hasApp(ctx context.Context, username string) (bool, error) {
	if s.TOTP == nil {
		return false, nil
	}
	return s.TOTP.IsEnrolled(ctx, username)
}

// startChallenge begins the MFA step. Users of an authenticator app aren't
// emailed a code (sendMail) unless they ask for one.
func (s *SignIn) startChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, username, returnTo string, sendMail bool) error {
	if !sendMail {
		return s.saveChallenge(ctx, w, r, username, returnTo, store.ChallengeStageVerify, "", mfaCodeTTL)
	}
	to := s.Snapshot().Users[username].Email
	if to == "" {
		return fmt.Errorf("user %q must confirm their login with an emailed code but has no email address", username)
	}
	allowed, err := s.Limiter.ReserveMail(ctx, username)
	if err != nil {
		return err
	}
	if !allowed {
		return errMFALimited
	}
	code, err := generateOTP()
	if err != nil {
		return err
	}
	if err := s.saveChallenge(ctx, w, r, username, returnTo, store.ChallengeStageVerify, code, mfaCodeTTL); err != nil {
		return err
	}
	if err := s.Mail.SendMFACode(s.UI.LocaleFor(r), to, code); err != nil {
		return fmt.Errorf("sending MFA code: %w", err)
	}
	return nil
}

// saveChallenge stores a pending step of signing in, and ties the browser to
// it with a cookie. An empty code means none was emailed.
func (s *SignIn) saveChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, username, returnTo, stage, code string, ttl time.Duration) error {
	id, err := randomToken(16)
	if err != nil {
		return err
	}
	if err := s.Challenges.Create(ctx, id, username, hashToken(code), returnTo, stage, code != "", ttl); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: mfaPendingCookieName, Value: id, Path: "/", HttpOnly: true,
		Secure: s.TrustedProxies.IsForwardedHTTPS(r), SameSite: http.SameSiteLaxMode, MaxAge: int(ttl.Seconds()),
	})
	return nil
}

func clearMFAPendingCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: mfaPendingCookieName, Value: "", Path: "/", MaxAge: -1})
}

// RecordAudit records an event of the user behind r. Failing to is only logged.
func (s *SignIn) RecordAudit(r *http.Request, username, event, detail string) {
	// Whatever became of the request, what happened gets recorded.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	err := s.Audit.Write(ctx, store.AuditEvent{
		Username: username, EventType: event, SourceIP: s.TrustedProxies.ClientIP(r), UserAgent: r.UserAgent(), Detail: detail,
	})
	if err != nil && s.Logger != nil {
		s.Logger.Error("audit write failed", "component", "web", "event_type", event, "error", err)
	}
}

// fail shows the user a generic error page and logs the reason.
func (s *SignIn) fail(w http.ResponseWriter, r *http.Request, username string, err error) {
	if errors.Is(err, errMFALimited) {
		s.UI.RenderStatus(w, r, http.StatusTooManyRequests, errorTmpl, errorPageData{Title: s.UI.T(r, "common.error"), Message: s.UI.T(r, "mfa.too_many")})
		return
	}
	if s.Logger != nil {
		s.Logger.Error("sign-in failed", "component", "web", "username", username, "path", r.URL.Path, "error", err)
	}
	s.UI.RenderStatus(w, r, http.StatusServiceUnavailable, errorTmpl, errorPageData{Title: s.UI.T(r, "common.error"), Message: s.UI.T(r, "common.unavailable")})
}

// generateOTP returns a random, zero-padded 6-digit numeric code.
func generateOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}
