package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"declarativeauth/internal/store"
)

// MFAHandlers wires the MFA steps of signing in (/login/mfa*) plus the
// self-service enable/disable toggle on the home page (/account/mfa). A
// challenge is started by SignIn.Continue, right after the first factor.
type MFAHandlers struct {
	SignIn   *SignIn
	Settings *store.UserMFASettingsStore
	Issuer   string // shown by authenticator apps
}

// RegisterRoutes mounts /login/mfa, its sub-steps, and /account/mfa.
func (h *MFAHandlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/login/mfa", h.handleVerify)
	mux.HandleFunc("/login/mfa/resend", h.handleResend)
	mux.HandleFunc("/login/mfa/enroll", h.handleEnroll)
	mux.HandleFunc("/account/mfa", h.handleSettings)
}

type mfaVerifyPageData struct {
	Title     string
	CSRFToken string
	Error     string
	// HasTOTP: the user has an authenticator app, which the page offers.
	HasTOTP bool
	// AppOnly: an emailed code isn't accepted, see AccountStore.RequiresAppCode.
	AppOnly bool
	// EmailSent: a code was emailed, so the page says so and offers a resend
	// rather than "email me a code".
	EmailSent bool
}

// pending returns the browser's live challenge at stage, for a user whose
// account is still active. Otherwise it sends the browser back to /login.
func (h *MFAHandlers) pending(ctx context.Context, w http.ResponseWriter, r *http.Request, stage string) (id string, ch *store.EmailChallenge, ok bool) {
	cookie, err := r.Cookie(mfaPendingCookieName)
	if err == nil && cookie.Value != "" {
		ch, err = h.SignIn.Challenges.Peek(ctx, cookie.Value)
		if err == nil && ch.Stage == stage && h.active(ch.Username) {
			return cookie.Value, ch, true
		}
		if err != nil && !errors.Is(err, store.ErrChallengeNotFound) {
			h.SignIn.fail(w, r, "", err)
			return "", nil, false
		}
		clearMFAPendingCookie(w)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
	return "", nil, false
}

func (h *MFAHandlers) active(username string) bool {
	_, ok := h.SignIn.Snapshot().ActiveUser(username)
	return ok
}

// appStatus reports whether username has an authenticator app and, if so,
// whether it is the only acceptable second factor.
func (h *MFAHandlers) appStatus(ctx context.Context, username string) (enrolled, appOnly bool, err error) {
	enrolled, err = h.SignIn.hasApp(ctx, username)
	if err != nil || !enrolled {
		return false, false, err
	}
	appOnly, err = h.SignIn.Accounts.RequiresAppCode(ctx, username)
	return enrolled, appOnly, err
}

func (h *MFAHandlers) handleVerify(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.renderVerify(w, r, http.StatusOK, "")
	case http.MethodPost:
		h.handleVerifySubmit(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *MFAHandlers) handleVerifySubmit(w http.ResponseWriter, r *http.Request) {
	s := h.SignIn
	cookie, err := r.Cookie(mfaPendingCookieName)
	if err != nil || cookie.Value == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !ValidCSRF(r) {
		h.renderVerify(w, r, http.StatusOK, s.UI.T(r, "common.session_expired"))
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	expired := func() {
		clearMFAPendingCookie(w)
		s.UI.Render(w, r, errorTmpl, errorPageData{Title: s.UI.T(r, "mfa.expired_title"), Message: s.UI.T(r, "mfa.expired")})
	}

	// Two budgets, both spent before looking at the code: this challenge's,
	// and the user's across all challenges -- logging in again for a fresh
	// one doesn't earn more guesses.
	ch, err := s.Challenges.Reserve(ctx, cookie.Value, store.ChallengeStageVerify)
	if errors.Is(err, store.ErrChallengeNotFound) || (err == nil && !h.active(ch.Username)) {
		expired()
		return
	}
	if err != nil {
		s.fail(w, r, "", err)
		return
	}
	allowed, err := s.Limiter.ReserveCode(ctx, ch.Username)
	if err != nil {
		s.fail(w, r, ch.Username, err)
		return
	}
	if !allowed {
		s.RecordAudit(r, ch.Username, "oidc_login_mfa_failure", "locked_out")
		h.renderVerify(w, r, http.StatusTooManyRequests, s.UI.T(r, "mfa.too_many"))
		return
	}

	enrolled, appOnly, err := h.appStatus(ctx, ch.Username)
	if err != nil {
		s.fail(w, r, ch.Username, err)
		return
	}
	// Either factor satisfies the step: the authenticator app (single-use,
	// replay-protected in TOTPStore.Verify) or, usually, the emailed code.
	method := ""
	if enrolled {
		ok, err := s.TOTP.Verify(ctx, ch.Username, code)
		if err != nil {
			s.fail(w, r, ch.Username, err)
			return
		}
		if ok {
			method = "totp"
		}
	}
	if method == "" && !appOnly && ch.MatchesCode(hashToken(code)) {
		method = "email"
	}
	if method == "" {
		s.RecordAudit(r, ch.Username, "oidc_login_mfa_failure", "invalid_code")
		h.renderVerify(w, r, http.StatusOK, s.UI.T(r, "mfa.incorrect"))
		return
	}

	if err := s.Challenges.Consume(ctx, cookie.Value); errors.Is(err, store.ErrChallengeNotFound) {
		expired()
		return
	} else if err != nil {
		s.fail(w, r, ch.Username, err)
		return
	}
	clearMFAPendingCookie(w)
	if err := s.Limiter.Reset(ctx, ch.Username); err != nil && s.Logger != nil {
		s.Logger.Error("failed to reset the MFA attempt counter", "component", "web", "username", ch.Username, "error", err)
	}
	if appOnly {
		if err := s.Accounts.AppCodeUsed(ctx, ch.Username); err != nil {
			s.fail(w, r, ch.Username, err)
			return
		}
	}
	s.RecordAudit(r, ch.Username, "oidc_login_success", "mfa_verified:"+method)
	next, err := s.finishMFA(ctx, w, r, ch.Username, sanitizeReturnTo(ch.ReturnTo))
	if err != nil {
		s.fail(w, r, ch.Username, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// renderVerify draws the verify page for the browser's live challenge.
func (h *MFAHandlers) renderVerify(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_, ch, ok := h.pending(ctx, w, r, store.ChallengeStageVerify)
	if !ok {
		return
	}
	s := h.SignIn
	enrolled, appOnly, err := h.appStatus(ctx, ch.Username)
	if err != nil {
		s.fail(w, r, ch.Username, err)
		return
	}
	s.UI.RenderStatus(w, r, status, mfaVerifyTmpl, mfaVerifyPageData{
		Title: s.UI.T(r, "mfa.title"), CSRFToken: IssueCSRFToken(w, r, s.TrustedProxies.IsForwardedHTTPS(r)), Error: errMsg,
		HasTOTP: enrolled, AppOnly: appOnly, EmailSent: ch.EmailSent && !appOnly,
	})
}

// handleEnroll is the forced-enrolment step of sign-in: shown only to a
// holder of an 'enroll' challenge, i.e. someone who already passed MFA.
func (h *MFAHandlers) handleEnroll(w http.ResponseWriter, r *http.Request) {
	s := h.SignIn
	if s.TOTP == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id, ch, ok := h.pending(ctx, w, r, store.ChallengeStageEnroll)
	if !ok {
		return
	}
	// This step sets up a first app. It must not replace one that was set up
	// in the meantime.
	if enrolled, err := s.hasApp(ctx, ch.Username); err != nil {
		s.fail(w, r, ch.Username, err)
		return
	} else if enrolled {
		clearMFAPendingCookie(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	errMsg := ""
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !ValidCSRF(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if _, err := s.Challenges.Reserve(ctx, id, store.ChallengeStageEnroll); err != nil {
			s.fail(w, r, ch.Username, err)
			return
		}
		err := s.TOTP.ConfirmEnrollment(ctx, ch.Username, strings.TrimSpace(r.FormValue("code")), time.Now())
		if err == nil {
			err = s.Challenges.Consume(ctx, id)
		}
		if err == nil {
			err = s.Accounts.AppCodeUsed(ctx, ch.Username)
		}
		if err == nil {
			clearMFAPendingCookie(w)
			s.RecordAudit(r, ch.Username, "totp_enrolled", "at_login")
			s.RecordAudit(r, ch.Username, "oidc_login_success", "mfa_enrolled")
			err = s.Sessions.Issue(ctx, w, r, ch.Username)
		}
		if err == nil {
			http.Redirect(w, r, sanitizeReturnTo(ch.ReturnTo), http.StatusSeeOther)
			return
		}
		if !errors.Is(err, store.ErrInvalidTOTPCode) {
			s.fail(w, r, ch.Username, err)
			return
		}
		errMsg = s.UI.T(r, "mfa.incorrect")
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	secret, err := s.TOTP.PendingSecret(ctx, ch.Username)
	if err == nil && secret == nil {
		secret, err = s.TOTP.BeginEnrollment(ctx, ch.Username)
	}
	if err != nil {
		s.fail(w, r, ch.Username, err)
		return
	}
	renderTOTPSetup(w, r, s.UI, s.TrustedProxies, h.Issuer, ch.Username, secret, "/login/mfa/enroll", errMsg, true)
}

func (h *MFAHandlers) handleResend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !ValidCSRF(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	s := h.SignIn
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	id, ch, ok := h.pending(ctx, w, r, store.ChallengeStageVerify)
	if !ok {
		return
	}
	if _, appOnly, err := h.appStatus(ctx, ch.Username); err != nil {
		s.fail(w, r, ch.Username, err)
		return
	} else if appOnly {
		w.WriteHeader(http.StatusForbidden) // the page doesn't offer it
		return
	}
	if err := s.startChallenge(ctx, w, r, ch.Username, ch.ReturnTo, true); err != nil {
		s.fail(w, r, ch.Username, err)
		return
	}
	if err := s.Challenges.Delete(ctx, id); err != nil && s.Logger != nil {
		s.Logger.Warn("failed to delete superseded MFA challenge", "component", "web", "error", err)
	}
	http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
}

// handleSettings toggles a logged-in user's own self-service MFA
// preference from the home page. This is deliberately separate from the
// declarative MFARequiredByDeclaration check: a user can always turn MFA on
// for themselves, but this endpoint can't turn off a declaratively-required
// MFA (the toggle isn't even rendered in that case -- see home.html).
func (h *MFAHandlers) handleSettings(w http.ResponseWriter, r *http.Request) {
	s := h.SignIn
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	username, ok := s.Sessions.CurrentUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !ValidCSRF(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	enabled := r.FormValue("enabled") == "true"
	// Turning it on without any way to receive a code would lock the user out.
	if enabled && s.Snapshot().Users[username].Email == "" {
		if hasApp, err := s.hasApp(r.Context(), username); err != nil {
			s.fail(w, r, username, err)
			return
		} else if !hasApp {
			s.UI.RenderStatus(w, r, http.StatusConflict, errorTmpl, errorPageData{Title: s.UI.T(r, "common.error"), Message: s.UI.T(r, "mfa.no_method")})
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.Settings.SetEnabled(ctx, username, enabled); err != nil {
		s.fail(w, r, username, err)
		return
	}
	detail := "disabled"
	if enabled {
		detail = "enabled"
	}
	s.RecordAudit(r, username, "mfa_self_service_"+detail, "")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
