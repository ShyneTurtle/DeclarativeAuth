package web

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"declarativeauth/internal/appshell"
	"declarativeauth/internal/auth"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"
)

// Handlers wires the web login/logout endpoints and the user's home/profile
// page to the shared auth core.
type Handlers struct {
	UI             *appshell.UI
	SignIn         *SignIn
	Authenticator  *auth.Authenticator
	Sessions       *SessionManager
	TrustedProxies *auth.TrustedProxies

	// Snapshot and AdminGroup back the home page: the user's declared
	// name/email, and whether to show the admin tabs. ConfigEditorEnabled
	// mirrors admin.Handlers.ConfigEditorEnabled (same
	// DECLARATIVEAUTH_ADMIN_UI_CONFIG_EDITOR_ENABLED source) so the "Config
	// editor" tab can be greyed out instead of just omitted.
	Snapshot            func() *identity.Snapshot
	AdminGroup          string
	ConfigEditorEnabled bool

	// Passkeys, if non-nil, enables the passkey-management section of the
	// home page (nil when DECLARATIVEAUTH_WEBAUTHN_ENABLED is false or
	// misconfigured -- see internal/server/run.go). The home page itself is
	// always served regardless, since it's also where a user's name/email
	// live and where post-login/reset redirects with no return_to land.
	Passkeys *store.WebAuthnCredentialStore

	// OnLoginResult is an optional metrics hook, called after every login
	// attempt (mirrors ldapserver.Handler.OnBind so both protocols feed the
	// same declarativeauth_login_attempts_total / _duration_seconds metrics
	// without this package importing internal/metrics directly).
	OnLoginResult func(success bool, duration time.Duration)

	Logger *slog.Logger
}

// NewMux builds the http.ServeMux for the public web surface ("/", /login,
// /logout, /static/*). Password reset and passkey routes are added in
// ResetHandlers.RegisterRoutes and PasskeyHandlers.RegisterRoutes.
func (h *Handlers) NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", h.handleHome)
	mux.HandleFunc("/login", h.handleLogin)
	mux.HandleFunc("/logout", h.handleLogout)
	mux.HandleFunc("/language", h.handleLanguage)
	mux.HandleFunc("/account/sessions/revoke", h.handleRevokeSession)
	mux.Handle("/static/", cacheStatic(http.FileServer(http.FS(assetsFS))))
	return mux
}

// cacheStatic marks embedded static assets as cacheable. They're compiled
// into the binary (see templates.go's go:embed), so a given deploy always
// serves byte-identical content at a given path -- but a new deploy can
// change that content, so this stops well short of "immutable": a
// revalidate-on-every-load max-age keeps browsers from ever needing a full
// re-download unless the file actually changed (embed.FS's fixed modtime
// makes the FileServer's built-in If-Modified-Since handling return 304s
// consistently within one running binary).
func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600, must-revalidate")
		next.ServeHTTP(w, r)
	})
}

type passkeyView struct {
	Name       string
	IDBase64   string
	CreatedAt  time.Time
	LastUsedAt *time.Time // nil: never
}

type homePageData struct {
	Title    string
	Username string
	// Active is always "account" -- this field exists (rather than the
	// template hardcoding "account") only because shell.html is shared
	// with admin.pageData, which sets it to "admin"/"config" instead; see
	// internal/appshell.
	Active              string
	DisplayName         string
	Email               string
	IsAdmin             bool
	ConfigEditorEnabled bool
	CSRFToken           string
	PasskeysEnabled     bool
	Passkeys            []passkeyView
	MFARequired         bool // declaratively required: the toggle below is hidden, not just disabled
	MFASelfEnabled      bool
	TOTPEnabled         bool // authenticator-app support is configured
	TOTPEnrolled        bool
	Sessions            SessionList
	Error               string
}

// handleHome serves the user's profile page: name/email, an admin-panel
// link (if applicable), and passkey management. This is "/", the default
// landing page after login and the default return_to (see
// sanitizeReturnTo).
func (h *Handlers) handleHome(w http.ResponseWriter, r *http.Request) {
	// mux.HandleFunc("/", ...) is a catch-all; only serve the profile page
	// for the exact root path and 404 everything else that fell through.
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	username, ok := h.Sessions.CurrentUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	secure := h.TrustedProxies.IsForwardedHTTPS(r)
	csrf := IssueCSRFToken(w, r, secure)

	var views []passkeyView
	if h.Passkeys != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		stored, err := h.Passkeys.ListForUser(ctx, username)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		views = make([]passkeyView, len(stored))
		for i, sc := range stored {
			views[i] = passkeyView{
				Name:       sc.Name,
				IDBase64:   base64.RawURLEncoding.EncodeToString(sc.Credential.ID),
				CreatedAt:  sc.CreatedAt,
				LastUsedAt: sc.LastUsedAt,
			}
		}
	}

	snap := h.Snapshot()
	u := snap.Users[username]

	mfaRequired := snap.MFARequiredByDeclaration(username)
	mfaSelfEnabled, err := h.SignIn.Policy.Settings.IsEnabled(r.Context(), username)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	totpEnrolled, err := h.SignIn.hasApp(r.Context(), username)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	sessions, err := h.Sessions.List(r, h.UI.LocaleFor(r), username, "/account/sessions/revoke", csrf)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	h.UI.Render(w, r, homeTmpl, homePageData{
		Title:               h.UI.T(r, "account.title"),
		Username:            username,
		Active:              "account",
		DisplayName:         u.DisplayNameOrDefault(),
		Email:               u.Email,
		IsAdmin:             h.AdminGroup != "" && snap.IsMemberOf(username, h.AdminGroup),
		ConfigEditorEnabled: h.ConfigEditorEnabled,
		CSRFToken:           csrf,
		PasskeysEnabled:     h.Passkeys != nil,
		Passkeys:            views,
		MFARequired:         mfaRequired,
		MFASelfEnabled:      mfaSelfEnabled,
		TOTPEnabled:         h.SignIn.TOTP != nil,
		TOTPEnrolled:        totpEnrolled,
		Sessions:            sessions,
	})
}

type loginPageData struct {
	Title     string
	Error     string
	CSRFToken string
	ReturnTo  string
	// Username pre-fills the username field -- set from the OIDC
	// authorize request's login_hint, when /authorize redirected here.
	Username string
	// PasskeysEnabled offers passkeys, both as a button and in autofill.
	PasskeysEnabled bool
}

func (h *Handlers) handleLogin(w http.ResponseWriter, r *http.Request) {
	secure := h.TrustedProxies.IsForwardedHTTPS(r)
	returnTo := sanitizeReturnTo(r.URL.Query().Get("return_to"))

	// forceReauth is set when an OIDC authorize request carried
	// prompt=login: the RP explicitly asked for fresh interactive
	// credentials even if a session cookie is already live, so skip the
	// usual "already logged in" shortcut below just this once. Without
	// this, prompt=login could never actually show the form -- the
	// shortcut would immediately bounce back to return_to before the user
	// typed anything.
	forceReauth := strings.Contains(r.URL.Query().Get("prompt"), "login")

	// Covers the multi-tab case: another tab may have just logged this
	// browser in (e.g. by completing a password reset) via the same
	// shared session cookie, making this tab's still-open login form
	// stale. Rather than let it fail confusingly, notice the now-valid
	// session and finish the redirect it was already trying to do. A
	// submitted form is always processed: whoever typed a password wants it
	// checked, not to continue as whoever is logged in.
	if !forceReauth && r.Method == http.MethodGet {
		if _, ok := h.Sessions.CurrentUser(r); ok {
			http.Redirect(w, r, returnTo, http.StatusSeeOther)
			return
		}
	}

	switch r.Method {
	case http.MethodGet:
		token := IssueCSRFToken(w, r, secure)
		h.UI.Render(w, r, loginTmpl, loginPageData{
			PasskeysEnabled: h.Passkeys != nil,
			Title:           h.UI.T(r, "login.title"), CSRFToken: token, ReturnTo: returnTo,
			Username: r.URL.Query().Get("login_hint"),
		})
		return
	case http.MethodPost:
		h.handleLoginSubmit(w, r, secure)
		return
	default:
		h.UI.RenderStatus(w, r, http.StatusMethodNotAllowed, errorTmpl, errorPageData{Title: h.UI.T(r, "common.error"), Message: h.UI.T(r, "common.method_not_allowed")})
	}
}

type errorPageData struct {
	Title   string
	Message string
}

func (h *Handlers) handleLoginSubmit(w http.ResponseWriter, r *http.Request, secure bool) {
	returnTo := sanitizeReturnTo(r.FormValue("return_to"))
	username := r.FormValue("username")
	retry := func(status int, msg string) {
		h.UI.RenderStatus(w, r, status, loginTmpl, loginPageData{
			PasskeysEnabled: h.Passkeys != nil, Title: h.UI.T(r, "login.title"), Error: h.UI.T(r, msg),
			CSRFToken: IssueCSRFToken(w, r, secure), ReturnTo: returnTo, Username: username,
		})
	}
	if !ValidCSRF(r) {
		retry(http.StatusOK, "common.session_expired")
		return
	}

	// Enough to wait for other logins (see auth.ErrBusy) and to send an email.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	start := time.Now()
	result, err := h.Authenticator.Authenticate(ctx, username, r.FormValue("password"), h.TrustedProxies.ClientIP(r).String())
	if h.OnLoginResult != nil {
		h.OnLoginResult(err == nil, time.Since(start))
	}
	if err != nil {
		var ae *auth.AuthError
		if !errors.As(err, &ae) {
			// Not the user's fault, so don't blame their password.
			if h.Logger != nil {
				level := slog.LevelError
				if errors.Is(err, auth.ErrBusy) {
					level = slog.LevelWarn // overloaded, not broken
				}
				h.Logger.Log(ctx, level, "login could not be checked", "component", "web", "error", err)
			}
			retry(http.StatusServiceUnavailable, "common.unavailable")
			return
		}
		// The canonical username when known, so a login by email is recorded
		// like one by username; otherwise what was typed.
		auditUsername, _ := h.Snapshot().ResolveIdentifier(username)
		h.SignIn.RecordAudit(r, auditUsername, "oidc_login_failure", string(ae.Reason))
		// Generic error regardless of cause, to avoid user enumeration.
		retry(http.StatusOK, "login.invalid")
		return
	}

	next, err := h.SignIn.Continue(ctx, w, r, result.Username, returnTo, false)
	if err != nil {
		h.SignIn.fail(w, r, result.Username, err)
		return
	}
	event := "oidc_login_success"
	if next == "/login/mfa" {
		event = "oidc_login_mfa_sent"
	}
	h.SignIn.RecordAudit(r, result.Username, event, "")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

type logoutPageData struct {
	Title     string
	CSRFToken string
	Action    string
	Params    url.Values
}

// handleLogout logs out on a form post. A plain link, which any site can point
// a browser to, only gets the question.
func (h *Handlers) handleLogout(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.Sessions.CurrentUser(r); ok {
		if !h.Confirmed(r) {
			h.AskLogout(w, r, "/logout", nil)
			return
		}
		if err := h.Logout(w, r); err != nil {
			h.SignIn.fail(w, r, "", err)
			return
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// Logout, Confirmed and AskLogout implement oidcserver.LogoutUI.
func (h *Handlers) Logout(w http.ResponseWriter, r *http.Request) error {
	return h.Sessions.Clear(w, r)
}

// Confirmed reports whether r comes from one of our own forms.
func (h *Handlers) Confirmed(r *http.Request) bool {
	return r.Method == http.MethodPost && ValidCSRF(r)
}

// AskLogout shows the confirmation page, which posts params to action.
func (h *Handlers) AskLogout(w http.ResponseWriter, r *http.Request, action string, params url.Values) {
	h.UI.Render(w, r, logoutTmpl, logoutPageData{
		Title: h.UI.T(r, "logout.title"), CSRFToken: IssueCSRFToken(w, r, h.TrustedProxies.IsForwardedHTTPS(r)),
		Action: action, Params: params,
	})
}

// sanitizeReturnTo only allows same-site relative paths, guarding against
// open-redirect via a crafted return_to value. Browsers read a backslash as a
// slash and drop tabs and newlines, so any of those could turn a harmless
// looking path into "//other-site".
func sanitizeReturnTo(v string) string {
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") ||
		strings.Contains(v, `\`) || strings.ContainsFunc(v, unicode.IsControl) {
		return "/"
	}
	return v
}
