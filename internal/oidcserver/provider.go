package oidcserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"declarativeauth/internal/auth"
	"declarativeauth/internal/config"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Provider is the minimal OIDC authorization-code+PKCE provider. Registered
// clients are read from Snapshot() (identity.Snapshot.OIDCClients) on every
// request rather than cached at startup, so oidc-clients.yaml edits
// hot-reload the same way users.yaml/groups.yaml already do.
type Provider struct {
	Issuer          string
	Keys            *KeyStore
	Codes           *store.OIDCCodeStore
	Sessions        *store.SessionStore
	Revocations     *store.RevokedTokenStore
	RefreshTokenTTL time.Duration
	Snapshot        func() *identity.Snapshot
	// CurrentUserWithAuthTime resolves the web session cookie on a request
	// to a username and when that session was first created (a proxy for
	// OIDC's auth_time), used to honor the authorize request's max_age.
	CurrentUserWithAuthTime func(r *http.Request) (username string, authTime time.Time, ok bool)
	Logger                  *slog.Logger
	// RateLimiter throttles client-secret guessing (nil disables throttling),
	// with the same persisted backoff mechanism as login -- see
	// auth.RateLimiter. Rejected codes and refresh tokens don't count: they
	// are far too long to guess, and anyone can make a client submit bad
	// ones, which would lock out that client.
	RateLimiter    *auth.RateLimiter
	TrustedProxies *auth.TrustedProxies
	// LogoutUI clears the web session, after asking the user if need be (see
	// handleEndSession).
	LogoutUI LogoutUI
}

// LogoutUI is the part of the web UI that logging out involves. An interface
// rather than an import of the web package, matching how
// CurrentUserWithAuthTime is threaded in.
type LogoutUI interface {
	// Logout ends the web session of r.
	Logout(w http.ResponseWriter, r *http.Request) error
	// Confirmed reports whether r was submitted from the AskLogout page.
	Confirmed(r *http.Request) bool
	// AskLogout shows a page that posts params to action if the user agrees.
	AskLogout(w http.ResponseWriter, r *http.Request, action string, params url.Values)
}

// NewProvider builds a Provider from server config.
func NewProvider(cfg *config.ServerConfig, keys *KeyStore, codes *store.OIDCCodeStore, sessions *store.SessionStore, revocations *store.RevokedTokenStore, snapshot func() *identity.Snapshot, currentUserWithAuthTime func(r *http.Request) (string, time.Time, bool), logoutUI LogoutUI, logger *slog.Logger, rateLimiter *auth.RateLimiter, trustedProxies *auth.TrustedProxies) *Provider {
	return &Provider{
		Issuer:                  cfg.OIDC.Issuer,
		Keys:                    keys,
		Codes:                   codes,
		Sessions:                sessions,
		Revocations:             revocations,
		RefreshTokenTTL:         cfg.OIDC.RefreshTokenTTL.Std(),
		Snapshot:                snapshot,
		CurrentUserWithAuthTime: currentUserWithAuthTime,
		LogoutUI:                logoutUI,
		Logger:                  logger,
		RateLimiter:             rateLimiter,
		TrustedProxies:          trustedProxies,
	}
}

// clientIP resolves the request's client IP through TrustedProxies, or ""
// if that's unset/unresolvable -- RateLimiter treats an empty IP key as
// "skip the IP dimension", the same convention used elsewhere.
func (p *Provider) clientIP(r *http.Request) string {
	if p.TrustedProxies == nil {
		return ""
	}
	if ip := p.TrustedProxies.ClientIP(r); ip != nil {
		return ip.String()
	}
	return ""
}

// limiterKey is per client and source address, so that junk requests sent in a
// client's name from elsewhere can't lock out the real one.
func (p *Provider) limiterKey(r *http.Request, clientID string) string {
	return clientID + "@" + p.clientIP(r)
}

// clientRateLimited checks (and, if locked, responds to) the client
// authentication rate limit. Returns true if the request was rejected
// (response already written) and processing must stop.
func (p *Provider) clientRateLimited(w http.ResponseWriter, r *http.Request, clientID string) bool {
	if p.RateLimiter == nil {
		return false
	}
	locked, err := p.RateLimiter.IsLocked(r.Context(), p.limiterKey(r, clientID), p.clientIP(r))
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return true
	}
	if locked {
		writeTokenError(w, http.StatusTooManyRequests, "slow_down")
		return true
	}
	return false
}

func (p *Provider) recordClientResult(r *http.Request, clientID string, success bool) {
	if p.RateLimiter == nil {
		return
	}
	record := p.RateLimiter.RecordFailure
	if success {
		record = p.RateLimiter.RecordSuccess
	}
	if err := record(r.Context(), p.limiterKey(r, clientID), p.clientIP(r)); err != nil && p.Logger != nil {
		p.Logger.Error("failed to record client authentication for rate limiting", "component", "oidcserver", "success", success, "error", err)
	}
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

// containsToken reports whether token appears among spaceDelimited's
// space-separated values -- used for the "prompt" authorize parameter,
// which OIDC Core defines as a space-delimited list (e.g. "login consent").
func containsToken(spaceDelimited, token string) bool {
	for _, t := range strings.Fields(spaceDelimited) {
		if t == token {
			return true
		}
	}
	return false
}

// NewMux builds the http.ServeMux for the OIDC provider surface.
//
// CORS is deliberately split in two tiers: discovery/JWKS carry no secrets
// and exist specifically so an RP can bootstrap itself before it's done
// anything provider-specific, so they're open to any origin
// (Access-Control-Allow-Origin: *). /token, /userinfo, /revoke, and
// /introspect are scoped to origins matching a registered client's
// redirect_uri (see originAllowed) -- this is what makes the PKCE public-
// client flow actually usable from a browser-based SPA calling fetch()
// directly, which the server already supported at the protocol level but
// couldn't serve to a browser without this. /authorize is a full-page
// navigation/redirect, never a fetch() target, so it carries no CORS
// headers at all.
func (p *Provider) NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", withOpenCORS(p.handleDiscovery))
	mux.HandleFunc("/.well-known/jwks.json", withOpenCORS(p.handleJWKS))
	mux.HandleFunc("/authorize", p.handleAuthorize)
	mux.HandleFunc("/token", p.withCORS(p.handleToken))
	mux.HandleFunc("/userinfo", p.withCORS(p.handleUserinfo))
	mux.HandleFunc("/revoke", p.withCORS(p.handleRevoke))
	mux.HandleFunc("/introspect", p.withCORS(p.handleIntrospect))
	mux.HandleFunc("/endsession", p.handleEndSession)
	return mux
}

// withOpenCORS marks a response as fetchable from any origin -- for
// endpoints that are public metadata with no secrets and no per-caller
// behavior (discovery, JWKS).
func withOpenCORS(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h(w, r)
	}
}

// originAllowed reports whether origin (scheme://host[:port]) matches a
// registered redirect_uri's origin for any client -- the same trust
// boundary /authorize already enforces (RedirectURIAllowed), reused here
// rather than a separate allowlist so there's one place that defines "an
// origin this deployment's clients actually run on".
func (p *Provider) originAllowed(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	target := u.Scheme + "://" + u.Host
	for _, c := range p.Snapshot().OIDCClients {
		for _, ru := range c.RedirectURIs {
			ruURL, err := url.Parse(ru)
			if err == nil && ruURL.Scheme+"://"+ruURL.Host == target {
				return true
			}
		}
	}
	return false
}

// withCORS allows cross-origin fetch() calls only from an origin registered
// on some client's redirect_uri (see originAllowed) -- unlike
// withOpenCORS, these endpoints can involve a bearer token or client
// credentials, so a blanket "*" would let any web page read the response.
func (p *Provider) withCORS(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin != "" && p.originAllowed(origin)
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			if allowed {
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Tokens and personal data, in every response behind this wrapper.
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	}
}

func (p *Provider) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                        p.Issuer,
		"authorization_endpoint":                        p.Issuer + "/authorize",
		"token_endpoint":                                p.Issuer + "/token",
		"userinfo_endpoint":                             p.Issuer + "/userinfo",
		"jwks_uri":                                      p.Issuer + "/.well-known/jwks.json",
		"revocation_endpoint":                           p.Issuer + "/revoke",
		"introspection_endpoint":                        p.Issuer + "/introspect",
		"end_session_endpoint":                          p.Issuer + "/endsession",
		"response_types_supported":                      []string{"code"},
		"grant_types_supported":                         []string{"authorization_code", "refresh_token", "client_credentials"},
		"subject_types_supported":                       []string{"public"},
		"id_token_signing_alg_values_supported":         p.Keys.SupportedAlgorithms(),
		"scopes_supported":                              []string{"openid", "profile", "email", "groups"},
		"token_endpoint_auth_methods_supported":         []string{"none", "client_secret_post", "client_secret_basic"},
		"revocation_endpoint_auth_methods_supported":    []string{"none", "client_secret_post", "client_secret_basic"},
		"introspection_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":              []string{"S256"},
		"claims_supported":                              []string{"sub", "auth_time", "email", "name", "given_name", "family_name", "preferred_username", "groups"},
		"claims_parameter_supported":                    false,
		"request_uri_parameter_supported":               false,
		"require_request_uri_registration":              false,
		"prompt_values_supported":                       []string{"none", "login"},
		"backchannel_logout_supported":                  false,
		"frontchannel_logout_supported":                 false,
	})
}

func (p *Provider) handleJWKS(w http.ResponseWriter, r *http.Request) {
	keys, err := p.Keys.JWKS(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"keys": keys})
}

func (p *Provider) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		// Continue as a GET: the browser doesn't send the session cookie
		// along with a form posted from another site.
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/authorize?"+r.Form.Encode(), http.StatusSeeOther)
		return
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	scope := q.Get("scope")
	state := q.Get("state")
	nonce := q.Get("nonce")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	prompt := q.Get("prompt")
	loginHint := q.Get("login_hint")
	maxAge := q.Get("max_age")
	// acr_values is accepted (so a client sending it doesn't get an
	// unrecognized-parameter error) but not enforced: there's only one
	// authentication context here (password or passkey via the shared web
	// login), no distinct ACR tiers to select between.
	_ = q.Get("acr_values")

	// redirect_uri must be present and pre-registered before we can trust it
	// enough to redirect errors to it at all (RFC 6749 §4.1.2.1) -- an
	// empty/unregistered value can only be reported inline, never via
	// redirect, since redirecting to it is exactly the open-redirect risk
	// this check exists to prevent.
	if redirectURI == "" {
		http.Error(w, "missing redirect_uri", http.StatusBadRequest)
		return
	}
	client, ok := p.Snapshot().OIDCClients[clientID]
	if !ok || !RedirectURIAllowed(client, redirectURI) {
		http.Error(w, "unknown client_id or redirect_uri", http.StatusBadRequest)
		return
	}
	if responseType != "code" {
		p.redirectError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	if client.Public && (codeChallenge == "" || codeChallengeMethod != "S256") {
		p.redirectError(w, r, redirectURI, state, "invalid_request", "PKCE (code_challenge with code_challenge_method=S256) is required for public clients")
		return
	}

	username, authTime, authenticated := p.CurrentUserWithAuthTime(r)

	// Sent to /login to authenticate again, the user comes back to this same
	// URL, prompt=login included. reauthParam, added on the way out, says when
	// that was: a login since then is the one that was asked for.
	reauthed := false
	if since, err := strconv.ParseInt(q.Get(reauthParam), 10, 64); err == nil {
		asked := time.Unix(since, 0)
		reauthed = time.Since(asked) < reauthWindow && !authTime.Before(asked.Add(-5*time.Second)) // clocks may differ slightly
	}
	needsReauth := false
	if authenticated && !reauthed {
		needsReauth = containsToken(prompt, "login")
		if seconds, err := strconv.Atoi(maxAge); err == nil && seconds >= 0 {
			needsReauth = needsReauth || time.Since(authTime) >= time.Duration(seconds)*time.Second
		}
	}

	if !authenticated || needsReauth {
		if containsToken(prompt, "none") {
			// OIDC Core §3.1.2.1: prompt=none means never show UI -- if we
			// can't silently satisfy the request, fail instead of
			// redirecting to a login page the caller explicitly said not to
			// show.
			p.redirectError(w, r, redirectURI, state, "login_required", "no active session satisfies the request without user interaction")
			return
		}
		q.Set(reauthParam, strconv.FormatInt(time.Now().Unix(), 10))
		back := url.URL{Path: "/authorize", RawQuery: q.Encode()}
		loginURL := "/login?return_to=" + url.QueryEscape(back.RequestURI())
		if needsReauth {
			// Without it, /login sends a signed-in user straight back here.
			loginURL += "&prompt=login"
		}
		if loginHint != "" {
			loginURL += "&login_hint=" + url.QueryEscape(loginHint)
		}
		http.Redirect(w, r, loginURL, http.StatusSeeOther)
		return
	}

	code, err := randomToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	ac := store.OIDCAuthCode{
		Code: code, ClientID: clientID, Username: username, RedirectURI: redirectURI, Scope: grantedScope(client, scope),
		AuthTime: authTime,
		Nonce:    nonce, CodeChallenge: codeChallenge, CodeChallengeMethod: codeChallengeMethod,
		ExpiresAt: time.Now().Add(2 * time.Minute),
	}
	if err := p.Codes.Insert(r.Context(), ac); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	dest, _ := url.Parse(redirectURI)
	qs := dest.Query()
	qs.Set("code", code)
	qs.Set("iss", p.Issuer) // RFC 9207: lets the RP detect mix-up attacks across issuers
	if state != "" {
		qs.Set("state", state)
	}
	dest.RawQuery = qs.Encode()
	http.Redirect(w, r, dest.String(), http.StatusSeeOther)
}

const (
	reauthParam = "da_reauth_since"
	// reauthWindow bounds what forging reauthParam can achieve to accepting a
	// login this recent. Clients to which it matters check auth_time.
	reauthWindow = 15 * time.Minute
)

// standardScopes are the ones that mean something to this provider.
var standardScopes = []string{"openid", "profile", "email", "groups"}

// grantedScope drops requested scopes that aren't standard and weren't
// declared for client: a service reading them from a token must be able to
// rely on the administrator having granted them.
func grantedScope(client identity.OIDCClient, requested string) string {
	var granted []string
	for _, s := range strings.Fields(requested) {
		if slices.Contains(standardScopes, s) || slices.Contains(client.Scopes, s) {
			granted = append(granted, s)
		}
	}
	return strings.Join(granted, " ")
}

func (p *Provider) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, errCode, description string) {
	dest, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, errCode, http.StatusBadRequest)
		return
	}
	qs := dest.Query()
	qs.Set("error", errCode)
	if description != "" {
		qs.Set("error_description", description)
	}
	qs.Set("iss", p.Issuer)
	if state != "" {
		qs.Set("state", state)
	}
	dest.RawQuery = qs.Encode()
	http.Redirect(w, r, dest.String(), http.StatusSeeOther)
}

func (p *Provider) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	switch r.FormValue("grant_type") {
	case "authorization_code":
		p.handleAuthorizationCodeGrant(w, r)
	case "refresh_token":
		p.handleRefreshTokenGrant(w, r)
	case "client_credentials":
		p.handleClientCredentialsGrant(w, r)
	default:
		writeTokenError(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

// authenticateClient validates client credentials the way RFC 6749 §2.3.1
// requires: HTTP Basic (client_secret_basic) takes precedence over the POST
// body (client_secret_post) when both are present, and a Basic-auth
// client_id must match the form's if both are given. Shared across every
// /token grant type. Writes the RFC 6749 §5.2 invalid_client error itself on
// failure.
//
// RFC 6749 has clients form-encode both halves of the Basic credentials, but
// many don't, so a secret is accepted either way.
func (p *Provider) authenticateClient(w http.ResponseWriter, r *http.Request) (client identity.OIDCClient, clientID string, ok bool) {
	clientID = r.FormValue("client_id")
	secrets := []string{r.FormValue("client_secret")}
	if basicID, basicSecret, hasBasic := r.BasicAuth(); hasBasic {
		secrets = []string{basicSecret}
		if decoded, err := url.QueryUnescape(basicSecret); err == nil {
			secrets = append(secrets, decoded)
		}
		if _, known := p.Snapshot().OIDCClients[basicID]; !known {
			if decoded, err := url.QueryUnescape(basicID); err == nil {
				basicID = decoded
			}
		}
		if basicID != clientID && clientID != "" {
			writeTokenClientAuthError(w, "invalid_client")
			return identity.OIDCClient{}, "", false
		}
		clientID = basicID
	}

	client, found := p.Snapshot().OIDCClients[clientID]
	if found && client.Public {
		return client, clientID, true // nothing to verify, so nothing to throttle
	}
	if p.clientRateLimited(w, r, clientID) {
		return identity.OIDCClient{}, "", false
	}
	valid := false
	for _, s := range secrets {
		valid = valid || (found && subtle.ConstantTimeCompare([]byte(s), []byte(client.ClientSecret)) == 1)
	}
	p.recordClientResult(r, clientID, valid)
	if !valid {
		writeTokenClientAuthError(w, "invalid_client")
		return identity.OIDCClient{}, "", false
	}
	return client, clientID, true
}

func (p *Provider) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request) {
	_, clientID, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}

	code := r.FormValue("code")
	verifier := r.FormValue("code_verifier")
	redirectURI := r.FormValue("redirect_uri")

	accessJTI, err := randomToken(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sessionID := uuid.New()
	ac, err := p.Codes.Redeem(r.Context(), code, store.Issued{SessionID: sessionID, AccessJTI: accessJTI})
	if errors.Is(err, store.ErrCodeReplayed) && p.Logger != nil {
		p.Logger.Warn("authorization code replayed, its tokens were revoked", "component", "oidcserver", "client_id", clientID)
	}
	if err != nil || ac.ClientID != clientID {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	// RFC 6749 §4.1.3: since /authorize always requires a redirect_uri
	// (see RedirectURIAllowed), the token request's must match it exactly.
	if redirectURI != ac.RedirectURI {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if ac.CodeChallenge == "" {
		// A code_verifier with no code_challenge on file means either a
		// confused client or an attempt to slip PKCE material into a code
		// that never went through PKCE at /authorize -- reject outright
		// rather than silently ignoring it.
		if verifier != "" {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
	} else {
		sum := sha256.Sum256([]byte(verifier))
		computed := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(computed), []byte(ac.CodeChallenge)) != 1 {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "PKCE verification failed"})
			return
		}
	}

	// The account may have been disabled since /authorize.
	if _, active := p.Snapshot().ActiveUser(ac.Username); !active {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	idToken, accessToken, err := p.issueTokens(ac.Username, clientID, ac.Scope, ac.Nonce, accessJTI, ac.AuthTime)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	refreshToken, err := p.issueRefreshToken(r.Context(), sessionID, ac.Username, clientID, ac.Scope, ac.AuthTime)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]any{
		"access_token":  accessToken,
		"id_token":      idToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    900,
		"scope":         ac.Scope,
	})
}

func (p *Provider) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	_, clientID, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}

	sessionID, secret, ok := strings.Cut(r.FormValue("refresh_token"), ".")
	if !ok {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	id, err := uuid.Parse(sessionID)
	if err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	newSecret, err := randomToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sess, err := p.Sessions.RotateRefreshToken(r.Context(), id, clientID, hashToken(secret), hashToken(newSecret), time.Now().Add(p.RefreshTokenTTL))
	if err != nil {
		if errors.Is(err, store.ErrRefreshTokenReused) && p.Logger != nil {
			p.Logger.Warn("refresh token reuse detected, session revoked", "component", "oidcserver", "session_id", sessionID, "client_id", clientID)
		}
		writeTokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	if _, active := p.Snapshot().ActiveUser(sess.Username); !active {
		if err := p.Sessions.Revoke(r.Context(), id); err != nil && p.Logger != nil {
			p.Logger.Error("failed to revoke the session of an inactive user", "component", "oidcserver", "username", sess.Username, "error", err)
		}
		writeTokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	accessJTI, err := randomToken(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	idToken, accessToken, err := p.issueTokens(sess.Username, clientID, sess.Scope, "", accessJTI, sess.AuthTime)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]any{
		"access_token":  accessToken,
		"id_token":      idToken,
		"refresh_token": id.String() + "." + newSecret,
		"token_type":    "Bearer",
		"expires_in":    900,
	})
}

// handleClientCredentialsGrant is the machine-to-machine grant (RFC 6749
// §4.4): no user context, no ID token, no refresh token -- a service client
// can just request a new access token directly using its own credentials.
// Restricted to confidential clients: a "public" client has no secret to
// authenticate with, so allowing it here would let anyone claiming a known
// public client_id mint tokens with no proof of identity at all.
func (p *Provider) handleClientCredentialsGrant(w http.ResponseWriter, r *http.Request) {
	client, clientID, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}
	if client.Public {
		writeTokenError(w, http.StatusBadRequest, "unauthorized_client")
		return
	}

	// Only what was declared for this client. The standard scopes describe a
	// user, and there is none here.
	scope := strings.Join(strings.Fields(r.FormValue("scope")), " ")
	for _, s := range strings.Fields(scope) {
		if !slices.Contains(client.Scopes, s) {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "invalid_scope", "error_description": "scope not declared for this client: " + s})
			return
		}
	}
	jti, err := randomToken(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	accessToken, err := p.sign(accessTokenType, jwt.MapClaims{
		"iss": p.Issuer, "sub": clientID, "aud": clientID, "client_id": clientID, "scope": scope, "jti": jti,
		subjectTypeClaim: "client",
		"exp":            now.Add(15 * time.Minute).Unix(), "iat": now.Unix(),
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   900,
		"scope":        scope,
	})
}

// issueTokens signs a fresh ID token + access token pair for username/scope.
// Each gets its own random jti claim, which /revoke and /introspect use to
// denylist/inspect an individual token ahead of its natural expiry (see
// store.RevokedTokenStore) -- otherwise a self-contained JWT has no
// server-side revocation point at all.
//
// The access token is signed first so its at_hash (OIDC Core §3.1.3.6) can
// go in the ID token: a hash of the access token that lets the RP verify
// the two weren't mismatched/substituted in transit. Both are always
// returned from /token in the same response here (this provider has no
// implicit/hybrid flow, which is the only case at_hash is strictly
// required), but including it is cheap and some conformance suites expect
// it whenever both tokens are present.
func (p *Provider) issueTokens(username, clientID, scope, nonce, accessJTI string, authTime time.Time) (idToken, accessToken string, err error) {
	snap := p.Snapshot()
	now := time.Now()

	accessClaims := jwt.MapClaims{
		"iss": p.Issuer, "sub": username, "aud": clientID, "client_id": clientID, "scope": scope, "jti": accessJTI,
		subjectTypeClaim: "user",
		"exp":            now.Add(15 * time.Minute).Unix(), "iat": now.Unix(),
	}
	accessToken, err = p.sign(accessTokenType, accessClaims)
	if err != nil {
		return "", "", err
	}

	idJTI, err := randomToken(16)
	if err != nil {
		return "", "", err
	}
	idClaims := jwt.MapClaims{
		"iss": p.Issuer, "sub": username, "aud": clientID, "jti": idJTI, "at_hash": atHash(accessToken),
		"exp": now.Add(15 * time.Minute).Unix(), "iat": now.Unix(),
	}
	if !authTime.IsZero() {
		idClaims["auth_time"] = authTime.Unix()
	}
	if nonce != "" {
		idClaims["nonce"] = nonce
	}
	for k, v := range Claims(snap, username, scope) {
		if k != "sub" {
			idClaims[k] = v
		}
	}
	idToken, err = p.sign("JWT", idClaims)
	if err != nil {
		return "", "", err
	}
	return idToken, accessToken, nil
}

// atHash computes the OIDC Core §3.1.3.6 at_hash: the left half of
// SHA-256(access_token), base64url-encoded. Both of this provider's signing
// algorithms (ES256, RS256) specify SHA-256 (the "256" in each name), so the
// hash function doesn't need to vary by key the way the spec allows for.
func atHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// issueRefreshToken creates a new session row (the same store backing the
// web login cookie, see store.Session) and returns the opaque bearer value
// "<session id>.<secret>" -- the id names the row for lookup, the secret is
// what's hashed and compared, exactly like the web session cookie format.
func (p *Provider) issueRefreshToken(ctx context.Context, id uuid.UUID, username, clientID, scope string, authTime time.Time) (string, error) {
	secret, err := randomToken(32)
	if err != nil {
		return "", err
	}
	if err := p.Sessions.Create(ctx, store.Session{
		ID: id, Username: username, ClientID: clientID, Scope: scope,
		RefreshTokenHash: hashToken(secret), ExpiresAt: time.Now().Add(p.RefreshTokenTTL),
		AuthTime: authTime,
	}); err != nil {
		return "", err
	}
	return id.String() + "." + secret, nil
}

// writeTokenError writes an RFC 6749 §5.2-shaped error body with the
// required non-200 status code, so client libraries branch on status
// rather than trying to parse the body as a successful token response.
func writeTokenError(w http.ResponseWriter, status int, errCode string) {
	writeJSONStatus(w, status, map[string]any{"error": errCode})
}

// writeTokenClientAuthError writes an invalid_client failure per RFC 6749
// §5.2: 401 with a WWW-Authenticate challenge.
func writeTokenClientAuthError(w http.ResponseWriter, errCode string) {
	w.Header().Set("WWW-Authenticate", `Basic realm="oidc"`)
	writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"error": errCode})
}

const (
	// accessTokenType is the typ header of access tokens (RFC 9068). An ID
	// token, which has "JWT", must not work as one: clients hand ID tokens
	// around as proof of login, not as a credential.
	accessTokenType = "at+jwt"
	// subjectTypeClaim says whether an access token's sub is a "user" or, for
	// the client_credentials grant, a "client". The names could be equal.
	subjectTypeClaim = "sub_type"
)

func (p *Provider) sign(typ string, claims jwt.MapClaims) (string, error) {
	key := p.Keys.Current()
	token := jwt.NewWithClaims(key.SigningMethod(), claims)
	token.Header["kid"] = key.Kid
	token.Header["typ"] = typ
	return token.SignedString(key.Signer)
}

// parseToken verifies raw as a JWT signed by this provider and returns its
// type and claims. Expiry is checked unless allowExpired.
func (p *Provider) parseToken(ctx context.Context, raw string, allowExpired bool) (typ string, claims jwt.MapClaims, ok bool) {
	lookup := p.Keys.Lookup
	opts := []jwt.ParserOption{jwt.WithValidMethods([]string{"ES256", "RS256"})}
	if allowExpired {
		lookup = p.Keys.LookupRetired
		opts = append(opts, jwt.WithoutClaimsValidation())
	} else {
		opts = append(opts, jwt.WithExpirationRequired())
	}
	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, ok := lookup(ctx, kid)
		if !ok {
			return nil, fmt.Errorf("unknown key id %q", kid)
		}
		return key.Signer.Public(), nil
	}, opts...)
	if err != nil {
		return "", nil, false
	}
	claims, ok = token.Claims.(jwt.MapClaims)
	if !ok || claims["iss"] != p.Issuer {
		return "", nil, false
	}
	typ, _ = token.Header["typ"].(string)
	return typ, claims, true
}

// liveToken is parseToken for a token that must still be usable: not expired,
// not individually revoked, and for a subject that still exists and isn't
// disabled.
func (p *Provider) liveToken(ctx context.Context, raw string) (typ string, claims jwt.MapClaims, ok bool) {
	typ, claims, ok = p.parseToken(ctx, raw, false)
	if !ok {
		return "", nil, false
	}
	if jti, _ := claims["jti"].(string); jti != "" {
		if revoked, err := p.Revocations.IsRevoked(ctx, jti); err != nil || revoked {
			return "", nil, false
		}
	}
	sub, _ := claims["sub"].(string)
	snap := p.Snapshot()
	if claims[subjectTypeClaim] == "client" {
		_, ok = snap.OIDCClients[sub]
	} else {
		_, ok = snap.ActiveUser(sub)
	}
	return typ, claims, ok
}

func (p *Provider) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	authz := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(authz) <= len(prefix) || authz[:len(prefix)] != prefix {
		unauthorizedUserinfo(w, "invalid_token", "missing bearer token")
		return
	}
	raw := authz[len(prefix):]

	typ, claims, ok := p.liveToken(r.Context(), raw)
	if !ok || typ != accessTokenType || claims[subjectTypeClaim] != "user" {
		unauthorizedUserinfo(w, "invalid_token", "the access token is malformed, expired, or revoked")
		return
	}
	sub, _ := claims["sub"].(string)
	scope, _ := claims["scope"].(string)

	snap := p.Snapshot()
	writeJSON(w, Claims(snap, sub, scope))
}

// unauthorizedUserinfo rejects a bearer token per RFC 6750 §3, which
// requires a WWW-Authenticate challenge on 401 responses -- both there and
// in a JSON body, so clients that only look at the body (rather than
// parsing the challenge header) still get a machine-readable reason.
func unauthorizedUserinfo(w http.ResponseWriter, errCode, description string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="`+errCode+`", error_description="`+description+`"`)
	writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"error": errCode, "error_description": description})
}

// handleIntrospect implements RFC 7662: given a token (access or
// refresh), report whether it's currently active plus a few standard
// fields. Always 200 with {"active": false} for anything invalid/expired/
// revoked/not-recognized -- per RFC 7662 §2.2, this endpoint never signals
// "invalid token" via an error status, since doing so would let a client
// distinguish "malformed" from "valid but revoked", an oracle the spec
// deliberately avoids. An ID token is never active: it isn't a credential.
func (p *Provider) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	client, _, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}
	// Naming a public client proves nothing, and the answer has personal data.
	if client.Public {
		writeTokenClientAuthError(w, "invalid_client")
		return
	}

	raw := r.FormValue("token")
	if typ, claims, ok := p.liveToken(r.Context(), raw); ok && typ == accessTokenType {
		resp := map[string]any{
			"active": true, "token_type": "Bearer",
			"iss": claims["iss"], "sub": claims["sub"], "aud": claims["aud"],
			"exp": claims["exp"], "iat": claims["iat"], "client_id": claims["aud"],
		}
		if scope, ok := claims["scope"]; ok {
			resp["scope"] = scope
		}
		writeJSON(w, resp)
		return
	}

	if sessionID, secret, ok := strings.Cut(raw, "."); ok {
		if id, err := uuid.Parse(sessionID); err == nil {
			if sess, err := p.Sessions.GetByID(r.Context(), id); err == nil {
				_, active := p.Snapshot().ActiveUser(sess.Username)
				valid := active && sess.ClientID != store.WebClientID && sess.RevokedAt == nil && time.Now().Before(sess.ExpiresAt) &&
					subtle.ConstantTimeCompare([]byte(sess.RefreshTokenHash), []byte(hashToken(secret))) == 1
				if valid {
					writeJSON(w, map[string]any{
						"active": true, "token_type": "refresh_token",
						"sub": sess.Username, "client_id": sess.ClientID, "scope": sess.Scope,
						"exp": sess.ExpiresAt.Unix(),
					})
					return
				}
			}
		}
	}

	writeJSON(w, map[string]any{"active": false})
}

// handleRevoke implements RFC 7009. Accepts either a refresh token
// ("<session id>.<secret>") or a self-contained access/ID token JWT.
// Per RFC 7009 §2.2, always responds 200 regardless of whether the token
// was found/valid/already-revoked (only a client authentication failure
// gets a different status), so the endpoint can't be used to probe which
// tokens are live.
func (p *Provider) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	_, clientID, ok := p.authenticateClient(w, r)
	if !ok {
		return
	}

	raw := r.FormValue("token")

	if sessionID, secret, cut := strings.Cut(raw, "."); cut {
		if id, err := uuid.Parse(sessionID); err == nil {
			if sess, err := p.Sessions.GetByID(r.Context(), id); err == nil &&
				sess.ClientID == clientID &&
				subtle.ConstantTimeCompare([]byte(sess.RefreshTokenHash), []byte(hashToken(secret))) == 1 {
				if err := p.Sessions.Revoke(r.Context(), id); err != nil {
					p.revocationFailed(w, err)
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	if _, claims, ok := p.parseToken(r.Context(), raw, false); ok && claims["aud"] == clientID {
		if jti, _ := claims["jti"].(string); jti != "" {
			if expFloat, ok := claims["exp"].(float64); ok {
				if err := p.Revocations.Revoke(r.Context(), jti, time.Unix(int64(expFloat), 0)); err != nil {
					p.revocationFailed(w, err)
					return
				}
			}
		}
	}
	w.WriteHeader(http.StatusOK)
}

// revocationFailed tells the client to try again (RFC 7009 section 2.2.1): it
// must not believe that a token is dead when it isn't.
func (p *Provider) revocationFailed(w http.ResponseWriter, err error) {
	if p.Logger != nil {
		p.Logger.Error("token revocation failed", "component", "oidcserver", "error", err)
	}
	w.Header().Set("Retry-After", "5")
	writeTokenError(w, http.StatusServiceUnavailable, "server_error")
}

// handleEndSession implements RP-Initiated Logout: it clears the caller's
// web session (so /authorize won't silently treat them as still logged in),
// then either redirects to post_logout_redirect_uri -- only if it's
// pre-registered for the client, the same open-redirect guard /authorize's
// redirect_uri already gets -- or renders a plain confirmation.
//
// id_token_hint, if present and verifiable, is authoritative for which
// client's post_logout_redirect_uri list to check, overriding a client_id
// query parameter -- an attacker shouldn't be able to redirect to a URI
// registered for a *different* client just by naming it in the query string.
// It may have expired: a client logs its user out long after the login.
//
// Any site can send a browser here, so unless the hint shows that the request
// comes from a client the current user signed in to, the user is asked first.
func (p *Provider) handleEndSession(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	idTokenHint := r.FormValue("id_token_hint")
	postLogoutURI := r.FormValue("post_logout_redirect_uri")
	state := r.FormValue("state")
	clientID := r.FormValue("client_id")

	hintedUser := ""
	if idTokenHint != "" {
		if typ, claims, ok := p.parseToken(r.Context(), idTokenHint, true); ok && typ != accessTokenType {
			if aud, _ := claims["aud"].(string); aud != "" {
				clientID = aud
				hintedUser, _ = claims["sub"].(string)
			}
		}
	}

	if username, _, signedIn := p.CurrentUserWithAuthTime(r); signedIn {
		if username != hintedUser && !p.LogoutUI.Confirmed(r) {
			params := url.Values{}
			for _, k := range []string{"id_token_hint", "post_logout_redirect_uri", "state", "client_id"} {
				if v := r.FormValue(k); v != "" {
					params.Set(k, v)
				}
			}
			p.LogoutUI.AskLogout(w, r, "/endsession", params)
			return
		}
		if err := p.LogoutUI.Logout(w, r); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}

	// Without anywhere to go back to.
	done := func() {
		if p.LogoutUI.Confirmed(r) { // someone is looking at it
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		writeJSON(w, map[string]any{"status": "logged_out"})
	}
	if postLogoutURI == "" {
		done()
		return
	}
	client, ok := p.Snapshot().OIDCClients[clientID]
	if !ok || !PostLogoutRedirectURIAllowed(client, postLogoutURI) {
		done()
		return
	}
	dest, err := url.Parse(postLogoutURI)
	if err != nil {
		done()
		return
	}
	if state != "" {
		qs := dest.Query()
		qs.Set("state", state)
		dest.RawQuery = qs.Encode()
	}
	http.Redirect(w, r, dest.String(), http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
