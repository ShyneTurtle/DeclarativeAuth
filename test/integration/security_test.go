//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"declarativeauth/internal/config"
	"declarativeauth/internal/server"
	"declarativeauth/internal/store"

	"github.com/descope/virtualwebauthn"
	goldap "github.com/go-ldap/ldap/v3"
)

// The tests in this file each reproduce a way around a protection that once
// worked.

const secPassword = "CorrectHorse123!"

const secGroups = `apiVersion: declarativeauth.io/v1
kind: GroupList
groups:
  - {name: admins}
  - {name: secure-team, requireMFA: true}
  - {name: credential-verifiers}
`

const secClients = `apiVersion: declarativeauth.io/v1
kind: OIDCClientList
clients:
  - {clientID: app, clientSecret: "s3+cr%t", redirectURIs: ["http://app.example/cb"], postLogoutRedirectURIs: ["http://app.example/bye"]}
`

var secUsers = map[string]string{
	"boss":   `{username: boss, email: boss@example.com, memberOfGroups: [admins]}`,
	"secure": `{username: secure, email: secure@example.com, memberOfGroups: [secure-team]}`,
	"plain":  `{username: plain, email: plain@example.com}`,
	"svc":    `{username: svc, email: svc@example.com, memberOfGroups: [credential-verifiers]}`,
	"nomail": `{username: nomail}`,
}

type secEnv struct {
	*totpEnv
	holder   *config.SnapshotHolder
	accounts *server.AccountSync
	ldap     string
}

// declare applies the usual users with changes: username to its new line,
// empty to remove it. It does what a reload of the configuration does.
func (e *secEnv) declare(t *testing.T, changes map[string]string) {
	t.Helper()
	users := "apiVersion: declarativeauth.io/v1\nkind: UserList\nusers:\n"
	for name, line := range secUsers {
		if changed, ok := changes[name]; ok {
			line = changed
		}
		if line != "" {
			users += "  - " + line + "\n"
		}
	}
	dir := t.TempDir()
	for name, content := range map[string]string{"g.yaml": secGroups, "c.yaml": secClients, "u.yaml": users} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := config.LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.accounts.Apply(snap)
	e.holder.Set(snap)
}

func startSecEnv(t *testing.T, mutate func(*config.ServerConfig)) *secEnv {
	t.Helper()
	e := &secEnv{}
	e.totpEnv = startTOTPServerHolder(t, func(cfg *config.ServerConfig) {
		cfg.AdminUI.Enabled = true
		e.ldap = cfg.LDAP.ListenAddr
		if mutate != nil {
			mutate(cfg)
		}
	}, func(h *config.SnapshotHolder) { e.holder = h })
	e.accounts = &server.AccountSync{Accounts: &store.AccountStore{Pool: e.pool}, Logger: testLogger()}
	for name := range secUsers {
		seedPassword(t, e.pool, name, secPassword)
	}
	e.declare(t, nil)
	return e
}

func (e *secEnv) browser(t *testing.T) *browser {
	b := newBrowser(t, e.issuer)
	b.client.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if !strings.HasPrefix(r.URL.String(), e.issuer) {
			return http.ErrUseLastResponse // to the application, which doesn't exist
		}
		return nil
	}
	return b
}

// signIn logs in without MFA.
func (e *secEnv) signIn(t *testing.T, username string) *browser {
	t.Helper()
	b := e.browser(t)
	b.password(username, secPassword)
	if !b.has("da_session") {
		t.Fatalf("%s could not log in", username)
	}
	return b
}

func signedIn(b *browser) bool {
	resp, _ := b.get("/")
	return resp.Request.URL.Path == "/"
}

// code obtains an authorization code, empty if the user isn't signed in.
func (b *browser) code(extra string) string {
	resp, _ := b.get("/authorize?client_id=app&response_type=code&scope=openid&redirect_uri=http://app.example/cb" + extra)
	to, _ := url.Parse(resp.Header.Get("Location"))
	return to.Query().Get("code")
}

func (e *secEnv) token(t *testing.T, v url.Values) (int, map[string]any) {
	t.Helper()
	v.Set("client_id", "app")
	v.Set("client_secret", "s3+cr%t")
	resp, err := http.PostForm(e.issuer+"/token", v)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *secEnv) redeem(t *testing.T, code string) (int, map[string]any) {
	return e.token(t, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.example/cb"}})
}

func (e *secEnv) refresh(t *testing.T, tokens map[string]any) int {
	refresh, _ := tokens["refresh_token"].(string)
	status, _ := e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	return status
}

func (e *secEnv) userinfo(t *testing.T, tokens map[string]any) int {
	req, _ := http.NewRequest(http.MethodGet, e.issuer+"/userinfo", nil)
	req.Header.Set("Authorization", fmt.Sprint("Bearer ", tokens["access_token"]))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (e *secEnv) resetToken(t *testing.T, api, username string) string {
	t.Helper()
	clearMailcatcher(t, api)
	b := e.browser(t)
	b.get("/reset")
	b.post("/reset", url.Values{"email": {username}})
	link := waitForResetLink(t, api, username+"@example.com")
	return link[strings.Index(link, "token=")+len("token="):]
}

func (e *secEnv) confirmReset(t *testing.T, token, password string) (*browser, *http.Response) {
	b := e.browser(t)
	b.get("/reset")
	resp, _ := b.post("/reset/confirm", url.Values{"token": {token}, "password": {password}, "password_confirm": {password}})
	return b, resp
}

// An application gets refresh tokens for its users. They must not open the
// user's account on this server.
func TestSecurity_RefreshTokenIsNotASessionCookie(t *testing.T) {
	e := startSecEnv(t, nil)
	_, tokens := e.redeem(t, e.signIn(t, "boss").code(""))
	refresh, _ := tokens["refresh_token"].(string)
	if refresh == "" {
		t.Fatalf("no refresh token: %v", tokens)
	}
	app := e.browser(t)
	u, _ := url.Parse(e.issuer)
	app.jar.SetCookies(u, []*http.Cookie{{Name: "da_session", Value: refresh, Path: "/"}})
	for _, path := range []string{"/", "/admin"} {
		if resp, _ := app.get(path); resp.Request.URL.Path != "/login" {
			t.Errorf("GET %s with a refresh token as cookie: %d at %s", path, resp.StatusCode, resp.Request.URL.Path)
		}
	}
}

func TestSecurity_DisablingAUserEndsTheirAccess(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.signIn(t, "boss")
	code := b.code("")
	_, tokens := e.redeem(t, b.code(""))
	ldap, err := goldap.DialURL("ldap://" + e.ldap)
	if err != nil {
		t.Fatal(err)
	}
	defer ldap.Close()
	search := func() error {
		_, err := ldap.Search(goldap.NewSearchRequest("dc=example,dc=com", goldap.ScopeWholeSubtree, 0, 0, 0, false, "(uid=plain)", nil, nil))
		return err
	}
	if err := ldap.Bind("svc", secPassword); err != nil {
		t.Fatal(err)
	}
	if err := search(); err != nil {
		t.Fatal(err)
	}
	if e.userinfo(t, tokens) != http.StatusOK {
		t.Fatal("tokens don't work to begin with")
	}

	for name, line := range map[string]map[string]string{
		"disabled": {
			"boss": `{username: boss, email: boss@example.com, memberOfGroups: [admins], enabled: false}`,
			"svc":  `{username: svc, email: svc@example.com, enabled: false}`,
		},
		"removed": {"boss": "", "svc": ""},
	} {
		e.declare(t, line)
		if signedIn(b) {
			t.Errorf("%s: still signed in", name)
		}
		if resp, _ := b.get("/admin"); resp.Request.URL.Path == "/admin" {
			t.Errorf("%s: still has the admin UI", name)
		}
		if s := e.userinfo(t, tokens); s != http.StatusUnauthorized {
			t.Errorf("%s: /userinfo answers %d", name, s)
		}
		if s := e.refresh(t, tokens); s != http.StatusBadRequest {
			t.Errorf("%s: refresh answers %d", name, s)
		}
		if s, _ := e.redeem(t, code); s != http.StatusBadRequest {
			t.Errorf("%s: a pending code is exchanged: %d", name, s)
		}
		if err := search(); !goldap.IsErrorWithCode(err, goldap.LDAPResultInsufficientAccessRights) {
			t.Errorf("%s: LDAP connection still searches: %v", name, err)
		}
	}
}

// Whoever has the password must not get to try every code, by starting over or
// in parallel.
func TestSecurity_CodeGuessingIsLimited(t *testing.T) {
	e := startSecEnv(t, func(cfg *config.ServerConfig) { cfg.RateLimit = config.RateLimitConfig{} }) // even with the lockout off
	secret := e.enroll(t, "secure")
	guess := func(b *browser) { b.post("/login/mfa", url.Values{"code": {"000000"}}) }
	for range 6 {
		b := e.browser(t)
		b.password("secure", secPassword)
		csrf := b.csrf()
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if r, err := b.client.PostForm(e.issuer+"/login/mfa", url.Values{"code": {"000000"}, "csrf_token": {csrf}}); err == nil {
					r.Body.Close()
				}
			}()
		}
		wg.Wait()
		guess(b)
	}
	var checked int
	if err := e.pool.QueryRow(context.Background(), `SELECT failure_count FROM login_lockouts WHERE lockout_key LIKE '%secure%' ORDER BY failure_count DESC LIMIT 1`).Scan(&checked); err != nil {
		t.Fatal(err)
	}
	if checked > 12 {
		t.Errorf("%d codes were checked", checked)
	}
	b := e.browser(t)
	b.password("secure", secPassword)
	b.post("/login/mfa", url.Values{"code": {currentCode(secret)}})
	if b.has("da_session") {
		t.Error("not locked out after that many guesses")
	}
}

func TestSecurity_ReusedUsernameStartsFromScratch(t *testing.T) {
	e := startSecEnv(t, nil)
	e.enroll(t, "secure")
	ctx := context.Background()

	// An ordinary change of email, and leaving then coming back, keep the data.
	e.declare(t, map[string]string{"plain": `{username: plain, email: renamed@example.com}`})
	e.signIn(t, "plain")
	e.declare(t, map[string]string{"plain": ""})
	e.declare(t, map[string]string{"plain": `{username: plain, email: renamed@example.com}`})
	e.signIn(t, "plain")

	e.declare(t, map[string]string{"secure": ""})
	e.declare(t, map[string]string{"secure": `{username: secure, email: somebody.else@example.com}`})
	b := e.browser(t)
	b.password("secure", secPassword)
	if b.has("da_session") || b.has("da_mfa_pending") {
		t.Error("the previous owner's password opens the new account")
	}
	if enrolled, err := e.totp.IsEnrolled(ctx, "secure"); err != nil || enrolled {
		t.Errorf("the previous owner's app is still enrolled: %v", err)
	}
}

func TestSecurity_ParallelGuessesDontBeatTheLockout(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.browser(t)
	b.get("/login")
	csrf := b.csrf()
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := b.client.PostForm(e.issuer+"/login", url.Values{"username": {"plain"}, "password": {"bad"}, "csrf_token": {csrf}}); err == nil {
				r.Body.Close()
			}
		}()
	}
	wg.Wait()
	var checked int
	if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM login_audit WHERE detail = 'bad_password'`).Scan(&checked); err != nil {
		t.Fatal(err)
	}
	if checked < 5 || checked > 8 { // the threshold is 5, two may run at a time
		t.Errorf("%d passwords were checked", checked)
	}
}

func TestSecurity_FailedRebindEndsTheLDAPLogin(t *testing.T) {
	e := startSecEnv(t, nil)
	l, err := goldap.DialURL("ldap://" + e.ldap)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Bind("svc", secPassword); err != nil {
		t.Fatal(err)
	}
	if err := l.Bind("plain", "wrong"); !goldap.IsErrorWithCode(err, goldap.LDAPResultInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	_, err = l.Search(goldap.NewSearchRequest("dc=example,dc=com", goldap.ScopeWholeSubtree, 0, 0, 0, false, "(uid=plain)", nil, nil))
	if !goldap.IsErrorWithCode(err, goldap.LDAPResultInsufficientAccessRights) {
		t.Fatalf("still logged in as the previous user: %v", err)
	}
}

func TestSecurity_EmptyUsername(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.browser(t)
	b.password("", secPassword)
	if b.has("da_session") {
		t.Error("an empty username logged in as the user without an email")
	}
}

// Basic credentials are form-encoded first (RFC 6749 section 2.3.1).
func TestSecurity_BasicAuthWithSpecialCharacters(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.signIn(t, "plain")
	for name, secret := range map[string]string{"encoded": url.QueryEscape("s3+cr%t"), "as is": "s3+cr%t"} {
		req, _ := http.NewRequest(http.MethodPost, e.issuer+"/token", strings.NewReader(url.Values{
			"grant_type": {"authorization_code"}, "code": {b.code("")}, "redirect_uri": {"http://app.example/cb"},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("app", secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("secret %s: %d", name, resp.StatusCode)
		}
	}
}

// Junk requests in an application's name must not stop its logins.
func TestSecurity_TokenLimiterDoesntBlockTheApplication(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.signIn(t, "plain")
	for range 10 {
		if s, _ := e.redeem(t, "made-up"); s != http.StatusBadRequest {
			t.Fatalf("made-up code: %d", s)
		}
	}
	if s, body := e.redeem(t, b.code("")); s != http.StatusOK {
		t.Fatalf("real code: %d %v", s, body)
	}
}

func TestSecurity_ReplayedCodeRevokesItsTokens(t *testing.T) {
	e := startSecEnv(t, nil)
	code := e.signIn(t, "plain").code("")
	_, tokens := e.redeem(t, code)
	if s, _ := e.redeem(t, code); s != http.StatusBadRequest {
		t.Fatalf("replay: %d", s)
	}
	if s := e.userinfo(t, tokens); s != http.StatusUnauthorized {
		t.Errorf("access token still works: %d", s)
	}
	if s := e.refresh(t, tokens); s != http.StatusBadRequest {
		t.Errorf("refresh token still works: %d", s)
	}
}

// prompt=login and a max_age that has passed ask for the password, once.
func TestSecurity_Reauthentication(t *testing.T) {
	e := startSecEnv(t, nil)
	for _, extra := range []string{"&prompt=login", "&max_age=1", "&max_age=0"} {
		b := e.signIn(t, "plain")
		backdateSession(t, e.issuer, b.client, time.Hour)
		resp, _ := b.get("/authorize?client_id=app&response_type=code&scope=openid&redirect_uri=http://app.example/cb" + extra)
		if resp.Request.URL.Path != "/login" || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: no login form, %d at %s", extra, resp.StatusCode, resp.Request.URL)
		}
		// The link that the login leads back to is no way around it.
		back := resp.Request.URL.Query().Get("return_to")
		if resp, _ := b.get(back); resp.Request.URL.Path != "/login" {
			t.Fatalf("%s: skipped the login, at %s", extra, resp.Header.Get("Location"))
		}
		resp, _ = b.post("/login", url.Values{"username": {"plain"}, "password": {secPassword}, "return_to": {back}})
		if !strings.HasPrefix(resp.Header.Get("Location"), "http://app.example/cb?") {
			t.Fatalf("%s: logging in led to %s (%d)", extra, resp.Request.URL, resp.StatusCode)
		}
	}
}

func TestSecurity_LogoutNeedsAForm(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.signIn(t, "plain")
	if resp, page := b.get("/logout"); resp.StatusCode != http.StatusOK || !strings.Contains(page, `method="post"`) || !signedIn(b) {
		t.Fatal("a mere link logged out")
	}
	b.post("/logout", url.Values{})
	if signedIn(b) {
		t.Fatal("the form didn't log out")
	}
}

func TestSecurity_Headers(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.browser(t)
	resp, _ := b.get("/login")
	for name, want := range map[string]string{
		"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "same-origin",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Behind a proxy that terminates TLS, cookies must still be marked Secure.
func TestSecurity_SecureCookieBehindAProxy(t *testing.T) {
	e := startSecEnv(t, func(cfg *config.ServerConfig) { cfg.Network.TrustedProxies = []string{"127.0.0.0/8"} })
	post := func(headers map[string]string) *http.Cookie {
		req, _ := http.NewRequest(http.MethodPost, e.issuer+"/login", strings.NewReader(url.Values{
			"username": {"plain"}, "password": {secPassword}, "csrf_token": {"x"},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", "da_csrf=x")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == "da_session" {
				return c
			}
		}
		t.Fatalf("no session: %d", resp.StatusCode)
		return nil
	}
	if !post(map[string]string{"X-Forwarded-Proto": "https"}).Secure {
		t.Error("not Secure over HTTPS")
	}
	if post(nil).Secure {
		t.Error("Secure over HTTP: the browser would drop it")
	}
}

// A passkey used without the device checking who holds it is one factor.
func TestSecurity_PasskeyWithoutUserVerification(t *testing.T) {
	issuer, rp := startFullServerWithWebAuthn(t)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	csrf := loginAndGetCSRF(t, client, issuer)
	register := func(path, body string) string {
		req, _ := http.NewRequest(http.MethodPost, issuer+path, strings.NewReader(body))
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, out)
		}
		return string(out)
	}
	authenticator := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	options, err := virtualwebauthn.ParseAttestationOptions(register("/webauthn/register/start", ""))
	if err != nil {
		t.Fatal(err)
	}
	register("/webauthn/register/finish", virtualwebauthn.CreateAttestationResponse(rp, authenticator, cred, *options))
	authenticator.AddCredential(cred)
	authenticator.Options.UserHandle = []byte("jsmith")

	pool, err := poolFor(t, testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	settings := &store.UserMFASettingsStore{Pool: pool}
	origin, _ := url.Parse(issuer)
	for _, tc := range []struct {
		mfa, verified, session bool
	}{
		{mfa: true, verified: true, session: true},
		{mfa: true, verified: false, session: false},
		{mfa: false, verified: false, session: true},
	} {
		if err := settings.SetEnabled(context.Background(), "jsmith", tc.mfa); err != nil {
			t.Fatal(err)
		}
		authenticator.Options.UserNotVerified = !tc.verified
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		resp, err := c.Post(issuer+"/webauthn/login/start", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		options, err := virtualwebauthn.ParseAssertionOptions(string(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err = c.Post(issuer+"/webauthn/login/finish", "application/json", strings.NewReader(virtualwebauthn.CreateAssertionResponse(rp, authenticator, cred, *options)))
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if got := cookieValue(c, origin, "da_session") != ""; got != tc.session {
			t.Errorf("MFA %v, verified %v: session %v (%d %s)", tc.mfa, tc.verified, got, resp.StatusCode, body)
		}
	}
}
