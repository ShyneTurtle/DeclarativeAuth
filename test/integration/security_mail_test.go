//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"declarativeauth/internal/config"
)

// The rest of security_test.go: the tests that read emails, which can't run at
// the same time as others that do.

func TestSecurity_DisabledUserCannotFinishSigningIn(t *testing.T) {
	api := mailcatcherAPI(t)
	e := startSecEnv(t, nil)

	token := e.resetToken(t, api, "plain")
	b := e.browser(t)
	clearMailcatcher(t, api)
	b.password("secure", secPassword)
	code := waitForMFACode(t, api, "secure@example.com")
	e.declare(t, map[string]string{
		"secure": `{username: secure, email: secure@example.com, memberOfGroups: [secure-team], enabled: false}`,
		"plain":  `{username: plain, email: plain@example.com, enabled: false}`,
	})
	if _, page := b.post("/login/mfa", url.Values{"code": {code}}); b.has("da_session") || strings.Contains(page, "data:image") {
		t.Error("a user disabled between the password and the code got in")
	}
	if b, _ := e.confirmReset(t, token, "Another-Pass-9876!"); b.has("da_session") {
		t.Error("a disabled user got in with a password reset")
	}
}

func TestSecurity_ResetSignsOutAndStillAsksForTheApp(t *testing.T) {
	api := mailcatcherAPI(t)
	e := startSecEnv(t, nil)
	secret := e.enroll(t, "secure")
	victim := e.browser(t)
	victim.password("secure", secPassword)
	victim.post("/login/mfa", url.Values{"code": {currentCode(secret)}})
	_, tokens := e.redeem(t, victim.code(""))
	older := e.resetToken(t, api, "secure")
	token := e.resetToken(t, api, "secure")

	b, resp := e.confirmReset(t, token, "NewPassword-9876!x")
	if b.has("da_session") || resp.Request.URL.Path != "/login/mfa" {
		t.Fatalf("a reset signed in without the app (at %s)", resp.Request.URL.Path)
	}
	// Whoever reads the mailbox reads this code too.
	clearMailcatcher(t, api)
	b.post("/login/mfa/resend", url.Values{})
	time.Sleep(500 * time.Millisecond)
	if r, err := http.Get(api + "/messages"); err == nil {
		var messages []mcMessage
		_ = json.NewDecoder(r.Body).Decode(&messages)
		r.Body.Close()
		if len(messages) != 0 {
			t.Fatal("offered an emailed code after a reset by email")
		}
	}
	if signedIn(victim) {
		t.Error("the previous session survived the reset")
	}
	if s := e.refresh(t, tokens); s != http.StatusBadRequest {
		t.Errorf("the previous refresh token survived the reset: %d", s)
	}
	if other, _ := e.confirmReset(t, older, "Attacker-Pass-123!x"); other.has("da_session") || other.has("da_mfa_pending") {
		t.Error("an older reset link still works")
	}
	e.resetReplay(t, "secure")
	b.post("/login/mfa", url.Values{"code": {currentCode(secret)}})
	if !b.has("da_session") {
		t.Error("the app's code didn't finish signing in")
	}
}

// resetAudit counts the outcomes recorded for a user's reset requests.
func (e *secEnv) resetAudit(t *testing.T, username string) (n int) {
	t.Helper()
	if err := e.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM login_audit WHERE username = $1 AND event_type LIKE 'password_reset%'`, username).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// waitForResetAudit waits until n reset requests have been dealt with, which
// happens in the background.
func (e *secEnv) waitForResetAudit(t *testing.T, username string, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); e.resetAudit(t, username) < n; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d requests for %s were dealt with", e.resetAudit(t, username), n, username)
		}
	}
}

func TestSecurity_ResetEmailsAreLimited(t *testing.T) {
	api := mailcatcherAPI(t)
	e := startSecEnv(t, func(cfg *config.ServerConfig) { cfg.RateLimit = config.RateLimitConfig{} }) // even with the lockout off
	clearMailcatcher(t, api)
	b := e.browser(t)
	b.get("/reset")
	for i := range 12 {
		b.post("/reset", url.Values{"email": {[]string{"plain", "plain@example.com", "PLAIN@example.com"}[i%3]}})
		e.waitForResetAudit(t, "plain", i+1)
	}
	link := waitForResetLink(t, api, "plain@example.com")
	b.post("/reset", url.Values{"email": {"boss"}}) // others aren't affected
	waitForResetLink(t, api, "boss@example.com")

	r, err := http.Get(api + "/messages")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var messages []mcMessage
	if err := json.NewDecoder(r.Body).Decode(&messages); err != nil {
		t.Fatal(err)
	}
	if len(messages) != 5+1 {
		t.Errorf("%d emails were sent, want 5 to one user and 1 to the other", len(messages))
	}

	// The user can still log in, and use the link they got.
	e.signIn(t, "plain")
	token := link[strings.Index(link, "token=")+len("token="):]
	if b, _ := e.confirmReset(t, token, "NewPassword-9876!x"); !b.has("da_session") {
		t.Error("the emailed link stopped working")
	}
}

func TestSecurity_EmptyResetForm(t *testing.T) {
	e := startSecEnv(t, nil)
	b := e.browser(t)
	b.get("/reset")
	b.post("/reset", url.Values{"email": {""}})
	b.post("/reset", url.Values{"email": {"nomail"}}) // recorded, unlike the one before
	e.waitForResetAudit(t, "nomail", 1)
	time.Sleep(200 * time.Millisecond)
	if n := e.resetAudit(t, "nomail"); n != 1 {
		t.Errorf("an empty form picked the user without an email (%d requests)", n)
	}
}

// Without an app, the second factor is an emailed code: receiving a link from
// an administrator doesn't show that the mailbox is one's own.
func TestAdminUsers_ResetLinkStillEmailsACode(t *testing.T) {
	api := mailcatcherAPI(t)
	clearMailcatcher(t, api)
	e := startSecEnv(t, nil)
	_, page := e.signIn(t, "boss").manage("secure", url.Values{"action": {"link"}, "amount": {"1"}, "unit": {"hours"}})
	m := regexp.MustCompile(`token=([^"&]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no link: %s", page)
	}
	b, resp := e.confirmReset(t, m[1], "NewPassword-9876!x")
	if resp.Request.URL.Path != "/login/mfa" {
		t.Fatalf("landed at %s", resp.Request.URL.Path)
	}
	resp, _ = b.post("/login/mfa", url.Values{"code": {waitForMFACode(t, api, "secure@example.com")}})
	if resp.Request.URL.Path != "/login/mfa/enroll" {
		t.Errorf("the code led to %s", resp.Request.URL.Path)
	}
}
