//go:build integration

package integration

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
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
