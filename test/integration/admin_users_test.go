//go:build integration

package integration

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"declarativeauth/internal/config"
	"declarativeauth/internal/store"

	goldap "github.com/go-ldap/ldap/v3"
)

func (b *browser) manage(username string, form url.Values) (int, string) {
	resp, page := b.post("/admin/users/"+username, form)
	return resp.StatusCode, page
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *secEnv) dialLDAP(t *testing.T) *goldap.Conn {
	t.Helper()
	l, err := goldap.DialURL("ldap://" + e.ldap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// ldapAttr reads one attribute of a user, as someone else.
func (e *secEnv) ldapAttr(t *testing.T, as, username, attr string) string {
	t.Helper()
	l := e.dialLDAP(t)
	if err := l.Bind("uid="+as+",ou=users,dc=example,dc=com", secPassword); err != nil {
		t.Fatal(err)
	}
	res, err := l.Search(goldap.NewSearchRequest("uid="+username+",ou=users,dc=example,dc=com", goldap.ScopeBaseObject, 0, 0, 0, false, "(objectClass=*)", []string{attr}, nil))
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("searching %s: %v", username, err)
	}
	return res.Entries[0].GetAttributeValue(attr)
}

func (e *secEnv) audited(t *testing.T, username, event string) (detail string) {
	t.Helper()
	if err := e.pool.QueryRow(context.Background(), `SELECT detail FROM login_audit WHERE username = $1 AND event_type = $2 ORDER BY id DESC LIMIT 1`, username, event).Scan(&detail); err != nil {
		t.Errorf("%s of %s isn't in the log: %v", event, username, err)
	}
	return detail
}

func TestAdminUsers_ListAndAccess(t *testing.T) {
	e := startSecEnv(t, nil)
	e.declare(t, map[string]string{"nomail": `{username: nomail, enabled: false}`})
	plain := e.signIn(t, "plain")
	boss := e.signIn(t, "boss")

	_, page := boss.get("/admin/users")
	row := func(name string) string {
		m := regexp.MustCompile(`(?s)<tr>\s*<td>` + name + `<br>.*?</tr>`).FindString(page)
		if m == "" {
			t.Fatalf("%s isn't listed:\n%s", name, page)
		}
		return m
	}
	if r := row("plain"); !strings.Contains(r, "Enabled") || !strings.Contains(r, `<time datetime="`+time.Now().UTC().Format("2006-01-02")) {
		t.Errorf("plain: %s", r)
	}
	if r := row("nomail"); !strings.Contains(r, "Disabled") || !strings.Contains(r, "none on record") {
		t.Errorf("nomail: %s", r)
	}

	for _, b := range []*browser{plain, e.browser(t)} {
		if _, page := b.get("/admin/users"); strings.Contains(page, "boss") {
			t.Error("someone who isn't an administrator sees the user list")
		}
		if _, page := b.get("/admin/users/boss"); strings.Contains(page, "Access log") {
			t.Error("someone who isn't an administrator sees users")
		}
		b.manage("boss", url.Values{"action": {"password"}, "password": {"Attacker-Pass-123!x"}, "password_confirm": {"Attacker-Pass-123!x"}})
	}
	// Without the token of our own forms.
	resp, err := boss.client.PostForm(e.issuer+"/admin/users/plain", url.Values{"action": {"password"}, "password": {"Attacker-Pass-123!x"}, "password_confirm": {"Attacker-Pass-123!x"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	e.signIn(t, "plain")
	e.signIn(t, "boss")
	if resp, _ := boss.get("/admin/users/nobody"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown user: %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, e.issuer+"/admin/users/plain", nil)
	req.Header.Set("X-Requested-With", "fetch")
	if resp, err = boss.client.Do(req); err != nil {
		t.Fatal(err)
	}
	fragment := readBody(t, resp)
	if strings.Contains(fragment, "<html") || !strings.Contains(fragment, "Access log") {
		t.Errorf("not a fragment: %s", fragment)
	}
}

func TestAdminUsers_ResetLink(t *testing.T) {
	e := startSecEnv(t, nil)
	secret := e.enroll(t, "secure")
	boss := e.signIn(t, "boss")
	link := func(username, amount, unit string) string {
		_, page := boss.manage(username, url.Values{"action": {"link"}, "amount": {amount}, "unit": {unit}})
		m := regexp.MustCompile(`value="([^"]*/reset/confirm\?token=([^"]+))"`).FindStringSubmatch(page)
		if m == nil {
			return ""
		}
		if !strings.HasPrefix(html.UnescapeString(m[1]), e.issuer+"/") {
			t.Errorf("odd link %s", m[1])
		}
		return html.UnescapeString(m[2])
	}

	token := link("nomail", "3", "days")
	if token == "" {
		t.Fatal("no link for a user without an email address")
	}
	var left time.Duration
	if err := e.pool.QueryRow(context.Background(), `SELECT expires_at - now() FROM password_reset_tokens WHERE username = 'nomail'`).Scan(&left); err != nil || left < 71*time.Hour || left > 72*time.Hour {
		t.Errorf("lasts %v, %v", left, err)
	}
	if d := e.audited(t, "nomail", "admin_reset_link"); d != "by boss" {
		t.Errorf("logged as %q", d)
	}
	if b, _ := e.confirmReset(t, token, "NewPassword-9876!x"); !b.has("da_session") {
		t.Error("the link didn't work")
	}
	if b, _ := e.confirmReset(t, token, "NewPassword-9876!y"); b.has("da_session") {
		t.Error("the link worked twice")
	}

	if link("plain", "31", "days") != "" || link("plain", "0", "hours") != "" || link("plain", "x", "days") != "" {
		t.Error("created a link lasting an invalid time")
	}

	// It stands in for the password, not for the second factor.
	b, resp := e.confirmReset(t, link("secure", "1", "hours"), "NewPassword-9876!x")
	if b.has("da_session") || resp.Request.URL.Path != "/login/mfa" {
		t.Fatalf("an administrator's link signed in without the app (at %s)", resp.Request.URL.Path)
	}
	e.resetReplay(t, "secure")
	if b.post("/login/mfa", url.Values{"code": {currentCode(secret)}}); !b.has("da_session") {
		t.Error("the app's code didn't finish signing in")
	}

	e.declare(t, map[string]string{"plain": `{username: plain, enabled: false}`, "svc": `{username: svc, passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$9XREVr0dmc+INRR5msVGxw$BH4aum3hpF3jydAuCSr0PioxTWmte0VdfDsxUIF5iM8"}`})
	for _, name := range []string{"plain", "svc"} {
		if link(name, "1", "hours") != "" {
			t.Errorf("a link for %s, who can't use it", name)
		}
	}
}

func TestAdminUsers_SetPassword(t *testing.T) {
	e := startSecEnv(t, nil)
	boss, plain := e.signIn(t, "boss"), e.signIn(t, "plain")
	set := func(password, confirm string) string {
		_, page := boss.manage("plain", url.Values{"action": {"password"}, "password": {password}, "password_confirm": {confirm}})
		return page
	}
	if !strings.Contains(set("aaaaaaaaaaaa", "aaaaaaaaaaaa"), "too weak") || !strings.Contains(set("NewPassword-9876!x", "other"), "do not match") {
		t.Error("a bad password wasn't refused")
	}
	if !signedIn(plain) {
		t.Fatal("a refused password signed the user out")
	}
	if page := set("NewPassword-9876!x", "NewPassword-9876!x"); !strings.Contains(page, "Password set.") || strings.Contains(page, "NewPassword") {
		t.Errorf("setting the password: %s", page)
	}
	if signedIn(plain) {
		t.Error("the previous session survived")
	}
	b := e.browser(t)
	if b.password("plain", "NewPassword-9876!x"); !b.has("da_session") {
		t.Error("the new password doesn't work")
	}
	if d := e.audited(t, "plain", "admin_set_password"); d != "by boss" {
		t.Errorf("logged as %q", d)
	}
}

func TestAdminUsers_ClearLimits(t *testing.T) {
	e := startSecEnv(t, func(cfg *config.ServerConfig) {
		limit := config.Duration(time.Hour)
		cfg.RateLimit = config.RateLimitConfig{Threshold: 2, BackoffBase: limit, BackoffMax: limit, Window: limit, IPThreshold: 2, IPBackoffBase: limit, IPBackoffMax: limit, IPWindow: limit}
	})
	boss := e.signIn(t, "boss")
	for range 5 {
		e.browser(t).password("plain", "wrong")
	}
	blocked := func() bool {
		b := e.browser(t)
		b.password("plain", secPassword)
		return !b.has("da_session")
	}
	if !blocked() {
		t.Fatal("not blocked to begin with")
	}
	_, page := boss.get("/admin/users/plain")
	if !strings.Contains(page, "Logging in is blocked until") || !strings.Contains(page, "Logging in from 127.0.0.1 is blocked until") {
		t.Errorf("the page doesn't say so: %s", page)
	}
	if n := strings.Count(page, `class="failed"`); n < 5 || !strings.Contains(page, "wrong password") || !strings.Contains(page, "too many attempts") {
		t.Errorf("%d failures highlighted", n)
	}
	if _, page := boss.manage("plain", url.Values{"action": {"unblock"}}); !strings.Contains(page, "Nothing is blocked right now") {
		t.Errorf("still blocked: %s", page)
	}
	if blocked() {
		t.Error("the user still can't log in")
	}
	e.audited(t, "plain", "admin_unblocked")
}

func TestSessions_ListAndSignOut(t *testing.T) {
	e := startSecEnv(t, nil)
	id := regexp.MustCompile(`name="session" value="([^"]+)"`)
	laptop, phone, boss := e.signIn(t, "plain"), e.signIn(t, "plain"), e.signIn(t, "boss")
	_, tokens := e.redeem(t, phone.code(""))
	_, again := e.redeem(t, phone.code(""))

	_, page := laptop.get("/")
	if n := strings.Count(page, `<span class="badge">This device`); n != 1 {
		t.Errorf("%d current devices", n)
	}
	if n := strings.Count(page, "App: app"); n != 1 {
		t.Errorf("the application is listed %d times", n)
	}
	ids := id.FindAllStringSubmatch(page, -1)
	if len(ids) != 1 {
		t.Fatalf("%d other devices: %s", len(ids), page)
	}

	// Someone else's session can't be named.
	boss.post("/account/sessions/revoke", url.Values{"session": {ids[0][1]}})
	boss.post("/account/sessions/revoke", url.Values{"app": {"app"}})
	boss.post("/account/sessions/revoke", url.Values{"all": {"1"}})
	if !signedIn(phone) || !signedIn(boss) {
		t.Fatal("another user's sign-out had an effect")
	}
	resp, err := laptop.client.PostForm(e.issuer+"/account/sessions/revoke", url.Values{"all": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !signedIn(phone) {
		t.Fatal("signed out without the token of our own forms")
	}

	laptop.post("/account/sessions/revoke", url.Values{"app": {"app"}})
	if e.refresh(t, tokens) != http.StatusBadRequest || e.refresh(t, again) != http.StatusBadRequest {
		t.Error("the application can still refresh")
	}
	if !signedIn(phone) {
		t.Error("signing out the application signed out the phone")
	}
	laptop.post("/account/sessions/revoke", url.Values{"session": {ids[0][1]}})
	if signedIn(phone) || !signedIn(laptop) {
		t.Error("the wrong device was signed out")
	}

	phone = e.signIn(t, "plain")
	code := phone.code("")
	laptop.post("/account/sessions/revoke", url.Values{"all": {"1"}})
	if signedIn(phone) || !signedIn(laptop) {
		t.Error("signing out everywhere else")
	}
	if status, _ := e.redeem(t, code); status == http.StatusOK {
		t.Error("a code from before signing out still works")
	}

	if _, page = boss.manage("plain", url.Values{"all": {"1"}}); !strings.Contains(page, "Not logged in anywhere") {
		t.Errorf("sessions left: %s", page)
	}
	if signedIn(laptop) || !signedIn(boss) {
		t.Error("the administrator's sign-out")
	}
	if d := e.audited(t, "plain", "sessions_revoked"); d != "by boss" {
		t.Errorf("logged as %q", d)
	}
	// An administrator looking at themselves keeps their session.
	other := e.signIn(t, "boss")
	if boss.manage("boss", url.Values{"all": {"1"}}); !signedIn(boss) || signedIn(other) {
		t.Error("an administrator signing themselves out elsewhere")
	}
}

func TestAdminUsers_LogContinues(t *testing.T) {
	e := startSecEnv(t, nil)
	// All at the same moment, to check that none is skipped.
	if _, err := e.pool.Exec(context.Background(), `INSERT INTO login_audit (username, event_type, detail) SELECT 'plain', 'ldap_bind_success', 'n' || g FROM generate_series(1, 120) g`); err != nil {
		t.Fatal(err)
	}
	boss := e.signIn(t, "boss")
	seen := map[string]bool{}
	next, pages := "/admin/users/plain", 0
	for ; next != "" && pages < 5; pages++ {
		_, page := boss.get(next)
		for _, m := range regexp.MustCompile(`<small>(n\d+)</small>`).FindAllStringSubmatch(page, -1) {
			if seen[m[1]] {
				t.Errorf("%s twice", m[1])
			}
			seen[m[1]] = true
		}
		next = ""
		if m := regexp.MustCompile(`href="([^"]+)" data-older`).FindStringSubmatch(page); m != nil {
			next = html.UnescapeString(m[1])
		}
	}
	if len(seen) != 120 || pages != 3 {
		t.Errorf("%d events in %d pages", len(seen), pages)
	}
}

// A failed LDAP login by email belongs in the log of the account.
func TestAdminUsers_LogsLDAPByEmail(t *testing.T) {
	e := startSecEnv(t, nil)
	l := e.dialLDAP(t)
	if err := l.Bind("uid=plain@example.com,ou=users,dc=example,dc=com", "wrong"); err == nil {
		t.Fatal("a wrong password was accepted")
	}
	if d := e.audited(t, "plain", "ldap_bind_failure"); d != "bad_password" {
		t.Errorf("logged as %q", d)
	}
}

func TestLoginHistoryDisabled(t *testing.T) {
	e := startSecEnv(t, nil)
	count := func(username, event string) (n int) {
		t.Helper()
		if err := e.pool.QueryRow(context.Background(), `SELECT count(*) FROM login_audit WHERE username = $1 AND event_type = $2`, username, event).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	bind := func(password string) {
		t.Helper()
		if err := e.dialLDAP(t).Bind("uid=plain,ou=users,dc=example,dc=com", password); (err == nil) != (password == secPassword) {
			t.Fatalf("bind: %v", err)
		}
	}
	bind(secPassword)
	if n := count("plain", "ldap_bind_success"); n != 1 {
		t.Fatalf("%d logins recorded to begin with", n)
	}
	e.declare(t, map[string]string{"plain": `{username: plain, disableLoginHistory: true}`})
	bind(secPassword)
	bind("wrong")
	e.signIn(t, "plain")
	if s, f, w := count("plain", "ldap_bind_success"), count("plain", "ldap_bind_failure"), count("plain", "oidc_login_success"); s != 1 || f != 1 || w != 0 {
		t.Errorf("recorded %d LDAP logins, %d failures and %d web logins, want 1, 1 and 0", s, f, w)
	}
	boss := e.signIn(t, "boss")
	if count("boss", "oidc_login_success") != 1 {
		t.Error("someone else's login wasn't recorded")
	}
	if _, page := boss.get("/admin/users"); strings.Count(page, "not recorded") != 1 {
		t.Error("the user list doesn't say so")
	}
	if _, page := boss.get("/admin/users/plain"); !strings.Contains(page, "disableLoginHistory") {
		t.Error("the user's page doesn't say so")
	}
}

func TestAuditMaxPerUser(t *testing.T) {
	pool := setupPool(t)
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	left := func() string {
		t.Helper()
		if err := store.DeleteExpired(ctx, pool, 0, 5); err != nil {
			t.Fatal(err)
		}
		var s string
		if err := pool.QueryRow(ctx, `SELECT string_agg(k || '=' || n, ' ' ORDER BY k) FROM (
			SELECT CASE WHEN username LIKE 'guess%' THEN 'guess' ELSE COALESCE(username, 'none') END || ':' || event_type AS k, count(*) || '/' || max(detail::int) AS n
			FROM login_audit GROUP BY 1) x`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	exec(`INSERT INTO login_audit (username, event_type, detail) SELECT 'svc', 'ok', g FROM generate_series(1, 20) g`)
	exec(`INSERT INTO login_audit (username, event_type, detail) SELECT 'svc', 'failed', g FROM generate_series(1, 3) g`)
	exec(`INSERT INTO login_audit (username, event_type, detail) SELECT 'jane', 'ok', g FROM generate_series(1, 5) g`)
	exec(`INSERT INTO login_audit (username, event_type, detail) SELECT NULLIF('guess' || g, 'guess20'), 'failed', g FROM generate_series(1, 20) g`)
	if got, want := left(), "guess:failed=19/19 jane:ok=5/5 none:failed=1/20 svc:failed=3/3 svc:ok=20/20"; got != want {
		t.Errorf("before any user is known: %s, want %s", got, want)
	}
	exec(`INSERT INTO known_accounts (username, fingerprint) VALUES ('svc', ''), ('jane', '')`)
	if got, want := left(), "guess:failed=4/19 jane:ok=5/5 none:failed=1/20 svc:failed=3/3 svc:ok=5/20"; got != want {
		t.Errorf("left %s, want %s", got, want)
	}
}

func TestSamba_DeclaredNTHash(t *testing.T) {
	pool := setupPool(t)
	creds := &store.CredentialStore{Pool: pool}
	ctx := context.Background()
	first, err := creds.EnsureSambaRIDs(ctx, []string{"scanner", "printer"})
	if err != nil {
		t.Fatal(err)
	}
	again, err := creds.EnsureSambaRIDs(ctx, []string{"scanner"})
	if err != nil {
		t.Fatal(err)
	}
	rid := first["scanner"].RID
	if rid < 1000 || rid == first["printer"].RID || again["scanner"].RID != rid || first["scanner"].PasswordSetAt.IsZero() {
		t.Errorf("got %+v then %+v", first, again)
	}
	// Moving to a stored password, and back, keeps the same RID.
	seedPassword(t, pool, "scanner", "x")
	if c, err := creds.Get(ctx, "scanner"); err != nil || c.SambaRID != rid {
		t.Errorf("the RID changed from %d: %+v, %v", rid, c, err)
	}
	seedPassword(t, pool, "jsmith", "x")
	c, err := creds.Get(ctx, "jsmith")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := creds.EnsureSambaRIDs(ctx, []string{"jsmith"}); err != nil || got["jsmith"].RID != c.SambaRID {
		t.Errorf("the RID changed from %d: %v, %v", c.SambaRID, got, err)
	}
}

func TestSamba_DeclaredNTHashOverLDAP(t *testing.T) {
	const hash = "8846F7EAEE8FB117AD06BDD830B7586C"
	e := startSecEnv(t, func(cfg *config.ServerConfig) {
		cfg.LDAP.SambaReadersGroup, cfg.LDAP.SambaDomainSID, cfg.LDAP.SambaDomainName = "admins", "S-1-5-21-1-2-3", "FILES"
	})
	e.declare(t, map[string]string{
		"nomail": fmt.Sprintf(`{username: nomail, ntHash: "%s"}`, hash),
		"svc":    fmt.Sprintf(`{username: svc, ntHash: "%s", passwordHash: "$argon2id$v=19$m=19456,t=2,p=1$9XREVr0dmc+INRR5msVGxw$BH4aum3hpF3jydAuCSr0PioxTWmte0VdfDsxUIF5iM8"}`, hash),
	})
	if _, err := e.pool.Exec(context.Background(), `DELETE FROM credentials WHERE username = 'nomail'`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"nomail", "svc"} {
		if got := e.ldapAttr(t, "boss", name, "sambaNTPassword"); got != hash {
			t.Errorf("%s: %q", name, got)
		}
		if got := e.ldapAttr(t, "boss", name, "sambaSID"); !strings.HasPrefix(got, "S-1-5-21-1-2-3-1") {
			t.Errorf("%s: SID %q", name, got)
		}
		if got := e.ldapAttr(t, "plain", name, "sambaNTPassword"); got != "" {
			t.Errorf("%s: anyone can read the hash", name)
		}
	}
}
