package admin

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"declarativeauth/internal/i18n"
	"declarativeauth/internal/store"
)

func TestLinkTTL(t *testing.T) {
	for _, c := range []struct {
		amount, unit string
		want         time.Duration
	}{
		{"1", "minutes", time.Minute}, {"36", "hours", 36 * time.Hour}, {"30", "days", maxLinkTTL},
		{"31", "days", 0}, {"43201", "minutes", 0}, {"0", "days", 0}, {"-1", "days", 0}, {"", "days", 0},
		{"1", "", 0}, {"1", "years", 0}, {"9223372036854775807", "days", 0}, {"1.5", "days", 0},
	} {
		if got, ok := linkTTL(c.amount, c.unit); got != c.want || ok != (c.want != 0) {
			t.Errorf("%s %s: got %v, %v", c.amount, c.unit, got, ok)
		}
	}
}

func TestNewLogRow(t *testing.T) {
	for _, c := range []struct{ event, detail, wantEvent, wantDetail string }{
		{"oidc_login_failure", "bad_password", "Login failed", "wrong password"},
		{"session_revoked", "grafana, by boss", "Session signed out", "grafana, by boss"},
		{"admin_unblocked", "by boss", "Login limits cleared by an administrator", "by boss"},
		{"passkey_registered", "made by me", "Passkey added", "made by me"},
		{"from_the_future", "whatever", "from_the_future", "whatever"},
	} {
		row := newLogRow(i18n.Default(), store.AuditEvent{EventType: c.event, Detail: c.detail})
		if row.Event != c.wantEvent || row.Detail != c.wantDetail || row.Failed != strings.HasSuffix(c.event, "_failure") {
			t.Errorf("%s %q: got %+v", c.event, c.detail, row)
		}
	}
}

// The access log would otherwise show an event added later as its raw name.
func TestEveryAuditEventIsTranslated(t *testing.T) {
	event := regexp.MustCompile(`"((?:oidc_login|passkey|ldap_bind|verify|password_reset|totp|session|sessions|admin|smtp|config_file)_[a-z_]+)"`)
	found := map[string]bool{}
	for _, dir := range []string{"../web", "../server", "../verifyapi", ".", "../../cmd/declarativeauth"} {
		files, err := filepath.Glob(dir + "/*.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(b), "\n") {
				if !strings.Contains(line, "udit(") && !strings.Contains(line, "event") && !strings.Contains(line, "return") {
					continue
				}
				for _, m := range event.FindAllStringSubmatch(line, -1) {
					found[m[1]] = true
				}
			}
		}
	}
	for e := range found {
		if translated(i18n.Default(), "audit.event.", e) == e {
			t.Errorf("no text for %q", e)
		}
	}
	if len(found) < 20 {
		t.Errorf("only %d events found, the pattern no longer matches the code", len(found))
	}
}
