package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scrape(r *Registry) string {
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func TestTextFormat(t *testing.T) {
	r := New()
	r.LoginAttemptsTotal.Inc("ldap", "success")
	r.LoginAttemptsTotal.Inc("ldap", "success")
	r.TLSCertExpiry.Set(1.5e9, "a\"b\\c\nd")
	r.LoginDurationSeconds.Observe(30*time.Millisecond, "oidc")
	r.LoginDurationSeconds.Observe(time.Minute, "oidc")
	r.DBPoolAcquireSeconds.Set(4, 2*time.Second)
	r.OnCollect(func() { r.ActiveSessions.Set(7) })

	out := scrape(r)
	for _, want := range []string{
		"# HELP declarativeauth_login_attempts_total Login attempts by protocol and result.\n# TYPE declarativeauth_login_attempts_total counter\n" +
			`declarativeauth_login_attempts_total{protocol="ldap",result="success"} 2` + "\n",
		`declarativeauth_tls_cert_expiry_timestamp_seconds{listener="a\"b\\c\nd"} 1.5e+09` + "\n",
		`declarativeauth_login_duration_seconds_bucket{protocol="oidc",le="0.025"} 0` + "\n",
		`declarativeauth_login_duration_seconds_bucket{protocol="oidc",le="0.05"} 1` + "\n",
		`declarativeauth_login_duration_seconds_bucket{protocol="oidc",le="10"} 1` + "\n",
		`declarativeauth_login_duration_seconds_bucket{protocol="oidc",le="+Inf"} 2` + "\n",
		`declarativeauth_login_duration_seconds_sum{protocol="oidc"} 60.03` + "\n",
		`declarativeauth_login_duration_seconds_count{protocol="oidc"} 2` + "\n",
		"declarativeauth_db_pool_acquire_duration_seconds_sum 2\ndeclarativeauth_db_pool_acquire_duration_seconds_count 4\n",
		"declarativeauth_active_sessions 7\n",
		"declarativeauth_ldap_searches_total 0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "declarativeauth_smtp_send_total") {
		t.Error("a metric with labels but no values yet should be left out")
	}
}
