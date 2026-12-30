package config

import (
	"testing"
	"time"
)

func TestLoadServerConfigFromEnv_Defaults(t *testing.T) {
	cfg, err := LoadServerConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Logging.Level != "info" || cfg.Logging.Format != "json" {
		t.Errorf("unexpected logging defaults: %+v", cfg.Logging)
	}
	if cfg.Database.MaxConns != 10 {
		t.Errorf("expected default MaxConns 10, got %d", cfg.Database.MaxConns)
	}
	if cfg.Database.ConnectTimeout.Std() != 5*time.Second {
		t.Errorf("expected default ConnectTimeout 5s, got %v", cfg.Database.ConnectTimeout.Std())
	}
	if cfg.LDAP.ListenAddr != "" || cfg.LDAP.SecureListenAddr != "" || cfg.LDAP.BaseDN != "" {
		t.Errorf("expected LDAP listeners and base DN unset by default: %+v", cfg.LDAP)
	}
	if !cfg.LDAP.RequireTLS {
		t.Error("expected RequireTLS to default true (secure by default)")
	}
	if cfg.OIDC.SigningAlg != "ES256" {
		t.Errorf("expected default OIDC signing algorithm ES256, got %q", cfg.OIDC.SigningAlg)
	}
	if cfg.OIDC.KeyRotationInterval.Std() != 720*time.Hour {
		t.Errorf("expected default OIDC key rotation interval 720h, got %v", cfg.OIDC.KeyRotationInterval.Std())
	}
	if cfg.OIDC.KeyOverlap.Std() != 24*time.Hour {
		t.Errorf("expected default OIDC key overlap 24h, got %v", cfg.OIDC.KeyOverlap.Std())
	}
	if cfg.OIDC.RefreshTokenTTL.Std() != 720*time.Hour {
		t.Errorf("expected default OIDC refresh token TTL 720h, got %v", cfg.OIDC.RefreshTokenTTL.Std())
	}
	if cfg.OIDC.ListenAddr != "" || cfg.OIDC.SecureListenAddr != "" {
		t.Errorf("expected OIDC listeners unset by default: %+v", cfg.OIDC)
	}
	if cfg.Metrics.ListenAddr != "" {
		t.Errorf("expected metrics listen addr unset by default: %q", cfg.Metrics.ListenAddr)
	}
	if cfg.Identity.IdentityPath != "/etc/declarativeauth/identity" {
		t.Errorf("unexpected identity path default: %q", cfg.Identity.IdentityPath)
	}
	if cfg.Identity.ReloadDebounce.Std() != 500*time.Millisecond {
		t.Errorf("unexpected reload debounce default: %v", cfg.Identity.ReloadDebounce.Std())
	}
	if !cfg.Network.TrustsDefaultGateway() {
		t.Error("expected TrustsDefaultGateway to default true")
	}
	if cfg.RateLimit.Threshold != 0 || cfg.RateLimit.BackoffBase.Std() != time.Second ||
		cfg.RateLimit.BackoffMax.Std() != 15*time.Minute || cfg.RateLimit.Window.Std() != 24*time.Hour {
		t.Errorf("unexpected rate limit (account dimension) defaults: %+v", cfg.RateLimit)
	}
	if cfg.RateLimit.IPThreshold != 0 || cfg.RateLimit.IPBackoffBase.Std() != time.Second ||
		cfg.RateLimit.IPBackoffMax.Std() != 15*time.Minute || cfg.RateLimit.IPWindow.Std() != 24*time.Hour {
		t.Errorf("unexpected rate limit (IP dimension) defaults: %+v", cfg.RateLimit)
	}
	if !cfg.AdminUI.Enabled {
		t.Error("expected AdminUI.Enabled to default true")
	}
	if cfg.AdminUI.AdminGroup != "admins" {
		t.Errorf("unexpected admin group default: %q", cfg.AdminUI.AdminGroup)
	}
	if cfg.AdminUI.ConfigEditor.Enabled {
		t.Error("expected ConfigEditor.Enabled to default false")
	}
	if cfg.PasswordPolicy.MinLength != 8 || cfg.PasswordPolicy.MinStrength != 2 {
		t.Errorf("unexpected password policy defaults: %+v", cfg.PasswordPolicy)
	}
	if cfg.TLS.MinVersion != "1.2" {
		t.Errorf("unexpected TLS min version default: %q", cfg.TLS.MinVersion)
	}
	if cfg.SMTP.ImplicitTLS {
		t.Error("expected SMTP ImplicitTLS to default false")
	}
	if cfg.SMTP.Timeout.Std() != 10*time.Second {
		t.Errorf("unexpected SMTP timeout default: %v", cfg.SMTP.Timeout.Std())
	}
	if cfg.SMTP.InsecureSkipVerify {
		t.Error("expected SMTP InsecureSkipVerify to default false")
	}
}

func TestLoadServerConfigFromEnv_Overrides(t *testing.T) {
	t.Setenv(EnvLogLevel, "debug")
	t.Setenv(EnvDatabaseDSN, "postgres://u:p@host/db")
	t.Setenv(EnvDatabaseMaxConns, "25")
	t.Setenv(EnvLDAPSecureListenAddr, "0.0.0.0:636")
	t.Setenv(EnvLDAPAllowAnonymousBind, "true")
	t.Setenv(EnvLDAPRequireTLS, "false")
	t.Setenv(EnvOIDCIssuer, "https://auth.example.com")
	t.Setenv(EnvOIDCSigningAlg, "RS256")
	t.Setenv(EnvOIDCKeyRotationInterval, "48h")
	t.Setenv(EnvOIDCKeyOverlap, "2h")
	t.Setenv(EnvOIDCRefreshTokenTTL, "100h")
	t.Setenv(EnvNetworkTrustedProxies, "10.0.0.0/8, 192.168.1.0/24")
	t.Setenv(EnvNetworkTrustDefaultGateway, "false")
	t.Setenv(EnvRateLimitThreshold, "10")
	t.Setenv(EnvRateLimitIPThreshold, "20")
	t.Setenv(EnvAdminUIEnabled, "false")
	t.Setenv(EnvSMTPPassword, "s3cret")
	t.Setenv(EnvSMTPImplicitTLS, "true")
	t.Setenv(EnvSMTPTimeout, "30s")
	t.Setenv(EnvSMTPHeloDomain, "mail.example.com")
	t.Setenv(EnvSMTPInsecureSkipVerify, "true")

	cfg, err := LoadServerConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("expected overridden log level, got %q", cfg.Logging.Level)
	}
	if cfg.Database.DSN != "postgres://u:p@host/db" {
		t.Errorf("unexpected DSN: %q", cfg.Database.DSN)
	}
	if cfg.Database.MaxConns != 25 {
		t.Errorf("unexpected MaxConns: %d", cfg.Database.MaxConns)
	}
	if cfg.LDAP.SecureListenAddr != "0.0.0.0:636" || !cfg.LDAP.AllowAnonymousBind || cfg.LDAP.RequireTLS {
		t.Errorf("expected LDAP secure listen addr/anonymous/requireTLS overrides to apply: %+v", cfg.LDAP)
	}
	if cfg.OIDC.Issuer != "https://auth.example.com" {
		t.Errorf("unexpected OIDC issuer: %q", cfg.OIDC.Issuer)
	}
	if cfg.OIDC.SigningAlg != "RS256" {
		t.Errorf("expected overridden OIDC signing algorithm RS256, got %q", cfg.OIDC.SigningAlg)
	}
	if cfg.OIDC.KeyRotationInterval.Std() != 48*time.Hour {
		t.Errorf("unexpected OIDC key rotation interval: %v", cfg.OIDC.KeyRotationInterval.Std())
	}
	if cfg.OIDC.KeyOverlap.Std() != 2*time.Hour {
		t.Errorf("unexpected OIDC key overlap: %v", cfg.OIDC.KeyOverlap.Std())
	}
	if cfg.OIDC.RefreshTokenTTL.Std() != 100*time.Hour {
		t.Errorf("unexpected OIDC refresh token TTL: %v", cfg.OIDC.RefreshTokenTTL.Std())
	}
	if want := []string{"10.0.0.0/8", "192.168.1.0/24"}; len(cfg.Network.TrustedProxies) != 2 ||
		cfg.Network.TrustedProxies[0] != want[0] || cfg.Network.TrustedProxies[1] != want[1] {
		t.Errorf("unexpected trusted proxies: %v", cfg.Network.TrustedProxies)
	}
	if cfg.Network.TrustsDefaultGateway() {
		t.Error("expected TrustDefaultGateway=false override to apply")
	}
	if cfg.RateLimit.Threshold != 10 {
		t.Errorf("unexpected rate limit threshold: %d", cfg.RateLimit.Threshold)
	}
	if cfg.RateLimit.IPThreshold != 20 {
		t.Errorf("unexpected rate limit IP threshold: %d", cfg.RateLimit.IPThreshold)
	}
	if cfg.AdminUI.Enabled {
		t.Error("expected AdminUI.Enabled=false override to apply")
	}
	if cfg.SMTP.Password != "s3cret" {
		t.Errorf("unexpected SMTP password: %q", cfg.SMTP.Password)
	}
	if !cfg.SMTP.ImplicitTLS {
		t.Error("expected SMTP ImplicitTLS=true override to apply")
	}
	if cfg.SMTP.Timeout.Std() != 30*time.Second {
		t.Errorf("unexpected SMTP timeout: %v", cfg.SMTP.Timeout.Std())
	}
	if cfg.SMTP.HeloDomain != "mail.example.com" {
		t.Errorf("unexpected SMTP HELO domain: %q", cfg.SMTP.HeloDomain)
	}
	if !cfg.SMTP.InsecureSkipVerify {
		t.Error("expected SMTP InsecureSkipVerify=true override to apply")
	}
}

func TestLoadServerConfigFromEnv_InvalidValues(t *testing.T) {
	cases := []struct {
		name string
		env  string
		val  string
	}{
		{"bad bool", EnvLDAPAllowAnonymousBind, "not-a-bool"},
		{"bad int", EnvDatabaseMaxConns, "not-a-number"},
		{"bad duration", EnvRateLimitWindow, "not-a-duration"},
		{"bad trust-gateway bool", EnvNetworkTrustDefaultGateway, "maybe"},
		{"bad signing algorithm", EnvOIDCSigningAlg, "HS256"},
		{"bad key rotation interval", EnvOIDCKeyRotationInterval, "not-a-duration"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.env, tc.val)
			if _, err := LoadServerConfigFromEnv(); err == nil {
				t.Errorf("expected an error for %s=%q", tc.env, tc.val)
			}
		})
	}
}

func TestLoadServerConfigFromEnv_SambaReadersGroup_Disabled(t *testing.T) {
	cfg, err := LoadServerConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LDAP.SambaReadersGroup != "" || cfg.LDAP.SambaDomainSID != "" || cfg.LDAP.SambaDomainName != "" {
		t.Errorf("expected Samba integration unset by default: %+v", cfg.LDAP)
	}
}

func TestLoadServerConfigFromEnv_SambaReadersGroup_RequiresDomainSIDAndName(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"missing both", map[string]string{EnvLDAPSambaReadersGroup: "samba-readers"}},
		{"missing domain name", map[string]string{
			EnvLDAPSambaReadersGroup: "samba-readers",
			EnvLDAPSambaDomainSID:    "S-1-5-21-1-2-3",
		}},
		{"missing domain SID", map[string]string{
			EnvLDAPSambaReadersGroup: "samba-readers",
			EnvLDAPSambaDomainName:   "WORKGROUP",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := LoadServerConfigFromEnv(); err == nil {
				t.Error("expected an error when the samba-readers group is set without both companion variables")
			}
		})
	}
}

func TestLoadServerConfigFromEnv_SambaDomainSID_MustLookLikeADomainSID(t *testing.T) {
	cases := []struct {
		name string
		sid  string
		ok   bool
	}{
		{"valid domain SID", "S-1-5-21-1004336348-1177238915-682003330", true},
		{"missing a sub-authority", "S-1-5-21-1004336348-1177238915", false},
		{"has a trailing RID (not a domain SID)", "S-1-5-21-1004336348-1177238915-682003330-1000", false},
		{"not a SID at all", "not-a-sid", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvLDAPSambaReadersGroup, "samba-readers")
			t.Setenv(EnvLDAPSambaDomainSID, tc.sid)
			t.Setenv(EnvLDAPSambaDomainName, "WORKGROUP")
			_, err := LoadServerConfigFromEnv()
			if tc.ok && err != nil {
				t.Errorf("expected %q to be accepted, got error: %v", tc.sid, err)
			}
			if !tc.ok && err == nil {
				t.Errorf("expected %q to be rejected as an invalid domain SID", tc.sid)
			}
		})
	}
}

func TestLoadServerConfigFromEnv_SambaReadersGroup_ValidConfigLoads(t *testing.T) {
	t.Setenv(EnvLDAPSambaReadersGroup, "samba-readers")
	t.Setenv(EnvLDAPSambaDomainSID, "S-1-5-21-1004336348-1177238915-682003330")
	t.Setenv(EnvLDAPSambaDomainName, "WORKGROUP")
	cfg, err := LoadServerConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.LDAP.SambaReadersGroup != "samba-readers" {
		t.Errorf("unexpected samba readers group: %q", cfg.LDAP.SambaReadersGroup)
	}
	if cfg.LDAP.SambaDomainSID != "S-1-5-21-1004336348-1177238915-682003330" {
		t.Errorf("unexpected samba domain SID: %q", cfg.LDAP.SambaDomainSID)
	}
	if cfg.LDAP.SambaDomainName != "WORKGROUP" {
		t.Errorf("unexpected samba domain name: %q", cfg.LDAP.SambaDomainName)
	}
}

func TestLoadServerConfigFromEnv_BrandNameIsTheDefaultLabel(t *testing.T) {
	t.Setenv(EnvBrandingName, "Acme")
	t.Setenv(EnvTOTPIssuer, "Acme VPN")
	cfg, err := LoadServerConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Branding.Name != "Acme" || cfg.WebAuthn.RPDisplayName != "Acme" {
		t.Errorf("brand name not used for passkeys: %+v %+v", cfg.Branding, cfg.WebAuthn)
	}
	if cfg.TOTP.Issuer != "Acme VPN" {
		t.Errorf("explicit TOTP issuer overridden: %q", cfg.TOTP.Issuer)
	}
}

func TestLoadServerConfigFromEnv_SMTPDefaults(t *testing.T) {
	for host, wantTLS := range map[string]bool{
		"smtp.example.com": true,
		"192.168.1.10":     true,
		"2001:db8::1":      true,
		"mailcatcher":      false,
		"localhost":        false,
		"127.0.0.1":        false,
		"::1":              false,
	} {
		t.Setenv(EnvSMTPHost, host)
		cfg, err := LoadServerConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SMTP.RequireTLS != wantTLS {
			t.Errorf("%s: RequireTLS = %v, want %v", host, cfg.SMTP.RequireTLS, wantTLS)
		}
	}

	t.Setenv(EnvOIDCIssuer, "https://auth.example.com:8443")
	t.Setenv(EnvBrandingName, "Example, Corp")
	cfg, err := LoadServerConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if want := `"Example, Corp" <no-reply@auth.example.com>`; cfg.SMTP.From != want {
		t.Errorf("From = %s, want %s", cfg.SMTP.From, want)
	}
}

func TestLoadServerConfigFromEnv_RejectsInvalidValues(t *testing.T) {
	for _, tc := range [][2]string{
		{EnvSMTPTimeout, "0s"},
		{EnvSMTPTimeout, "-1s"},
		{EnvAuditRetention, "-1h"},
		{EnvAuditRetention, "30d"},
		{EnvAuditMaxPerUser, "-1"},
		{EnvOIDCRefreshTokenTTL, "0"},
		{EnvTLSMinVersion, "1.1"},
		{EnvDatabaseMaxConns, "99999999999"},
		{EnvSMTPRequireTLS, "maybe"},
		{EnvPasswordMaxChecks, "0"},
	} {
		t.Run(tc[0]+"="+tc[1], func(t *testing.T) {
			t.Setenv(tc[0], tc[1])
			if _, err := LoadServerConfigFromEnv(); err == nil {
				t.Error("accepted")
			}
		})
	}
}
