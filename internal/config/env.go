package config

import (
	"fmt"
	"math"
	"net"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"declarativeauth/internal/totp"
)

// sambaDomainSIDPattern matches a Windows/Samba domain SID: "S-1-5-21-"
// followed by exactly three sub-authority numbers identifying the domain
// (a *domain* SID has no trailing RID -- that's appended per-user).
var sambaDomainSIDPattern = regexp.MustCompile(`^S-1-5-21-\d+-\d+-\d+$`)

// Environment variable names for every ServerConfig field. There is no
// server config FILE -- see examples/.env.example for the same
// list with defaults, descriptions, and required/optional status.
const (
	EnvLogLevel  = "DECLARATIVEAUTH_LOG_LEVEL"
	EnvLogFormat = "DECLARATIVEAUTH_LOG_FORMAT"

	EnvDatabaseDSN            = "DECLARATIVEAUTH_DATABASE_DSN"
	EnvDatabaseMaxConns       = "DECLARATIVEAUTH_DATABASE_MAX_CONNS"
	EnvDatabaseConnectTimeout = "DECLARATIVEAUTH_DATABASE_CONNECT_TIMEOUT"

	// EnvLDAPListenAddr and EnvLDAPSecureListenAddr are independent: each
	// listener is only started when its address is set (no default for
	// either), and EnvLDAPSecureListenAddr is always TLS-terminating -- there
	// is no separate "LDAP TLS enabled" variable, setting this address *is*
	// what enables it.
	EnvLDAPListenAddr         = "DECLARATIVEAUTH_LDAP_LISTEN_ADDR"
	EnvLDAPSecureListenAddr   = "DECLARATIVEAUTH_LDAP_SECURE_LISTEN_ADDR"
	EnvLDAPBaseDN             = "DECLARATIVEAUTH_LDAP_BASE_DN"
	EnvLDAPAllowAnonymousBind = "DECLARATIVEAUTH_LDAP_ALLOW_ANONYMOUS_BIND"
	EnvLDAPTLSCertFile        = "DECLARATIVEAUTH_LDAP_TLS_CERT_FILE"
	EnvLDAPTLSKeyFile         = "DECLARATIVEAUTH_LDAP_TLS_KEY_FILE"
	// EnvLDAPRequireTLS defaults to true (secure by default): Bind and
	// Search are rejected over a non-TLS connection, without disabling the
	// plaintext listener itself -- StartTLS still upgrades it in place.
	EnvLDAPRequireTLS = "DECLARATIVEAUTH_LDAP_REQUIRE_TLS"
	// EnvLDAPSambaReadersGroup, unset by default, opts into exposing the
	// sambaSamAccount attributes (sambaSID, sambaNTPassword, sambaAcctFlags)
	// needed for a Samba server's `passdb backend = ldapsam` -- and only to
	// a bind authenticated as a member of the named declarative group, never
	// to anonymous/unprivileged binds or via a wildcard attribute request.
	// Requires EnvLDAPSambaDomainSID and EnvLDAPSambaDomainName to also be
	// set. See docs/samba.md.
	EnvLDAPSambaReadersGroup = "DECLARATIVEAUTH_LDAP_SAMBA_READERS_GROUP"
	// EnvLDAPSambaDomainSID is the Samba domain SID (e.g.
	// "S-1-5-21-1234567890-1234567890-1234567890"), generated once by the
	// operator (e.g. `net getlocalsid` on the Samba host) and set here --
	// never generated or changed by DeclarativeAuth itself, since changing
	// it after Samba clients rely on it invalidates every SID-based
	// permission they hold.
	EnvLDAPSambaDomainSID = "DECLARATIVEAUTH_LDAP_SAMBA_DOMAIN_SID"
	// EnvLDAPSambaDomainName is Samba's `netbios name`, or its `workgroup` on
	// a domain controller, advertised in the synthetic
	// sambaDomain LDAP entry so smbd can find it without ever needing to
	// write one itself (identity stays read-only via LDAP).
	EnvLDAPSambaDomainName = "DECLARATIVEAUTH_LDAP_SAMBA_DOMAIN_NAME"

	// EnvOIDCListenAddr and EnvOIDCSecureListenAddr are the same independent
	// plaintext/secure split as the LDAP pair above.
	EnvOIDCIssuer           = "DECLARATIVEAUTH_OIDC_ISSUER"
	EnvOIDCListenAddr       = "DECLARATIVEAUTH_OIDC_LISTEN_ADDR"
	EnvOIDCSecureListenAddr = "DECLARATIVEAUTH_OIDC_SECURE_LISTEN_ADDR"
	EnvOIDCTLSCert          = "DECLARATIVEAUTH_OIDC_TLS_CERT_FILE"
	EnvOIDCTLSKey           = "DECLARATIVEAUTH_OIDC_TLS_KEY_FILE"
	// EnvOIDCSigningAlg picks the JWT algorithm for newly minted signing
	// keys: "ES256" (default) or "RS256". Existing keys keep working under
	// their original algorithm until retired -- see OIDCConfig.SigningAlg.
	EnvOIDCSigningAlg = "DECLARATIVEAUTH_OIDC_SIGNING_ALG"
	// EnvOIDCKeyRotationInterval and EnvOIDCKeyOverlap default to 720h (30
	// days) and 24h respectively -- see OIDCConfig.KeyRotationInterval.
	EnvOIDCKeyRotationInterval = "DECLARATIVEAUTH_OIDC_KEY_ROTATION_INTERVAL"
	EnvOIDCKeyOverlap          = "DECLARATIVEAUTH_OIDC_KEY_OVERLAP"
	// EnvOIDCRefreshTokenTTL defaults to 720h (30 days) -- see
	// OIDCConfig.RefreshTokenTTL.
	EnvOIDCRefreshTokenTTL = "DECLARATIVEAUTH_OIDC_REFRESH_TOKEN_TTL"

	EnvSMTPHost               = "DECLARATIVEAUTH_SMTP_HOST"
	EnvSMTPPort               = "DECLARATIVEAUTH_SMTP_PORT"
	EnvSMTPUsername           = "DECLARATIVEAUTH_SMTP_USERNAME"
	EnvSMTPPassword           = "DECLARATIVEAUTH_SMTP_PASSWORD"
	EnvSMTPFrom               = "DECLARATIVEAUTH_SMTP_FROM"
	EnvSMTPHeloDomain         = "DECLARATIVEAUTH_SMTP_HELO_DOMAIN"
	EnvSMTPImplicitTLS        = "DECLARATIVEAUTH_SMTP_IMPLICIT_TLS"
	EnvSMTPTimeout            = "DECLARATIVEAUTH_SMTP_TIMEOUT"
	EnvSMTPInsecureSkipVerify = "DECLARATIVEAUTH_SMTP_INSECURE_SKIP_VERIFY"

	// EnvSMTPRequireTLS refuses to send through a relay that offers no
	// encryption. It defaults to true, except for a relay that is on this
	// machine or next to it (see isLocalRelay).
	EnvSMTPRequireTLS = "DECLARATIVEAUTH_SMTP_REQUIRE_TLS"

	// EnvAuditRetention is how long the history of logins and administrative
	// actions is kept. The default, 0, keeps it forever.
	EnvAuditRetention = "DECLARATIVEAUTH_AUDIT_RETENTION"
	// EnvAuditMaxPerUser limits that history to so many events of each type per
	// user, 0 meaning no limit.
	EnvAuditMaxPerUser = "DECLARATIVEAUTH_AUDIT_MAX_PER_USER"

	EnvMetricsListenAddr = "DECLARATIVEAUTH_METRICS_LISTEN_ADDR"

	EnvIdentityPath           = "DECLARATIVEAUTH_IDENTITY_PATH"
	EnvIdentityReloadDebounce = "DECLARATIVEAUTH_IDENTITY_RELOAD_DEBOUNCE"

	EnvNetworkTrustedProxies      = "DECLARATIVEAUTH_NETWORK_TRUSTED_PROXIES"
	EnvNetworkTrustDefaultGateway = "DECLARATIVEAUTH_NETWORK_TRUST_DEFAULT_GATEWAY"

	EnvRateLimitThreshold   = "DECLARATIVEAUTH_RATE_LIMIT_THRESHOLD"
	EnvRateLimitBackoffBase = "DECLARATIVEAUTH_RATE_LIMIT_BACKOFF_BASE"
	EnvRateLimitBackoffMax  = "DECLARATIVEAUTH_RATE_LIMIT_BACKOFF_MAX"
	EnvRateLimitWindow      = "DECLARATIVEAUTH_RATE_LIMIT_WINDOW"

	EnvRateLimitIPThreshold   = "DECLARATIVEAUTH_RATE_LIMIT_IP_THRESHOLD"
	EnvRateLimitIPBackoffBase = "DECLARATIVEAUTH_RATE_LIMIT_IP_BACKOFF_BASE"
	EnvRateLimitIPBackoffMax  = "DECLARATIVEAUTH_RATE_LIMIT_IP_BACKOFF_MAX"
	EnvRateLimitIPWindow      = "DECLARATIVEAUTH_RATE_LIMIT_IP_WINDOW"

	EnvAdminUIEnabled             = "DECLARATIVEAUTH_ADMIN_UI_ENABLED"
	EnvAdminUIAdminGroup          = "DECLARATIVEAUTH_ADMIN_UI_ADMIN_GROUP"
	EnvAdminUIConfigEditorEnabled = "DECLARATIVEAUTH_ADMIN_UI_CONFIG_EDITOR_ENABLED"

	EnvTLSCertFile   = "DECLARATIVEAUTH_TLS_CERT_FILE"
	EnvTLSKeyFile    = "DECLARATIVEAUTH_TLS_KEY_FILE"
	EnvTLSMinVersion = "DECLARATIVEAUTH_TLS_MIN_VERSION"

	// EnvTOTPEncryptionKey (64 hex chars = 32 bytes, e.g. `openssl rand -hex
	// 32`) enables authenticator-app enrolment and seals the stored secrets.
	// Losing or changing it invalidates every enrolment.
	EnvTOTPEncryptionKey = "DECLARATIVEAUTH_TOTP_ENCRYPTION_KEY"
	// EnvTOTPIssuer is the label shown in authenticator apps.
	EnvTOTPIssuer = "DECLARATIVEAUTH_TOTP_ISSUER"

	// EnvVerifySecureListenAddr enables the credential-verification API (HTTPS,
	// see internal/verifyapi): POST /v1/verify checks a user's password and, for
	// users subject to MFA, their authenticator-app code. Meant for trusted
	// internal services only (a VPN), so expose it inside the cluster, never
	// publicly. Each caller authenticates with its own account, which must be
	// a member of EnvVerifyCallerGroup (default "credential-verifiers").
	EnvVerifySecureListenAddr = "DECLARATIVEAUTH_VERIFY_SECURE_LISTEN_ADDR"
	EnvVerifyCallerGroup      = "DECLARATIVEAUTH_VERIFY_CALLER_GROUP"
	EnvVerifyTLSCertFile      = "DECLARATIVEAUTH_VERIFY_TLS_CERT_FILE"
	EnvVerifyTLSKeyFile       = "DECLARATIVEAUTH_VERIFY_TLS_KEY_FILE"

	EnvPasswordPolicyMinLength   = "DECLARATIVEAUTH_PASSWORD_POLICY_MIN_LENGTH"
	EnvPasswordPolicyMinStrength = "DECLARATIVEAUTH_PASSWORD_POLICY_MIN_STRENGTH"
	// EnvPasswordMaxChecks is how many passwords can be checked at once, each
	// taking about 40 MB of memory and one CPU core meanwhile.
	EnvPasswordMaxChecks = "DECLARATIVEAUTH_PASSWORD_MAX_CHECKS"

	// EnvWebAuthnEnabled turns passkey registration/login on or off. Defaults
	// to true: WebAuthn requires a secure context (HTTPS or localhost)
	// enforced by the browser itself, and RPID/RPOrigins fall back to the
	// OIDC issuer when unset, so this works out of the box for the common
	// case rather than needing extra opt-in configuration.
	EnvWebAuthnEnabled = "DECLARATIVEAUTH_WEBAUTHN_ENABLED"
	// EnvWebAuthnRPID is the WebAuthn Relying Party ID -- the effective
	// domain passkeys are scoped to (e.g. "auth.example.com", no scheme or
	// port). Defaults to the hostname of DECLARATIVEAUTH_OIDC_ISSUER.
	EnvWebAuthnRPID = "DECLARATIVEAUTH_WEBAUTHN_RP_ID"
	// EnvWebAuthnRPOrigins is a comma-separated list of fully qualified
	// origins (scheme + host + optional port) permitted to complete a
	// WebAuthn ceremony. Defaults to [DECLARATIVEAUTH_OIDC_ISSUER].
	EnvWebAuthnRPOrigins = "DECLARATIVEAUTH_WEBAUTHN_RP_ORIGINS"
	// EnvWebAuthnRPDisplayName is the human-readable Relying Party name
	// shown by the browser/OS passkey UI during registration.
	EnvWebAuthnRPDisplayName = "DECLARATIVEAUTH_WEBAUTHN_RP_DISPLAY_NAME"

	// EnvBrandingName replaces "DeclarativeAuth" on pages and in emails, and is
	// the default for EnvTOTPIssuer and EnvWebAuthnRPDisplayName. The image
	// variables are file paths, see BrandingConfig.
	EnvBrandingName         = "DECLARATIVEAUTH_BRANDING_NAME"
	EnvBrandingLogoFile     = "DECLARATIVEAUTH_BRANDING_LOGO_FILE"
	EnvBrandingLogoDarkFile = "DECLARATIVEAUTH_BRANDING_LOGO_DARK_FILE"
	EnvBrandingFaviconFile  = "DECLARATIVEAUTH_BRANDING_FAVICON_FILE"

	EnvDefaultLanguage = "DECLARATIVEAUTH_DEFAULT_LANGUAGE"
)

// LoadServerConfigFromEnv builds the server's runtime configuration purely
// from environment variables (12-factor style) -- see
// examples/.env.example for the full list with defaults and descriptions. The only
// YAML this project reads is the declarative identity
// (users.yaml/groups.yaml, at EnvIdentityPath), which is a deliberately
// different kind of input: who exists, not how the server runs.
func LoadServerConfigFromEnv() (*ServerConfig, error) {
	cfg := &ServerConfig{
		Logging: LoggingConfig{
			Level:  getenv(EnvLogLevel, "info"),
			Format: getenv(EnvLogFormat, "json"),
		},
		Database: DatabaseConfig{
			DSN: os.Getenv(EnvDatabaseDSN),
		},
		LDAP: LDAPConfig{
			ListenAddr:        os.Getenv(EnvLDAPListenAddr),
			SecureListenAddr:  os.Getenv(EnvLDAPSecureListenAddr),
			BaseDN:            os.Getenv(EnvLDAPBaseDN),
			SambaReadersGroup: os.Getenv(EnvLDAPSambaReadersGroup),
			SambaDomainSID:    os.Getenv(EnvLDAPSambaDomainSID),
			SambaDomainName:   os.Getenv(EnvLDAPSambaDomainName),
			TLS: TLSListenerConfig{
				CertFile: os.Getenv(EnvLDAPTLSCertFile),
				KeyFile:  os.Getenv(EnvLDAPTLSKeyFile),
			},
		},
		Verify: VerifyConfig{
			SecureListenAddr: os.Getenv(EnvVerifySecureListenAddr),
			TLS: TLSListenerConfig{
				CertFile: os.Getenv(EnvVerifyTLSCertFile),
				KeyFile:  os.Getenv(EnvVerifyTLSKeyFile),
			},
		},
		OIDC: OIDCConfig{
			Issuer:           os.Getenv(EnvOIDCIssuer),
			ListenAddr:       os.Getenv(EnvOIDCListenAddr),
			SecureListenAddr: os.Getenv(EnvOIDCSecureListenAddr),
			TLS: TLSListenerConfig{
				CertFile: os.Getenv(EnvOIDCTLSCert),
				KeyFile:  os.Getenv(EnvOIDCTLSKey),
			},
			SigningAlg: getenv(EnvOIDCSigningAlg, "ES256"),
		},
		SMTP: SMTPConfig{
			Host:       os.Getenv(EnvSMTPHost),
			Username:   os.Getenv(EnvSMTPUsername),
			Password:   os.Getenv(EnvSMTPPassword),
			From:       os.Getenv(EnvSMTPFrom),
			HeloDomain: os.Getenv(EnvSMTPHeloDomain),
		},
		Metrics: MetricsConfig{
			// No default: unset means metrics are disabled entirely (see
			// EnvMetricsListenAddr).
			ListenAddr: os.Getenv(EnvMetricsListenAddr),
		},
		Identity: IdentityConfig{
			IdentityPath: getenv(EnvIdentityPath, "/etc/declarativeauth/identity"),
		},
		Network: NetworkConfig{
			TrustedProxies: getenvCSV(EnvNetworkTrustedProxies),
		},
		AdminUI: AdminUIConfig{
			AdminGroup: getenv(EnvAdminUIAdminGroup, "admins"),
		},
		TLS: TLSConfig{
			CertFile:   os.Getenv(EnvTLSCertFile),
			KeyFile:    os.Getenv(EnvTLSKeyFile),
			MinVersion: getenv(EnvTLSMinVersion, "1.2"),
		},
		Branding: BrandingConfig{
			Name:         getenv(EnvBrandingName, "DeclarativeAuth"),
			LogoFile:     os.Getenv(EnvBrandingLogoFile),
			LogoDarkFile: os.Getenv(EnvBrandingLogoDarkFile),
			FaviconFile:  os.Getenv(EnvBrandingFaviconFile),
		},
		DefaultLanguage: os.Getenv(EnvDefaultLanguage),
	}

	var err error
	if cfg.Database.MaxConns, err = getenvInt32(EnvDatabaseMaxConns, 10); err != nil {
		return nil, err
	}
	if cfg.Database.ConnectTimeout, err = getenvPositiveDuration(EnvDatabaseConnectTimeout, 5*time.Second); err != nil {
		return nil, err
	}
	if cfg.LDAP.AllowAnonymousBind, err = getenvBool(EnvLDAPAllowAnonymousBind, false); err != nil {
		return nil, err
	}
	if cfg.LDAP.RequireTLS, err = getenvBool(EnvLDAPRequireTLS, true); err != nil {
		return nil, err
	}
	cfg.TOTP.Issuer = getenv(EnvTOTPIssuer, cfg.Branding.Name)
	if k := os.Getenv(EnvTOTPEncryptionKey); k != "" {
		if cfg.TOTP.EncryptionKey, err = totp.ParseKey(k); err != nil {
			return nil, fmt.Errorf("%s: %w", EnvTOTPEncryptionKey, err)
		}
	}
	cfg.Verify.CallerGroup = getenv(EnvVerifyCallerGroup, "credential-verifiers")
	if cfg.LDAP.SambaReadersGroup != "" {
		if cfg.LDAP.SambaDomainSID == "" || cfg.LDAP.SambaDomainName == "" {
			return nil, fmt.Errorf("%s requires both %s and %s to be set", EnvLDAPSambaReadersGroup, EnvLDAPSambaDomainSID, EnvLDAPSambaDomainName)
		}
		if !sambaDomainSIDPattern.MatchString(cfg.LDAP.SambaDomainSID) {
			return nil, fmt.Errorf("%s: %q is not a domain SID of the form S-1-5-21-x-x-x", EnvLDAPSambaDomainSID, cfg.LDAP.SambaDomainSID)
		}
	}
	if cfg.OIDC.SigningAlg != "ES256" && cfg.OIDC.SigningAlg != "RS256" {
		return nil, fmt.Errorf("%s: unsupported signing algorithm %q (must be ES256 or RS256)", EnvOIDCSigningAlg, cfg.OIDC.SigningAlg)
	}
	if cfg.OIDC.KeyRotationInterval, err = getenvPositiveDuration(EnvOIDCKeyRotationInterval, 720*time.Hour); err != nil {
		return nil, err
	}
	if cfg.OIDC.KeyOverlap, err = getenvDuration(EnvOIDCKeyOverlap, 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.OIDC.RefreshTokenTTL, err = getenvPositiveDuration(EnvOIDCRefreshTokenTTL, 720*time.Hour); err != nil {
		return nil, err
	}
	if cfg.SMTP.Port, err = getenvInt(EnvSMTPPort, 0); err != nil {
		return nil, err
	}
	if cfg.SMTP.ImplicitTLS, err = getenvBool(EnvSMTPImplicitTLS, false); err != nil {
		return nil, err
	}
	if cfg.SMTP.Timeout, err = getenvPositiveDuration(EnvSMTPTimeout, 10*time.Second); err != nil {
		return nil, err
	}
	if cfg.SMTP.InsecureSkipVerify, err = getenvBool(EnvSMTPInsecureSkipVerify, false); err != nil {
		return nil, err
	}
	if cfg.SMTP.RequireTLS, err = getenvBool(EnvSMTPRequireTLS, !isLocalRelay(cfg.SMTP.Host)); err != nil {
		return nil, err
	}
	if cfg.SMTP.Host != "" && cfg.SMTP.From == "" {
		if u, perr := url.Parse(cfg.OIDC.Issuer); perr == nil && u.Hostname() != "" {
			cfg.SMTP.From = (&mail.Address{Name: cfg.Branding.Name, Address: "no-reply@" + u.Hostname()}).String()
		}
	}
	if cfg.AuditRetention, err = getenvDuration(EnvAuditRetention, 0); err != nil {
		return nil, err
	}
	if cfg.AuditMaxPerUser, err = getenvInt(EnvAuditMaxPerUser, 10000); err != nil {
		return nil, err
	}
	if cfg.AuditMaxPerUser < 0 {
		return nil, fmt.Errorf("%s: %d is negative", EnvAuditMaxPerUser, cfg.AuditMaxPerUser)
	}
	if v := cfg.TLS.MinVersion; v != "1.2" && v != "1.3" {
		return nil, fmt.Errorf("%s: unsupported version %q (must be 1.2 or 1.3)", EnvTLSMinVersion, v)
	}
	if cfg.Identity.ReloadDebounce, err = getenvDuration(EnvIdentityReloadDebounce, 500*time.Millisecond); err != nil {
		return nil, err
	}
	if v, ok := os.LookupEnv(EnvNetworkTrustDefaultGateway); ok && v != "" {
		b, perr := strconv.ParseBool(v)
		if perr != nil {
			return nil, fmt.Errorf("%s: invalid boolean %q", EnvNetworkTrustDefaultGateway, v)
		}
		cfg.Network.TrustDefaultGateway = &b
	}
	// Disabled (0) by default: a hard lockout -- account or IP -- is itself
	// a denial-of-service lever for anyone who knows a target's username,
	// or shares a NAT/VPN/CGNAT egress IP with an attacker. Operators who
	// want it can opt in; see the DoS tradeoff noted in examples/.env.example.
	if cfg.RateLimit.Threshold, err = getenvInt(EnvRateLimitThreshold, 0); err != nil {
		return nil, err
	}
	if cfg.RateLimit.BackoffBase, err = getenvPositiveDuration(EnvRateLimitBackoffBase, time.Second); err != nil {
		return nil, err
	}
	if cfg.RateLimit.BackoffMax, err = getenvPositiveDuration(EnvRateLimitBackoffMax, 15*time.Minute); err != nil {
		return nil, err
	}
	if cfg.RateLimit.Window, err = getenvPositiveDuration(EnvRateLimitWindow, 24*time.Hour); err != nil {
		return nil, err
	}
	// Independent from the account dimension above: its own threshold
	// (disabled by default, same reasoning), its own backoff/window. A
	// deployment can run one dimension, both, or neither.
	if cfg.RateLimit.IPThreshold, err = getenvInt(EnvRateLimitIPThreshold, 0); err != nil {
		return nil, err
	}
	if cfg.RateLimit.IPBackoffBase, err = getenvPositiveDuration(EnvRateLimitIPBackoffBase, time.Second); err != nil {
		return nil, err
	}
	if cfg.RateLimit.IPBackoffMax, err = getenvPositiveDuration(EnvRateLimitIPBackoffMax, 15*time.Minute); err != nil {
		return nil, err
	}
	if cfg.RateLimit.IPWindow, err = getenvPositiveDuration(EnvRateLimitIPWindow, 24*time.Hour); err != nil {
		return nil, err
	}
	if cfg.AdminUI.Enabled, err = getenvBool(EnvAdminUIEnabled, true); err != nil {
		return nil, err
	}
	if cfg.AdminUI.ConfigEditor.Enabled, err = getenvBool(EnvAdminUIConfigEditorEnabled, false); err != nil {
		return nil, err
	}
	if cfg.PasswordPolicy.MinLength, err = getenvInt(EnvPasswordPolicyMinLength, 8); err != nil {
		return nil, err
	}
	if cfg.PasswordPolicy.MaxChecks, err = getenvInt(EnvPasswordMaxChecks, 1); err != nil {
		return nil, err
	}
	if n := cfg.PasswordPolicy.MaxChecks; n < 1 || n > 1024 {
		return nil, fmt.Errorf("%s: %d must be between 1 and 1024", EnvPasswordMaxChecks, n)
	}
	if cfg.PasswordPolicy.MinStrength, err = getenvInt(EnvPasswordPolicyMinStrength, 2); err != nil {
		return nil, err
	}

	if cfg.WebAuthn.Enabled, err = getenvBool(EnvWebAuthnEnabled, true); err != nil {
		return nil, err
	}
	cfg.WebAuthn.RPDisplayName = getenv(EnvWebAuthnRPDisplayName, cfg.Branding.Name)
	cfg.WebAuthn.RPID = os.Getenv(EnvWebAuthnRPID)
	cfg.WebAuthn.RPOrigins = getenvCSV(EnvWebAuthnRPOrigins)
	if cfg.WebAuthn.RPID == "" || len(cfg.WebAuthn.RPOrigins) == 0 {
		if issuerURL, perr := url.Parse(cfg.OIDC.Issuer); perr == nil && issuerURL.Hostname() != "" {
			if cfg.WebAuthn.RPID == "" {
				cfg.WebAuthn.RPID = issuerURL.Hostname()
			}
			if len(cfg.WebAuthn.RPOrigins) == 0 {
				cfg.WebAuthn.RPOrigins = []string{issuerURL.Scheme + "://" + issuerURL.Host}
			}
		}
	}

	return cfg, nil
}

// isLocalRelay reports whether host is this machine, or a name without a dot:
// the name of a container on the same Docker network.
func isLocalRelay(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return !strings.Contains(strings.TrimSuffix(host, "."), ".")
}

func getenv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func getenvBool(key string, fallback bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s: invalid boolean %q", key, v)
	}
	return b, nil
}

func getenvInt(key string, fallback int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid integer %q", key, v)
	}
	return n, nil
}

func getenvInt32(key string, fallback int32) (int32, error) {
	n, err := getenvInt(key, int(fallback))
	if err == nil && (n < math.MinInt32 || n > math.MaxInt32) {
		return 0, fmt.Errorf("%s: %d is out of range", key, n)
	}
	return int32(n), err
}

func getenvDuration(key string, fallback time.Duration) (Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return Duration(fallback), nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid duration %q: %w", key, v, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("%s: %q must not be negative", key, v)
	}
	return Duration(d), nil
}

// getenvPositiveDuration is for durations that make no sense at zero, such as
// a timeout that would always have passed.
func getenvPositiveDuration(key string, fallback time.Duration) (Duration, error) {
	d, err := getenvDuration(key, fallback)
	if err == nil && d == 0 {
		return 0, fmt.Errorf("%s must be more than zero", key)
	}
	return d, err
}

func getenvCSV(key string) []string {
	v := os.Getenv(key)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
