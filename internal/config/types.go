// Package config loads, validates, and hot-reloads the declarative
// users/groups identity files, and builds the server's own runtime
// configuration from environment variables (see env.go).
package config

// GroupFile is the on-disk shape of groups.yaml.
type GroupFile struct {
	APIVersion string      `json:"apiVersion"`
	Kind       string      `json:"kind"`
	Groups     []GroupSpec `json:"groups"`
}

// GroupSpec is a single declared group.
type GroupSpec struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	MemberOfGroups []string `json:"memberOfGroups"`
	// RequireMFA, when true, requires every member of this group (direct or
	// transitive) to complete email-based MFA at login.
	RequireMFA bool `json:"requireMFA"`
	// DisableLoginHistory is UserSpec.DisableLoginHistory for every member,
	// direct or transitive.
	DisableLoginHistory bool `json:"disableLoginHistory"`
	// CustomAttribute declares arbitrary out-of-schema LDAP attributes set
	// directly on this group's own entry, e.g.:
	//   customAttribute: { costCenter: "1234" }
	// Each value may be a scalar (string/number/boolean) or a list of
	// them -- LDAP attributes are inherently multi-valued, so a scalar is
	// just shorthand for a one-element list. See UserCustomAttribute for
	// the variant that targets member users' entries instead.
	CustomAttribute map[string]interface{} `json:"customAttribute"`
	// UserCustomAttribute declares custom attributes pushed onto the LDAP
	// entry of every user transitively (flattened) in this group, rather
	// than onto this group's own entry -- e.g. every engineering member
	// getting department: Engineering without declaring it on each user
	// individually. Same value-shape rules as CustomAttribute. See
	// DirectUserCustomAttribute for the direct-membership-only variant.
	UserCustomAttribute map[string]interface{} `json:"userCustomAttribute"`
	// DirectUserCustomAttribute is UserCustomAttribute's direct-membership
	// counterpart: only users who list this exact group in their own
	// memberOfGroups get it, not transitive/nested members.
	DirectUserCustomAttribute map[string]interface{} `json:"directUserCustomAttribute"`
}

// UserFile is the on-disk shape of users.yaml.
type UserFile struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Users      []UserSpec `json:"users"`
}

// UserSpec is a single declared user. Credentials normally live in
// Postgres, never in the declarative files -- but PasswordHash/
// PasswordHashFile below are the deliberate, explicit exception, for
// accounts that are themselves config-managed (see their doc comments).
type UserSpec struct {
	Username       string   `json:"username"`
	Email          string   `json:"email"`
	FirstName      string   `json:"firstName"`
	Name           string   `json:"name"`
	DisplayName    string   `json:"displayName"`
	Enabled        *bool    `json:"enabled"`
	MemberOfGroups []string `json:"memberOfGroups"`
	// MFAEnabled declaratively forces email-based MFA on for this user,
	// regardless of group membership. Unlike Enabled, this has no "unset"
	// tri-state: it defaults to false (not individually required), and
	// group-level RequireMFA or the user's own self-service opt-in
	// (managed from their profile page, not here) can still require it.
	MFAEnabled bool `json:"mfaEnabled"`
	// DisableLoginHistory keeps this user's successful logins out of the audit
	// log. Failed ones, and changes to the account, are still recorded.
	DisableLoginHistory bool `json:"disableLoginHistory"`
	// PasswordHash is an optional pre-computed Argon2id hash, in the same
	// PHC string format auth.Hasher.Hash produces (e.g.
	// "$argon2id$v=19$m=...,t=...,p=...$salt$hash") -- generate one with
	// `declarativeauth admin hash-password`. Declaring this makes the
	// account's credential entirely config-managed: Postgres is bypassed at
	// login, and both the self-service reset flow and `admin set-password`
	// refuse to touch it. Mutually exclusive with PasswordHashFile.
	// Intended for accounts that are themselves config-managed (LDAP
	// service/bind accounts, CI users), not a person who'd want self-service
	// password changes -- and since it's committed to the identity file
	// as-is, prefer PasswordHashFile when that file lives in version control.
	PasswordHash string `json:"passwordHash"`
	// PasswordHashFile points at a file -- typically a mounted Docker or
	// Kubernetes secret -- whose entire trimmed contents is the same
	// PHC-format hash PasswordHash would otherwise be inlined as. This is
	// what replaces an init-container-that-runs-admin-set-password: mount
	// the secret, point this field at it, done -- no imperative bootstrap
	// step, and it hot-reloads like everything else in the identity
	// directory (see internal/config.LoadIdentity). A relative path is
	// resolved against the identity directory being loaded. Mutually
	// exclusive with PasswordHash.
	PasswordHashFile string `json:"passwordHashFile"`
	// NTHash is the password hash Samba needs (see auth.NTHash), as 32 hex
	// digits: `declarativeauth admin hash-password -nt` prints it. It takes the
	// place of the one derived from the user's password, and is the only way for
	// an account with a PasswordHash to use Samba. Anyone who can read it can log
	// in to the file shares with it. Mutually exclusive with NTHashFile.
	NTHash string `json:"ntHash"`
	// NTHashFile points at a file holding the NT hash, resolved like
	// PasswordHashFile.
	NTHashFile string `json:"ntHashFile"`
	// CustomAttribute declares arbitrary out-of-schema LDAP attributes set
	// directly on this user's own entry, e.g.:
	//   customAttribute: { phone: "+1-555-0100" }
	// See GroupSpec.CustomAttribute for the value-shape rules, and
	// GroupSpec.UserCustomAttribute/DirectUserCustomAttribute for the
	// group-pushed equivalent.
	CustomAttribute map[string]interface{} `json:"customAttribute"`
}

// OIDCClientFile is the on-disk shape of oidc-clients.yaml. This file is
// entirely optional -- an absent file (or an empty/missing clients list)
// simply means no OIDC relying parties are registered, same as it did for
// the old DECLARATIVEAUTH_OIDC_CLIENTS env var it replaces.
type OIDCClientFile struct {
	APIVersion string           `json:"apiVersion"`
	Kind       string           `json:"kind"`
	Clients    []OIDCClientSpec `json:"clients"`
}

// OIDCClientSpec is a single statically declared OIDC relying party. There
// is no dynamic client registration -- this file is the only way to
// register one.
type OIDCClientSpec struct {
	ClientID     string   `json:"clientID"`
	RedirectURIs []string `json:"redirectURIs"`
	// PostLogoutRedirectURIs, when set, are the URIs this client may ask to
	// be redirected to after RP-Initiated Logout. Optional -- a client that
	// never sends post_logout_redirect_uri doesn't need this.
	PostLogoutRedirectURIs []string `json:"postLogoutRedirectURIs"`
	// Public: true = public client (SPA/mobile; PKCE required, no secret).
	// Public: false = confidential client -- ClientSecret must also be set.
	Public       bool   `json:"public"`
	ClientSecret string `json:"clientSecret"`
	// Scopes lists the scopes this client may be granted besides the standard
	// ones (openid, profile, email, groups), for services that authorize
	// requests based on the scopes in an access token.
	Scopes []string `json:"scopes"`
}

// ServerConfig is the server's runtime configuration: listeners, database,
// SMTP, rate limiting, TLS, admin UI. It's built entirely from environment
// variables by LoadServerConfigFromEnv (see env.go for the full list of
// variable names and defaults) -- there is no server config file.
//
// This is a separate, deliberately different kind of input from the
// declarative identity (users.yaml/groups.yaml, see GroupFile/UserFile
// above): identity is "who exists", checked into a repo and hot-reloaded;
// this is "how the process runs", set once at process start like any
// 12-factor app.
type ServerConfig struct {
	Logging        LoggingConfig
	Database       DatabaseConfig
	LDAP           LDAPConfig
	OIDC           OIDCConfig
	SMTP           SMTPConfig
	Metrics        MetricsConfig
	Identity       IdentityConfig
	Network        NetworkConfig
	RateLimit      RateLimitConfig
	AdminUI        AdminUIConfig
	TLS            TLSConfig
	PasswordPolicy PasswordPolicyConfig
	Branding       BrandingConfig
	// DefaultLanguage is the UI language (e.g. "fr") for visitors whose
	// browser asks for none that is available. Empty means English.
	DefaultLanguage string
	WebAuthn        WebAuthnConfig
	TOTP            TOTPConfig
	Verify          VerifyConfig
	// AuditRetention is how long the login history is kept, see
	// EnvAuditRetention.
	AuditRetention Duration
	// AuditMaxPerUser is how many events of each type are kept per user, see
	// EnvAuditMaxPerUser.
	AuditMaxPerUser int
}

// VerifyConfig configures the credential-verification API: an HTTPS endpoint
// for trusted internal services (e.g. the VPN) to check "password + optional
// authenticator code" with MFA enforced, see internal/verifyapi.
type VerifyConfig struct {
	SecureListenAddr string
	TLS              TLSListenerConfig
	// CallerGroup is the group a caller's own account must belong to.
	CallerGroup string
}

// TOTPConfig configures authenticator-app (TOTP) second factors. TOTP is
// enabled by setting EncryptionKey (32 bytes, decoded from EnvTOTPEncryptionKey).
type TOTPConfig struct {
	EncryptionKey []byte
	// Issuer is the label shown in the authenticator app.
	Issuer string
}

type LoggingConfig struct {
	Level  string
	Format string
}

type DatabaseConfig struct {
	DSN            string
	MaxConns       int32
	ConnectTimeout Duration
}

// LDAPConfig configures the LDAP listener(s). ListenAddr and
// SecureListenAddr are independent and either, both, or neither may be set:
// each is only listened on when its address is non-empty, and
// SecureListenAddr is always TLS-terminating (see TLS below for the
// cert/key source). There is no separate "TLS enabled" flag -- setting
// SecureListenAddr *is* what enables TLS for that listener.
type LDAPConfig struct {
	ListenAddr         string // plaintext LDAP, optional
	SecureListenAddr   string // LDAPS (TLS-terminating), optional
	BaseDN             string
	TLS                TLSListenerConfig
	AllowAnonymousBind bool
	// RequireTLS rejects Bind/Search over a non-TLS connection (RootDSE
	// excepted) without touching whether the plaintext listener itself
	// runs -- see EnvLDAPRequireTLS.
	RequireTLS bool
	// SambaReadersGroup, SambaDomainSID, SambaDomainName -- see
	// EnvLDAPSambaReadersGroup/EnvLDAPSambaDomainSID/EnvLDAPSambaDomainName.
	// SambaReadersGroup empty (the default) disables Samba integration
	// entirely: no sambaSamAccount/sambaDomain data is ever built or
	// exposed, regardless of what binds.
	SambaReadersGroup string
	SambaDomainSID    string
	SambaDomainName   string
}

// OIDCConfig configures the OIDC/web listener(s), with the same independent
// plaintext/secure split as LDAPConfig above. The registered relying
// parties themselves are not here -- see identity.Snapshot.OIDCClients,
// declared in oidc-clients.yaml alongside users.yaml/groups.yaml, since
// that's "who's allowed to log in" data, hot-reloaded the same way.
type OIDCConfig struct {
	Issuer           string
	ListenAddr       string // plaintext HTTP, optional
	SecureListenAddr string // HTTPS (TLS-terminating), optional
	TLS              TLSListenerConfig
	// SigningAlg is the JWT algorithm ("ES256" or "RS256") used for newly
	// minted signing keys -- see EnvOIDCSigningAlg. Changing it doesn't
	// invalidate existing keys: they stay in the active set (and thus in
	// JWKS/verification) until their own retirement overlap elapses.
	SigningAlg string
	// KeyRotationInterval is how long a signing key is used before a new one
	// is generated to replace it. KeyOverlap is how long a retired key stays
	// published/accepted for verification afterward, so tokens it already
	// signed keep validating. See EnvOIDCKeyRotationInterval/EnvOIDCKeyOverlap.
	KeyRotationInterval Duration
	KeyOverlap          Duration
	// RefreshTokenTTL is how long a refresh token (and the session backing
	// it) stays valid, refreshed on every rotation -- see
	// EnvOIDCRefreshTokenTTL.
	RefreshTokenTTL Duration
}

type TLSConfig struct {
	CertFile   string
	KeyFile    string
	MinVersion string
}

// TLSListenerConfig is the optional cert/key override for a single secure
// listener. There is no Enabled flag here -- whether TLS is in play is
// entirely determined by whether the owning listener's SecureListenAddr is
// set (see LDAPConfig/OIDCConfig). When CertFile/KeyFile are both empty,
// buildTLSConfig falls back to the shared TLSConfig, then to a self-signed
// certificate.
type TLSListenerConfig struct {
	CertFile string
	KeyFile  string
}

type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	// HeloDomain is the domain sent in the SMTP HELO/EHLO greeting.
	// Defaults to "localhost" if unset (see mail.Config.HeloDomain) --
	// override with a real domain you control when relaying through a
	// listener that validates it (e.g. against SPF).
	HeloDomain string
	// ImplicitTLS, when true, wraps the connection in TLS before any SMTP
	// dialogue (the "SMTPS" scheme, conventionally port 465), instead of
	// connecting in plaintext and opportunistically upgrading via STARTTLS
	// (port 587/25). These are mutually exclusive on the wire: pointing this
	// client at an implicit-TLS-only listener without setting this would
	// otherwise hang forever, each side waiting for the other to speak first
	// in the protocol it expects (fixed connection-wide Timeout below bounds
	// that either way).
	ImplicitTLS bool
	// Timeout bounds the whole SMTP exchange (connect, optional TLS
	// handshake, AUTH, DATA) via a single deadline set right after
	// connecting, not just the initial dial -- a plain dial timeout wouldn't
	// catch a protocol-level hang like ImplicitTLS mismatched against the
	// server. Defaults to 10s (see EnvSMTPTimeout) if zero.
	Timeout Duration
	// InsecureSkipVerify disables TLS certificate verification for the SMTP
	// connection (ImplicitTLS and STARTTLS alike). Only for relays with a
	// self-signed or otherwise unverifiable cert you can't fix the trust
	// store for -- it makes the connection vulnerable to MITM.
	InsecureSkipVerify bool
	// RequireTLS refuses a relay without STARTTLS, see EnvSMTPRequireTLS.
	RequireTLS bool
}

type MetricsConfig struct {
	ListenAddr string
}

// IdentityConfig points at the declarative identity directory -- the one
// piece of YAML this project still reads. See EnvIdentityPath.
type IdentityConfig struct {
	IdentityPath   string
	ReloadDebounce Duration
}

type NetworkConfig struct {
	TrustedProxies []string
	// TrustDefaultGateway, when true (the default), additionally trusts the
	// process's own default gateway (e.g. the Docker bridge gateway) for
	// X-Forwarded-* headers, on top of anything listed in TrustedProxies.
	// This is what makes forwarded headers work out of the box for the
	// common "reverse proxy runs on the Docker host / a sidecar, talking to
	// the container through its bridge gateway" deployment shape, without
	// requiring an operator to hardcode a Docker-assigned CIDR that can
	// differ per host or restart. Set to false to disable and rely solely
	// on TrustedProxies.
	TrustDefaultGateway *bool
}

// TrustsDefaultGateway reports whether the default gateway should be
// trusted, defaulting to true when unset.
func (c NetworkConfig) TrustsDefaultGateway() bool {
	return c.TrustDefaultGateway == nil || *c.TrustDefaultGateway
}

type RateLimitConfig struct {
	// Account dimension: keyed by username, independent of source IP.
	Threshold   int
	BackoffBase Duration
	BackoffMax  Duration
	Window      Duration

	// IP dimension: keyed by source IP, independent of username. Separate
	// knobs from the account dimension above (not just a separate
	// threshold) so each can be enabled, disabled, and tuned on its own --
	// e.g. a deployment behind a shared NAT/VPN/CGNAT egress might want
	// this dimension off (or a much higher threshold) while keeping a
	// tight account-dimension threshold, without the two being coupled.
	IPThreshold   int
	IPBackoffBase Duration
	IPBackoffMax  Duration
	IPWindow      Duration
}

type AdminUIConfig struct {
	Enabled      bool
	ConfigEditor ConfigEditorConfig
	AdminGroup   string
}

type ConfigEditorConfig struct {
	Enabled bool
}

// PasswordPolicyConfig sets the minimum requirements enforced when a user
// sets their password (password reset / first-password setup). See
// auth.PasswordPolicy, which this is converted to.
type PasswordPolicyConfig struct {
	MinLength   int
	MinStrength int
	// MaxChecks is how many passwords can be checked at once.
	MaxChecks int
}

// WebAuthnConfig configures passkey (WebAuthn) registration and login. RPID
// and RPOrigins default to the OIDC issuer's host/origin when unset (see
// LoadServerConfigFromEnv), since that's the domain users actually log in
// against; they only need to be set explicitly when passkeys should be
// scoped to a different (e.g. broader parent) domain than the issuer.
type WebAuthnConfig struct {
	Enabled       bool
	RPID          string
	RPOrigins     []string
	RPDisplayName string
}

// BrandingConfig replaces the product's own name and images. Every field is
// optional; files are read once at startup (see internal/branding).
type BrandingConfig struct {
	Name         string
	LogoFile     string
	LogoDarkFile string
	FaviconFile  string
}
