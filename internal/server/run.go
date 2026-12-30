// Package server composes the top-level process: it owns the LDAP listener
// and the HTTP mux (OIDC + web + admin + metrics) and coordinates graceful
// shutdown.
package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"declarativeauth/internal/admin"
	"declarativeauth/internal/appshell"
	"declarativeauth/internal/auth"
	"declarativeauth/internal/branding"
	"declarativeauth/internal/config"
	"declarativeauth/internal/i18n"
	"declarativeauth/internal/ldapserver"
	"declarativeauth/internal/mail"
	"declarativeauth/internal/metrics"
	"declarativeauth/internal/oidcserver"
	"declarativeauth/internal/store"
	"declarativeauth/internal/totp"
	"declarativeauth/internal/verifyapi"
	"declarativeauth/internal/web"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"
)

// Run starts all configured listeners and blocks until ctx is cancelled
// (e.g. on SIGTERM/SIGINT), then shuts them down gracefully.
//
// This is intentionally additive across build phases: each phase (LDAP,
// OIDC/web, metrics, TLS, admin) adds its listener here without reworking
// this seam.
func Run(ctx context.Context, cfg *config.ServerConfig, holder *config.SnapshotHolder, pool *pgxpool.Pool, logger *slog.Logger, reg *metrics.Registry) error {
	warnInsecureConfig(cfg, logger)

	brand, err := branding.Load(cfg.Branding)
	if err != nil {
		return err
	}
	ui := &appshell.UI{Brand: brand}
	if cfg.DefaultLanguage != "" {
		locale, ok := i18n.Get(cfg.DefaultLanguage)
		if !ok {
			return fmt.Errorf("%s: no translation for %q", config.EnvDefaultLanguage, cfg.DefaultLanguage)
		}
		ui.Locale = locale
	}

	trustedCIDRs := append([]string{}, cfg.Network.TrustedProxies...)
	if cfg.Network.TrustsDefaultGateway() {
		if gw, err := auth.DefaultGatewayIP(); err == nil {
			trustedCIDRs = append(trustedCIDRs, gw.String()+"/32")
			logger.Info("trusting default gateway for forwarded headers", "component", "network", "gateway", gw.String())
		} else {
			logger.Debug("could not determine default gateway, "+config.EnvNetworkTrustDefaultGateway+" has no effect", "component", "network", "error", err)
		}
	}
	trustedProxies, err := auth.NewTrustedProxies(trustedCIDRs)
	if err != nil {
		return fmt.Errorf("parsing %s: %w", config.EnvNetworkTrustedProxies, err)
	}
	ui.CSRFToken = func(w http.ResponseWriter, r *http.Request) string {
		return web.IssueCSRFToken(w, r, trustedProxies.IsForwardedHTTPS(r))
	}

	// Each dimension defaults to disabled (DECLARATIVEAUTH_RATE_LIMIT_THRESHOLD
	// / _IP_THRESHOLD <= 0) and is independently configurable: a hard
	// lockout is itself a denial-of-service lever (the account dimension
	// against one known username, the IP dimension against every user
	// sharing a NAT/VPN/CGNAT egress IP), so operators opt in to whichever
	// dimension(s) fit their deployment rather than getting either by
	// default. When both are disabled, skip constructing the limiter
	// entirely (not just neutering its decisions) so a fully-disabled
	// feature doesn't still cost a Postgres round-trip on every
	// login/reset attempt -- Authenticate and handleResetSubmit both
	// already treat a nil RateLimiter as "unthrottled". When only one
	// dimension is enabled, RateLimiter itself skips the disabled one.
	var loginRateLimiter, resetRateLimiter, oidcTokenRateLimiter *auth.RateLimiter
	lockouts := &store.LockoutStore{Pool: pool}
	if cfg.RateLimit.Threshold > 0 || cfg.RateLimit.IPThreshold > 0 {
		userParams := auth.ParamsFromConfig(
			cfg.RateLimit.Threshold,
			cfg.RateLimit.BackoffBase.Std(),
			cfg.RateLimit.BackoffMax.Std(),
			cfg.RateLimit.Window.Std(),
		)
		ipParams := auth.ParamsFromConfig(
			cfg.RateLimit.IPThreshold,
			cfg.RateLimit.IPBackoffBase.Std(),
			cfg.RateLimit.IPBackoffMax.Std(),
			cfg.RateLimit.IPWindow.Std(),
		)
		loginRateLimiter = &auth.RateLimiter{Lockouts: lockouts, Params: userParams, IPParams: ipParams}
		// Same store and thresholds as login, but namespaced (KeyPrefix) so
		// password-reset spam and login brute-forcing don't share a budget
		// -- see auth.RateLimiter.KeyPrefix and web.ResetHandlers.RateLimiter.
		resetRateLimiter = &auth.RateLimiter{Lockouts: lockouts, Params: userParams, IPParams: ipParams, KeyPrefix: auth.ResetKeyPrefix}
		// Throttles client secret guessing, namespaced the same way
		// -- see oidcserver.Provider.RateLimiter.
		oidcTokenRateLimiter = &auth.RateLimiter{Lockouts: lockouts, Params: userParams, IPParams: ipParams, KeyPrefix: "oidc-token:"}
		if reg != nil {
			loginRateLimiter.OnLockout = func(dimension string) { reg.LoginLockoutsTotal.Inc(dimension) }
		}
	}
	mfaLimiter := &auth.MFALimiter{Lockouts: lockouts}

	sessionStore := &store.SessionStore{Pool: pool}
	mfaSettings := &store.UserMFASettingsStore{Pool: pool}
	mfaPolicy := &auth.MFAPolicy{Snapshot: holder.Get, Settings: mfaSettings}
	// Authenticator-app (TOTP) second factor; nil when no encryption key is
	// configured, which also disables its enrolment UI and the MFA listener.
	var totpStore *store.TOTPStore
	if cfg.TOTP.EncryptionKey != nil {
		totpCipher, err := totp.NewCipher(cfg.TOTP.EncryptionKey)
		if err != nil {
			return fmt.Errorf("totp: %w", err)
		}
		totpStore = &store.TOTPStore{Pool: pool, Cipher: totpCipher}
	}
	authenticator := &auth.Authenticator{
		Snapshot:    holder.Get,
		Credentials: &store.CredentialStore{Pool: pool},
		Hasher:      &auth.Hasher{Params: auth.DefaultArgon2Params},
		RateLimiter: loginRateLimiter,
		Logger:      logger,
		MFA:         mfaPolicy,
		MFALimiter:  mfaLimiter,
	}
	if totpStore != nil {
		authenticator.TOTP = totpStore
	}
	auditStore := &store.AuditStore{Pool: pool, SkipLogins: func(username string) bool {
		return holder.Get().LoginHistoryDisabled(username)
	}}
	hasher := &auth.Hasher{Params: auth.DefaultArgon2Params}

	mailClient := &mail.Client{Config: mail.Config{
		AppName: brand.Name,
		Host:    cfg.SMTP.Host, Port: cfg.SMTP.Port,
		Username: cfg.SMTP.Username, Password: cfg.SMTP.Password, From: cfg.SMTP.From,
		HeloDomain:  cfg.SMTP.HeloDomain,
		ImplicitTLS: cfg.SMTP.ImplicitTLS, Timeout: cfg.SMTP.Timeout.Std(),
		InsecureSkipVerify: cfg.SMTP.InsecureSkipVerify,
		AllowPlaintext:     !cfg.SMTP.RequireTLS,
	}}
	if reg != nil {
		mailClient.OnSend = func(purpose string, err error) { reg.SMTPSendTotal.Inc(purpose, resultLabel(err == nil)) }
		reportPool(pool, reg)
	}

	g, gctx := errgroup.WithContext(ctx)

	if cfg.LDAP.ListenAddr != "" || cfg.LDAP.SecureListenAddr != "" {
		ldapHandler := &ldapserver.Handler{
			Config: ldapserver.Config{
				BaseDN:             cfg.LDAP.BaseDN,
				AllowAnonymousBind: cfg.LDAP.AllowAnonymousBind,
				RequireTLS:         cfg.LDAP.RequireTLS,
				SambaReadersGroup:  cfg.LDAP.SambaReadersGroup,
				SambaDomainSID:     cfg.LDAP.SambaDomainSID,
				SambaDomainName:    cfg.LDAP.SambaDomainName,
			},
			Snapshot:      holder.Get,
			Authenticator: authenticator,
			Credentials:   &store.CredentialStore{Pool: pool},
			SambaGroups:   &store.SambaGroupStore{Pool: pool},
			Logger:        logger,
			OnBind: func(username string, success bool, sourceIP, reason string) {
				// Given an email address, still record it with the account's
				// other events.
				username, _ = holder.Get().ResolveIdentifier(username)
				eventType := "ldap_bind_failure"
				if success {
					eventType = "ldap_bind_success"
				}
				if reg != nil {
					reg.LDAPBindsTotal.Inc(resultLabel(success))
					reg.LoginAttemptsTotal.Inc("ldap", resultLabel(success))
				}
				auditCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := auditStore.Write(auditCtx, store.AuditEvent{
					Username: username, EventType: eventType, SourceIP: net.ParseIP(sourceIP), Detail: reason,
				}); err != nil {
					logger.Error("audit write failed", "component", "ldapserver", "event_type", eventType, "error", err)
				}
			},
			OnSearch: func(sourceIP string) {
				if reg != nil {
					reg.LDAPSearchesTotal.Inc()
				}
			},
		}
		// The plaintext and secure LDAP listeners get separate *Server
		// values (sharing the same Handler) because they need different
		// TLSConfig behavior: the plaintext listener's TLSConfig is what it
		// offers to a StartTLS request mid-connection, while the secure
		// listener is already TLS-terminated at accept time (via
		// listenLDAP below) and must never additionally offer StartTLS.
		if cfg.LDAP.ListenAddr != "" {
			// Resolved the same way as any other secure listener's
			// cert/key (listener-specific override, then the shared
			// top-level pair, then a self-signed dev fallback) so
			// StartTLS "just works" on the plaintext port with no extra
			// configuration -- it's opt-in per connection, so plaintext
			// clients that never send StartTLS are entirely unaffected.
			startTLSConfig, err := buildTLSConfig(gctx, "ldap_starttls", cfg.TLS, cfg.LDAP.TLS, logger, reg)
			if err != nil {
				return fmt.Errorf("ldap StartTLS: %w", err)
			}
			ln, err := listenLDAP(cfg.LDAP.ListenAddr, nil)
			if err != nil {
				return fmt.Errorf("listening on ldap addr: %w", err)
			}
			plaintextSrv := &ldapserver.Server{Handler: ldapHandler, TLSConfig: startTLSConfig}
			addr := cfg.LDAP.ListenAddr
			g.Go(func() error {
				logger.Info("ldap listener started", "component", "ldapserver", "addr", addr, "tls", false, "starttls", true)
				return plaintextSrv.Serve(gctx, ln)
			})
		}
		if cfg.LDAP.SecureListenAddr != "" {
			tlsCfg, err := buildTLSConfig(gctx, "ldaps", cfg.TLS, cfg.LDAP.TLS, logger, reg)
			if err != nil {
				return fmt.Errorf("ldap TLS: %w", err)
			}
			ln, err := listenLDAP(cfg.LDAP.SecureListenAddr, tlsCfg)
			if err != nil {
				return fmt.Errorf("listening on ldap secure addr: %w", err)
			}
			secureSrv := &ldapserver.Server{Handler: ldapHandler}
			addr := cfg.LDAP.SecureListenAddr
			g.Go(func() error {
				logger.Info("ldap listener started", "component", "ldapserver", "addr", addr, "tls", true)
				return secureSrv.Serve(gctx, ln)
			})
		}
	}

	// Closed over by the maintenance job below.
	var oidcKeys *oidcserver.KeyStore

	if cfg.OIDC.ListenAddr != "" || cfg.OIDC.SecureListenAddr != "" {
		sessions := &web.SessionManager{
			Sessions:       sessionStore,
			Snapshot:       holder.Get,
			TrustedProxies: trustedProxies,
			Logger:         logger,
		}
		oidcKeys, err = oidcserver.NewKeyStore(gctx, pool, cfg.OIDC.SigningAlg, cfg.OIDC.KeyRotationInterval.Std(), cfg.OIDC.KeyOverlap.Std())
		if err != nil {
			return fmt.Errorf("initializing OIDC signing keys: %w", err)
		}
		accounts := &store.AccountStore{Pool: pool}
		signIn := &web.SignIn{
			UI:             ui,
			Snapshot:       holder.Get,
			Sessions:       sessions,
			TrustedProxies: trustedProxies,
			Audit:          auditStore,
			Logger:         logger,
			Policy:         mfaPolicy,
			Challenges:     &store.EmailChallengeStore{Pool: pool},
			Accounts:       accounts,
			Limiter:        mfaLimiter,
			Mail:           mailClient,
			TOTP:           totpStore,
		}
		webHandlers := &web.Handlers{
			UI:                  ui,
			SignIn:              signIn,
			Authenticator:       authenticator,
			Sessions:            sessions,
			TrustedProxies:      trustedProxies,
			Snapshot:            holder.Get,
			AdminGroup:          cfg.AdminUI.AdminGroup,
			ConfigEditorEnabled: cfg.AdminUI.ConfigEditor.Enabled,
			OnLoginResult:       loginResult(reg, "oidc"),
			Logger:              logger,
		}
		provider := oidcserver.NewProvider(cfg, oidcKeys, &store.OIDCCodeStore{Pool: pool}, sessionStore, &store.RevokedTokenStore{Pool: pool}, holder.Get, sessions.CurrentUserWithAuthTime, webHandlers, logger, oidcTokenRateLimiter, trustedProxies)

		webMux := webHandlers.NewMux()
		brand.RegisterRoutes(webMux)
		resetHandlers := &web.ResetHandlers{
			SignIn:   signIn,
			UI:       ui,
			Tokens:   &store.ResetTokenStore{Pool: pool},
			Accounts: accounts,
			Snapshot: holder.Get,
			Mail:     mailClient,
			Hasher:   hasher,
			BaseURL:  cfg.OIDC.Issuer,
			Policy: auth.PasswordPolicy{
				MinLength:   cfg.PasswordPolicy.MinLength,
				MinStrength: cfg.PasswordPolicy.MinStrength,
			},
			Logger:      logger,
			RateLimiter: resetRateLimiter,
		}
		adminGroup := ""
		if cfg.AdminUI.Enabled {
			adminGroup = cfg.AdminUI.AdminGroup
		}
		resetHandlers.RegisterRoutes(webMux, trustedProxies, sessions.CurrentUser, adminGroup)

		(&web.MFAHandlers{SignIn: signIn, Settings: mfaSettings, Issuer: cfg.TOTP.Issuer}).RegisterRoutes(webMux)
		if totpStore != nil {
			(&web.TOTPHandlers{SignIn: signIn, Issuer: cfg.TOTP.Issuer}).RegisterRoutes(webMux)
		}

		if cfg.WebAuthn.Enabled {
			if cfg.WebAuthn.RPID == "" || len(cfg.WebAuthn.RPOrigins) == 0 {
				logger.Warn("webauthn enabled but RP ID/origins could not be determined (set "+config.EnvOIDCIssuer+" or "+config.EnvWebAuthnRPID+"/"+config.EnvWebAuthnRPOrigins+"); passkeys disabled", "component", "webauthn")
			} else if wa, err := webauthn.New(&webauthn.Config{
				RPID:          cfg.WebAuthn.RPID,
				RPDisplayName: cfg.WebAuthn.RPDisplayName,
				RPOrigins:     cfg.WebAuthn.RPOrigins,
			}); err != nil {
				logger.Warn("webauthn configuration invalid, passkeys disabled", "component", "webauthn", "error", err)
			} else {
				webauthnCredentials := &store.WebAuthnCredentialStore{Pool: pool}
				passkeyHandlers := &web.PasskeyHandlers{
					WebAuthn:       wa,
					Credentials:    webauthnCredentials,
					Ceremonies:     &store.WebAuthnCeremonyStore{Pool: pool},
					Snapshot:       holder.Get,
					SignIn:         signIn,
					Sessions:       sessions,
					TrustedProxies: trustedProxies,
					OnLoginResult:  loginResult(reg, "passkey"),
					Logger:         logger,
				}
				passkeyHandlers.RegisterRoutes(webMux)
				webHandlers.Passkeys = webauthnCredentials
				logger.Info("webauthn passkeys enabled", "component", "webauthn", "rp_id", cfg.WebAuthn.RPID)
			}
		}

		if cfg.AdminUI.Enabled {
			adminHandlers := &admin.Handlers{
				UI:                  ui,
				Snapshot:            holder.Get,
				CurrentUser:         sessions.CurrentUser,
				AdminGroup:          cfg.AdminUI.AdminGroup,
				Mail:                mailClient,
				IdentityPath:        cfg.Identity.IdentityPath,
				ConfigEditorEnabled: cfg.AdminUI.ConfigEditor.Enabled,
				TrustedProxies:      trustedProxies,
				OnSMTPTest: func(success bool) {
					if reg != nil {
						reg.SMTPTestTotal.Inc(resultLabel(success))
					}
				},
				Sessions:  sessions,
				Passwords: resetHandlers,
				AuditLog:  auditStore,
				Blocks:    &auth.Blocks{Lockouts: lockouts},
				Audit:     signIn.RecordAudit,
				Logger:    logger,
			}
			adminMux := adminHandlers.NewMux()
			webMux.Handle("/admin", adminMux)
			webMux.Handle("/admin/", adminMux)
		}

		mux := http.NewServeMux()
		mux.Handle("/", webMux)
		oidcMux := provider.NewMux()
		mux.Handle("/.well-known/", oidcMux)
		mux.Handle("/authorize", oidcMux)
		mux.Handle("/token", oidcMux)
		mux.Handle("/userinfo", oidcMux)
		mux.Handle("/revoke", oidcMux)
		mux.Handle("/introspect", oidcMux)
		mux.Handle("/endsession", oidcMux)
		mux.HandleFunc("/healthz", healthzHandler)
		mux.HandleFunc("/readyz", readyzHandler(pool, logger))
		handler := secureHeaders(mux)

		if cfg.OIDC.ListenAddr != "" {
			httpSrv := newHTTPServer(cfg.OIDC.ListenAddr, handler, nil, cfg.SMTP.Timeout.Std())
			addr := cfg.OIDC.ListenAddr
			g.Go(func() error {
				logger.Info("oidc/web listener started", "component", "oidcserver", "addr", addr, "tls", false)
				return serveHTTPUntilDone(gctx, httpSrv, logger)
			})
		}
		if cfg.OIDC.SecureListenAddr != "" {
			tlsCfg, err := buildTLSConfig(gctx, "https", cfg.TLS, cfg.OIDC.TLS, logger, reg)
			if err != nil {
				return fmt.Errorf("oidc TLS: %w", err)
			}
			httpSrv := newHTTPServer(cfg.OIDC.SecureListenAddr, handler, tlsCfg, cfg.SMTP.Timeout.Std())
			addr := cfg.OIDC.SecureListenAddr
			g.Go(func() error {
				logger.Info("oidc/web listener started", "component", "oidcserver", "addr", addr, "tls", true)
				return serveHTTPUntilDone(gctx, httpSrv, logger)
			})
		}
	}

	if cfg.Verify.SecureListenAddr != "" {
		tlsCfg, err := buildTLSConfig(gctx, "verify", cfg.TLS, cfg.Verify.TLS, logger, reg)
		if err != nil {
			return fmt.Errorf("verify API TLS: %w", err)
		}
		mux := http.NewServeMux()
		(&verifyapi.Handler{
			Authenticator: authenticator,
			Snapshot:      holder.Get,
			CallerGroup:   cfg.Verify.CallerGroup,
			Audit:         auditStore,
			Logger:        logger,
		}).RegisterRoutes(mux)
		httpSrv := newHTTPServer(cfg.Verify.SecureListenAddr, mux, tlsCfg, 0)
		addr := cfg.Verify.SecureListenAddr
		g.Go(func() error {
			logger.Info("verify API listener started", "component", "verifyapi", "addr", addr, "tls", true)
			return serveHTTPUntilDone(gctx, httpSrv, logger)
		})
	}

	if cfg.Metrics.ListenAddr != "" && reg != nil {
		mux := http.NewServeMux()
		mux.Handle("/metrics", reg.Handler())
		metricsSrv := newHTTPServer(cfg.Metrics.ListenAddr, mux, nil, 0)
		g.Go(func() error {
			logger.Info("metrics listener started", "component", "metrics", "addr", cfg.Metrics.ListenAddr)
			return serveHTTPUntilDone(gctx, metricsSrv, logger)
		})

		g.Go(func() error { return reportActiveSessions(gctx, sessionStore, reg) })
	}

	g.Go(func() error { return maintain(gctx, cfg, pool, oidcKeys, logger) })

	return g.Wait()
}

// maintain runs on every replica: it deletes expired rows, and checks whether
// the shared signing key is due for rotation (safe to call concurrently -- see
// store.OIDCKeyStore.RotateIfDue), refreshing this replica's local key cache
// either way so a rotation performed by another replica is picked up promptly.
// keys is nil without an OIDC listener.
func maintain(ctx context.Context, cfg *config.ServerConfig, pool *pgxpool.Pool, keys *oidcserver.KeyStore, logger *slog.Logger) error {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		if err := store.DeleteExpired(ctx, pool, cfg.AuditRetention.Std(), cfg.AuditMaxPerUser); err != nil && ctx.Err() == nil {
			logger.Error("cleaning up expired data failed", "component", "store", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if keys == nil {
			continue
		}
		if rotated, err := keys.RotateIfDue(ctx, cfg.OIDC.SigningAlg, cfg.OIDC.KeyRotationInterval.Std(), cfg.OIDC.KeyOverlap.Std()); err != nil {
			logger.Error("oidc signing key rotation failed", "component", "oidcserver", "error", err)
		} else if rotated {
			logger.Info("oidc signing key rotated", "component", "oidcserver")
		}
	}
}

func reportActiveSessions(ctx context.Context, sessions *store.SessionStore, reg *metrics.Registry) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if n, err := sessions.CountActive(ctx); err == nil {
			reg.ActiveSessions.Set(float64(n))
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func reportPool(pool *pgxpool.Pool, reg *metrics.Registry) {
	reg.OnCollect(func() {
		s := pool.Stat()
		reg.DBPoolConnections.Set(float64(s.AcquiredConns()), "in_use")
		reg.DBPoolConnections.Set(float64(s.IdleConns()), "idle")
		reg.DBPoolConnections.Set(float64(s.MaxConns()), "max")
		reg.DBPoolAcquireSeconds.Set(s.AcquireCount(), s.AcquireDuration())
	})
}

func resultLabel(success bool) string {
	if success {
		return "success"
	}
	return "failure"
}

// loginResult returns what records the outcome of a login in the metrics.
func loginResult(reg *metrics.Registry, protocol string) func(success bool, d time.Duration) {
	return func(success bool, d time.Duration) {
		if reg != nil {
			reg.LoginAttemptsTotal.Inc(protocol, resultLabel(success))
			reg.LoginDurationSeconds.Observe(d, protocol)
		}
	}
}
