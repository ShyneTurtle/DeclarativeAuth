package main

import (
	"context"
	"flag"
	"os"
	"os/signal"
	"syscall"
	"time"

	"declarativeauth/internal/auth"
	"declarativeauth/internal/buildinfo"
	"declarativeauth/internal/config"
	"declarativeauth/internal/logging"
	"declarativeauth/internal/metrics"
	"declarativeauth/internal/server"
	"declarativeauth/internal/store"
)

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.LoadServerConfigFromEnv()
	if err != nil {
		return err
	}

	auth.SetMaxPasswordChecks(cfg.PasswordPolicy.MaxChecks)

	logger := logging.New(cfg.Logging.Level, cfg.Logging.Format)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := store.Open(ctx, cfg.Database.DSN, cfg.Database.MaxConns, cfg.Database.ConnectTimeout.Std())
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := store.Migrate(ctx, cfg.Database.DSN); err != nil {
		return err
	}
	logger.Info("migrations applied", "component", "store")

	metricsRegistry := metrics.New()

	holder := &config.SnapshotHolder{}
	watcher := &config.Watcher{
		IdentityPath: cfg.Identity.IdentityPath,
		Debounce:     cfg.Identity.ReloadDebounce.Std(),
		Holder:       holder,
		Logger:       logger,
	}
	accounts := &server.AccountSync{Accounts: &store.AccountStore{Pool: pool}, Logger: logger}
	watcher.BeforeApply = accounts.Apply
	watcher.SetMetrics(config.WatcherMetrics{
		ReloadSuccess: func() { metricsRegistry.ConfigReloadTotal.Inc("success") },
		ReloadFailure: func() { metricsRegistry.ConfigReloadTotal.Inc("failure") },
		ChangeCount: func(kind string, n int) {
			metricsRegistry.ConfigReloadChanges.Add(float64(n), kind)
		},
		Duration: func(d time.Duration) { metricsRegistry.ConfigReloadDuration.Observe(d) },
	})
	if err := watcher.LoadInitial(); err != nil {
		return err
	}

	stopWatch := make(chan struct{})
	go func() {
		if err := watcher.Run(stopWatch); err != nil {
			logger.Error("config watcher stopped", "component", "config", "error", err)
		}
	}()

	go accounts.Run(ctx, holder.Get)

	snap := holder.Get()
	logger.Info("declarativeauth ready",
		"component", "server",
		"version", buildinfo.Version,
		"users", len(snap.Users),
		"groups", len(snap.Groups),
		"ldap_addr", cfg.LDAP.ListenAddr,
		"ldap_secure_addr", cfg.LDAP.SecureListenAddr,
		"oidc_addr", cfg.OIDC.ListenAddr,
		"oidc_secure_addr", cfg.OIDC.SecureListenAddr,
		"metrics_addr", cfg.Metrics.ListenAddr,
	)

	if err := server.Run(ctx, cfg, holder, pool, logger, metricsRegistry); err != nil {
		close(stopWatch)
		return err
	}
	close(stopWatch)
	logger.Info("shutdown complete", "component", "server")
	return nil
}
