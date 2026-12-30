// Package store is the Postgres access layer: the system of record for
// everything the declarative YAML cannot express (credentials, sessions,
// reset tokens, audit history, lockouts, and future MFA secrets).
package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Open creates a pgxpool connection pool with the given DSN and max
// connections, each given connectTimeout to be established, verifying connectivity with a bounded retry to ride out
// CloudNativePG failover during pod startup.
func Open(ctx context.Context, dsn string, maxConns int32, connectTimeout time.Duration) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parsing DSN: %w", err)
	}
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}

	if connectTimeout <= 0 {
		connectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.ConnectTimeout = connectTimeout
	cfg.BeforeConnect = reloadCertificates(dsn)

	var pool *pgxpool.Pool
	var lastErr error
	backoff := 200 * time.Millisecond
	for attempt := 0; attempt < 5; attempt++ {
		pool, lastErr = pgxpool.NewWithConfig(ctx, cfg)
		if lastErr == nil {
			pingCtx, cancel := context.WithTimeout(ctx, connectTimeout)
			lastErr = pool.Ping(pingCtx)
			cancel()
			if lastErr == nil {
				return pool, nil
			}
			pool.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 2*time.Second {
			backoff *= 2
		}
	}
	return nil, fmt.Errorf("connecting to postgres after retries: %w", lastErr)
}

// reloadCertificates has every new connection use the certificate files named in
// dsn (sslrootcert, sslcert, sslkey) as they are now. They are otherwise only
// read once, while CloudNativePG for one replaces its CA every three months.
func reloadCertificates(dsn string) func(context.Context, *pgx.ConnConfig) error {
	return func(_ context.Context, conn *pgx.ConnConfig) error {
		// On error, a file being replaced for instance, the ones read at
		// startup may still do.
		if cfg, err := pgxpool.ParseConfig(dsn); err == nil {
			conn.TLSConfig, conn.Fallbacks = cfg.ConnConfig.TLSConfig, cfg.ConnConfig.Fallbacks
		}
		return nil
	}
}
