package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Keys of the Postgres advisory locks that serialize work between replicas.
const (
	lockMigrations int64 = 0x6461_0001
	lockAccounts   int64 = 0x6461_0002
	lockOIDCKeys   int64 = 0x6461_0003
)

// DeleteExpired removes rows that no longer have any effect from every table
// that would otherwise grow forever. auditRetention <= 0 keeps the audit
// history indefinitely.
func DeleteExpired(ctx context.Context, pool *pgxpool.Pool, auditRetention time.Duration) error {
	var errs []error
	for _, q := range []string{
		`DELETE FROM oidc_authorization_codes WHERE expires_at < now()`,
		`DELETE FROM oidc_revoked_tokens WHERE expires_at < now()`,
		`DELETE FROM sessions WHERE expires_at < now() OR revoked_at < now() - interval '1 day'`,
		`DELETE FROM password_reset_tokens WHERE expires_at < now()`,
		`DELETE FROM mfa_email_challenges WHERE expires_at < now()`,
		`DELETE FROM webauthn_ceremonies WHERE expires_at < now()`,
		// Well past any window or lockout that can be configured sensibly.
		`DELETE FROM login_lockouts WHERE last_failure_at < now() - interval '30 days' AND (locked_until IS NULL OR locked_until < now())`,
		// Tokens signed with a key outlive it by hours. A bit longer, it still
		// recognises the expired ID token an application logs out with.
		`DELETE FROM oidc_signing_keys WHERE NOT is_current AND retire_at < now() - interval '90 days'`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			errs = append(errs, err)
		}
	}
	if auditRetention > 0 {
		if _, err := pool.Exec(ctx, `DELETE FROM login_audit WHERE occurred_at < $1`, time.Now().Add(-auditRetention)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
