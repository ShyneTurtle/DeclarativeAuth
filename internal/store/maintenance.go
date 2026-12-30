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

// trimAudit keeps the last $1 audit events of each type per user. By type, so that
// a service account's logins, or someone failing to log in on purpose, can't
// push out anything else. Names that aren't a user's count as one user, as
// anyone can make up any number of them -- unless no user is known yet, which
// would make that everyone.
const trimAudit = `
	WITH entries AS NOT MATERIALIZED (
		SELECT a.id, a.event_type, COALESCE(k.username, '') AS owner
		FROM login_audit a LEFT JOIN known_accounts k USING (username)
	), too_long AS (
		SELECT owner, event_type FROM entries GROUP BY owner, event_type HAVING count(*) > $1
	)
	DELETE FROM login_audit WHERE id IN (
		SELECT id FROM (
			SELECT id, row_number() OVER (PARTITION BY owner, event_type ORDER BY id DESC) AS n
			FROM entries JOIN too_long USING (owner, event_type)
		) numbered WHERE n > $1
	) AND EXISTS (SELECT 1 FROM known_accounts)`

// DeleteExpired removes rows that no longer have any effect from every table
// that would otherwise grow forever. auditRetention <= 0 keeps the audit
// history indefinitely, and auditMaxPerUser <= 0 whatever its size.
func DeleteExpired(ctx context.Context, pool *pgxpool.Pool, auditRetention time.Duration, auditMaxPerUser int) error {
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
	if auditMaxPerUser > 0 {
		if _, err := pool.Exec(ctx, trimAudit, auditMaxPerUser); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
