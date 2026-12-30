package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"declarativeauth/internal/identity"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RemovedAccountRetention is how long the stored data of a user removed from
// the declarative configuration is kept, so that an accidental removal can be
// undone without everyone having to set a new password.
const RemovedAccountRetention = 30 * 24 * time.Hour

// AccountStore covers the operations that span every table holding data about
// one user.
type AccountStore struct {
	Pool *pgxpool.Pool
}

// ChangePassword sets a new password and invalidates everything the old one
// (or anyone who knew it) gave access to: sessions, refresh tokens, pending
// sign-ins, and unused reset links. viaEmail records that the change was
// authorized by a link sent to the user's mailbox (see RequiresAppCode).
func (s *AccountStore) ChangePassword(ctx context.Context, username, passwordHash, ntHash string, viaEmail bool) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if err := upsertCredential(ctx, tx, username, passwordHash, ntHash, viaEmail); err != nil {
			return err
		}
		return execAll(ctx, tx, username,
			`UPDATE sessions SET revoked_at = now() WHERE username = $1 AND revoked_at IS NULL`,
			`DELETE FROM oidc_authorization_codes WHERE username = $1 AND used_at IS NULL`,
			`UPDATE password_reset_tokens SET used_at = now() WHERE username = $1 AND used_at IS NULL`,
			`DELETE FROM mfa_email_challenges WHERE username = $1`,
		)
	})
}

// RequiresAppCode reports whether username's emailed codes must be refused
// because their password was itself last set through an emailed link. Only
// meaningful for a user with an authenticator app.
func (s *AccountStore) RequiresAppCode(ctx context.Context, username string) (bool, error) {
	var setByEmail bool
	err := s.Pool.QueryRow(ctx, `SELECT set_by_email FROM credentials WHERE username = $1`, username).Scan(&setByEmail)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return setByEmail, err
}

// AppCodeUsed records that username proved possession of their authenticator
// app, which lifts RequiresAppCode.
func (s *AccountStore) AppCodeUsed(ctx context.Context, username string) error {
	_, err := s.Pool.Exec(ctx, `UPDATE credentials SET set_by_email = false WHERE username = $1 AND set_by_email`, username)
	return err
}

// ResetMFA lets a user who lost their authenticator app log in again, by
// removing it: an administrator vouches for them. It reports whether they had
// one. MFA itself isn't turned off, so logging in asks for an emailed code,
// then for setting up a new app if their account requires one.
func (s *AccountStore) ResetMFA(ctx context.Context, username string) (removed bool, err error) {
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM user_totp WHERE username = $1`, username)
		if err != nil {
			return err
		}
		removed = tag.RowsAffected() > 0
		return execAll(ctx, tx, username,
			`UPDATE credentials SET set_by_email = false WHERE username = $1`,
			`DELETE FROM mfa_email_challenges WHERE username = $1`,
		)
	})
	return removed, err
}

// ReconcileResult lists what Reconcile did, for logging.
type ReconcileResult struct {
	Removed []string // newly gone from the configuration: signed out, data kept for now
	Purged  []string // stored data deleted
}

// Reconcile brings the stored accounts in line with the declared ones:
//
//   - a user no longer declared, or disabled, is signed out everywhere;
//   - a declared username last seen as someone else (it had been removed, and
//     came back with a different name or email) starts from scratch;
//   - data of a user removed for longer than RemovedAccountRetention is deleted.
//
// It must run before a new configuration takes effect. A username that is
// renamed or whose email changes without having been removed keeps its data:
// that is an ordinary edit.
func (s *AccountStore) Reconcile(ctx context.Context, users map[string]identity.User) (ReconcileResult, error) {
	var res ReconcileResult
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		// Replicas reload at about the same time.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockAccounts); err != nil {
			return err
		}

		type known struct {
			fingerprint string
			removedAt   *time.Time
		}
		existing := map[string]known{}
		rows, err := tx.Query(ctx, `
			SELECT username, fingerprint, removed_at FROM known_accounts
			UNION ALL
			-- Users with stored data from before this table existed.
			SELECT DISTINCT u.username, '', NULL::timestamptz FROM (
				SELECT username FROM credentials
				UNION SELECT username FROM user_totp
				UNION SELECT username FROM webauthn_credentials
				UNION SELECT username FROM user_mfa_settings
			) u WHERE NOT EXISTS (SELECT 1 FROM known_accounts k WHERE k.username = u.username)`)
		if err != nil {
			return err
		}
		var name string
		var k known
		if _, err := pgx.ForEachRow(rows, []any{&name, &k.fingerprint, &k.removedAt}, func() error {
			existing[name] = k
			return nil
		}); err != nil {
			return err
		}

		save := func(username, fingerprint string, removed bool) error {
			_, err := tx.Exec(ctx, `
				INSERT INTO known_accounts (username, fingerprint, removed_at)
				VALUES ($1, $2, CASE WHEN $3 THEN now() END)
				ON CONFLICT (username) DO UPDATE SET fingerprint = $2, removed_at = CASE WHEN $3 THEN now() END`,
				username, fingerprint, removed)
			return err
		}

		for username, k := range existing {
			if _, declared := users[username]; declared {
				continue
			}
			switch {
			case k.removedAt == nil:
				if err := save(username, k.fingerprint, true); err != nil {
					return err
				}
				res.Removed = append(res.Removed, username)
			case time.Since(*k.removedAt) > RemovedAccountRetention:
				if err := purgeAccount(ctx, tx, username); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `DELETE FROM known_accounts WHERE username = $1`, username); err != nil {
					return err
				}
				res.Purged = append(res.Purged, username)
			}
		}

		active := make([]string, 0, len(users))
		for username, u := range users {
			if u.Enabled {
				active = append(active, username)
			}
			fp := accountFingerprint(u)
			k, seen := existing[username]
			if seen && k.removedAt != nil && k.fingerprint != fp {
				if err := purgeAccount(ctx, tx, username); err != nil {
					return err
				}
				res.Purged = append(res.Purged, username)
			}
			if !seen || k.removedAt != nil || k.fingerprint != fp {
				if err := save(username, fp, false); err != nil {
					return err
				}
			}
		}

		_, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL AND NOT (username = ANY($1))`, active)
		return err
	})
	return res, err
}

// accountFingerprint identifies the person behind a username well enough to
// tell "the same user came back" from "the name was given to someone else".
func accountFingerprint(u identity.User) string {
	return fmt.Sprintf("%q %q %q", strings.ToLower(u.Email), u.FirstName, u.Name)
}

func purgeAccount(ctx context.Context, tx pgx.Tx, username string) error {
	return execAll(ctx, tx, username,
		`DELETE FROM sessions WHERE username = $1`,
		`DELETE FROM oidc_authorization_codes WHERE username = $1`,
		`DELETE FROM credentials WHERE username = $1`,
		`DELETE FROM samba_user_rids WHERE username = $1`,
		`DELETE FROM password_reset_tokens WHERE username = $1`,
		`DELETE FROM webauthn_credentials WHERE username = $1`,
		`DELETE FROM user_totp WHERE username = $1`,
		`DELETE FROM user_mfa_settings WHERE username = $1`,
		`DELETE FROM mfa_email_challenges WHERE username = $1`,
	)
}

func execAll(ctx context.Context, tx pgx.Tx, username string, statements ...string) error {
	for _, q := range statements {
		if _, err := tx.Exec(ctx, q, username); err != nil {
			return err
		}
	}
	return nil
}
