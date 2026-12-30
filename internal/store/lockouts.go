package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// LockoutStore provides persisted brute-force backoff state, shared across
// LDAP bind and OIDC/web login and across replicas.
type LockoutStore struct {
	Pool *pgxpool.Pool
}

// LockoutParams are the configurable backoff parameters.
type LockoutParams struct {
	Threshold   int
	BackoffBase time.Duration
	BackoffMax  time.Duration
	Window      time.Duration
}

// IsLocked reports whether key is currently locked out.
func (s *LockoutStore) IsLocked(ctx context.Context, key string) (bool, error) {
	var lockedUntil *time.Time
	err := s.Pool.QueryRow(ctx,
		`SELECT locked_until FROM login_lockouts WHERE lockout_key = $1`, key).Scan(&lockedUntil)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return lockedUntil != nil && lockedUntil.After(time.Now()), nil
}

// RecordFailure increments the failure counter for key and computes a new
// locked_until using exponential backoff with a cap, resetting the counter
// first if the last failure fell outside the configured window. It reports
// whether key is locked out as a result.
func (s *LockoutStore) RecordFailure(ctx context.Context, key string, p LockoutParams) (locked bool, err error) {
	_, locked, err = s.count(ctx, key, p, false)
	return locked, err
}

// Reserve counts an attempt before it is made, and reports whether it may
// proceed. Unlike IsLocked followed by RecordFailure, any number of parallel
// requests get no more attempts than the same requests sent one by one.
// Call Reset once an attempt succeeds.
func (s *LockoutStore) Reserve(ctx context.Context, key string, p LockoutParams) (bool, error) {
	allowed, _, err := s.count(ctx, key, p, true)
	return allowed, err
}

func (s *LockoutStore) count(ctx context.Context, key string, p LockoutParams, refuseLocked bool) (allowed, locked bool, err error) {
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		// Create the row first, so there is always one to lock: otherwise
		// two simultaneous first failures would count as one.
		if _, err := tx.Exec(ctx, `
			INSERT INTO login_lockouts (lockout_key, failure_count) VALUES ($1, 0)
			ON CONFLICT (lockout_key) DO NOTHING`, key); err != nil {
			return err
		}
		var count int
		var lastFailure time.Time
		var lockedUntil *time.Time
		if err := tx.QueryRow(ctx,
			`SELECT failure_count, last_failure_at, locked_until FROM login_lockouts WHERE lockout_key = $1 FOR UPDATE`,
			key).Scan(&count, &lastFailure, &lockedUntil); err != nil {
			return err
		}
		now := time.Now()
		if refuseLocked && lockedUntil != nil && lockedUntil.After(now) {
			return nil
		}
		allowed = true
		if now.Sub(lastFailure) > p.Window {
			count = 0
		}
		count++
		lockedUntil = nil
		var backoff time.Duration
		if backoff, locked = ComputeBackoff(count, p); locked {
			lu := now.Add(backoff)
			lockedUntil = &lu
		}
		_, err := tx.Exec(ctx, `
			UPDATE login_lockouts SET failure_count = $2, last_failure_at = $3, locked_until = $4
			WHERE lockout_key = $1`, key, count, now, lockedUntil)
		return err
	})
	return allowed && err == nil, locked, err
}

// Reset clears the lockout counter for key, called on successful auth.
func (s *LockoutStore) Reset(ctx context.Context, key string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM login_lockouts WHERE lockout_key = $1`, key)
	return err
}

// Locked returns which of keys are currently locked out, and until when.
func (s *LockoutStore) Locked(ctx context.Context, keys []string) (map[string]time.Time, error) {
	rows, err := s.Pool.Query(ctx, `SELECT lockout_key, locked_until FROM login_lockouts WHERE lockout_key = ANY($1) AND locked_until > now()`, keys)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var key string
	var until time.Time
	_, err = pgx.ForEachRow(rows, []any{&key, &until}, func() error {
		out[key] = until
		return nil
	})
	return out, err
}

// ResetAll clears the counters of all of keys.
func (s *LockoutStore) ResetAll(ctx context.Context, keys []string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM login_lockouts WHERE lockout_key = ANY($1)`, keys)
	return err
}

// ComputeBackoff is the pure exponential-backoff-with-cap function: given the
// current failure count and configured params, returns the lockout duration
// and whether a lockout should be applied at all. Exported and dependency-free
// so it can be unit-tested without Postgres.
//
// Threshold <= 0 means the lockout is disabled outright (never locks,
// regardless of count) -- not "lock on the very first failure", which is
// what a naive count <= p.Threshold check would do at Threshold == 0. This
// is the config-disabled default; see DECLARATIVEAUTH_RATE_LIMIT_THRESHOLD.
func ComputeBackoff(count int, p LockoutParams) (time.Duration, bool) {
	if p.Threshold <= 0 {
		return 0, false
	}
	if count <= p.Threshold {
		return 0, false
	}
	backoff := p.BackoffBase
	for i := p.Threshold + 1; i < count && backoff < p.BackoffMax; i++ {
		backoff *= 2
	}
	if backoff > p.BackoffMax || backoff <= 0 {
		backoff = p.BackoffMax
	}
	return backoff, true
}
