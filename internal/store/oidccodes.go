package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// OIDCAuthCode is a short-lived authorization code minted at /authorize and
// redeemed exactly once at /token.
type OIDCAuthCode struct {
	Code                string
	ClientID            string
	Username            string
	RedirectURI         string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	ExpiresAt           time.Time
	// AuthTime is when the user authenticated, see Session.AuthTime.
	AuthTime time.Time
}

// ErrCodeReplayed is returned by Redeem for a code that was already used. What
// the first use obtained has then been revoked: one of the two parties holding
// the code must have stolen it (RFC 6749 section 4.1.2).
var ErrCodeReplayed = errors.New("authorization code replayed")

// OIDCCodeStore provides CRUD access to oidc_authorization_codes. DB-backed
// (rather than the in-memory map an earlier version used) so a code minted
// by one replica can be redeemed by another behind a load balancer.
type OIDCCodeStore struct {
	Pool *pgxpool.Pool
}

// Insert stores a new authorization code.
func (s *OIDCCodeStore) Insert(ctx context.Context, ac OIDCAuthCode) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO oidc_authorization_codes
			(code, client_id, username, redirect_uri, scope, nonce, code_challenge, code_challenge_method, expires_at, auth_time)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		ac.Code, ac.ClientID, ac.Username, ac.RedirectURI, ac.Scope, ac.Nonce, ac.CodeChallenge, ac.CodeChallengeMethod, ac.ExpiresAt, timeOrNil(ac.AuthTime))
	return err
}

// Redeem validates and consumes a code (single-use, unexpired), inside a
// transaction with row locking to prevent double-redemption races across
// replicas. Returns ErrNotFound for a missing/expired/already-used code,
// deliberately not distinguished, to avoid leaking state.
//
// issue names what the caller is about to issue in exchange. It is recorded
// along with the redemption, for ErrCodeReplayed.
func (s *OIDCCodeStore) Redeem(ctx context.Context, code string, issue Issued) (*OIDCAuthCode, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var ac OIDCAuthCode
	var usedAt, authTime *time.Time
	var sessionID *uuid.UUID
	var accessJTI string
	err = tx.QueryRow(ctx, `
		SELECT client_id, username, redirect_uri, scope, nonce, code_challenge, code_challenge_method, expires_at, used_at, auth_time, session_id, access_jti
		FROM oidc_authorization_codes WHERE code = $1 FOR UPDATE`, code).Scan(
		&ac.ClientID, &ac.Username, &ac.RedirectURI, &ac.Scope, &ac.Nonce, &ac.CodeChallenge, &ac.CodeChallengeMethod, &ac.ExpiresAt, &usedAt, &authTime, &sessionID, &accessJTI)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if usedAt != nil {
		if sessionID != nil {
			if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, *sessionID); err != nil {
				return nil, err
			}
		}
		if accessJTI != "" {
			if _, err := tx.Exec(ctx, `
				INSERT INTO oidc_revoked_tokens (jti, expires_at) VALUES ($1, now() + interval '1 day')
				ON CONFLICT (jti) DO NOTHING`, accessJTI); err != nil {
				return nil, err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return nil, ErrCodeReplayed
	}
	if time.Now().After(ac.ExpiresAt) {
		return nil, ErrNotFound
	}
	if authTime != nil {
		ac.AuthTime = *authTime
	}

	if _, err := tx.Exec(ctx, `UPDATE oidc_authorization_codes SET used_at = now(), session_id = $2, access_jti = $3 WHERE code = $1`, code, issue.SessionID, issue.AccessJTI); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	ac.Code = code
	return &ac, nil
}

// Issued identifies the tokens obtained with an authorization code.
type Issued struct {
	SessionID uuid.UUID // the refresh token's session
	AccessJTI string
}
