package store

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditEvent is one row written to login_audit.
type AuditEvent struct {
	Username  string
	EventType string
	SourceIP  net.IP
	UserAgent string
	Detail    string

	// Set when reading.
	ID         int64
	OccurredAt time.Time
}

// AuditStore writes to the login_audit table.
type AuditStore struct {
	Pool *pgxpool.Pool
	// SkipLogins tells whose successful logins aren't recorded, nil meaning
	// nobody's.
	SkipLogins func(username string) bool
}

// loginEvents are the event types of a successful login.
var loginEvents = []string{"oidc_login_success", "passkey_login_success", "ldap_bind_success", "verify_success"}

// Write inserts an audit event. Failures are logged by the caller but never
// block the auth path (audit is best-effort observability, not a control).
func (s *AuditStore) Write(ctx context.Context, e AuditEvent) error {
	if s.SkipLogins != nil && (slices.Contains(loginEvents, e.EventType) || e.EventType == "oidc_login_mfa_sent") && s.SkipLogins(e.Username) {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO login_audit (username, event_type, source_ip, user_agent, detail)
		VALUES ($1, $2, $3, $4, $5)`,
		nullIfEmpty(e.Username), e.EventType, ipOrNil(e.SourceIP), e.UserAgent, e.Detail)
	return err
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// LastLogins returns when each of the users last logged in, by any means
// including an LDAP bind. Those with no login on record are left out.
func (s *AuditStore) LastLogins(ctx context.Context, usernames []string) (map[string]time.Time, error) {
	// One index lookup per user, as the table can hold years of LDAP binds.
	rows, err := s.Pool.Query(ctx, `
		SELECT u, l.occurred_at FROM unnest($1::text[]) AS u
		CROSS JOIN LATERAL (
			SELECT occurred_at FROM login_audit
			WHERE username = u AND event_type = ANY($2)
			ORDER BY occurred_at DESC LIMIT 1
		) l`, usernames, loginEvents)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var username string
	var at time.Time
	_, err = pgx.ForEachRow(rows, []any{&username, &at}, func() error {
		out[username] = at
		return nil
	})
	return out, err
}

// List returns up to limit events of username, most recent first. A non-zero
// before is the ID of the event to continue after.
func (s *AuditStore) List(ctx context.Context, username string, before int64, limit int) ([]AuditEvent, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, username, event_type, COALESCE(host(source_ip), ''), COALESCE(user_agent, ''), COALESCE(detail, ''), occurred_at
		FROM login_audit
		WHERE username = $1 AND ($2 = 0 OR (occurred_at, id) < (SELECT occurred_at, id FROM login_audit WHERE id = $2))
		ORDER BY occurred_at DESC, id DESC LIMIT $3`, username, before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditEvent, error) {
		var e AuditEvent
		var ip string
		err := row.Scan(&e.ID, &e.Username, &e.EventType, &ip, &e.UserAgent, &e.Detail, &e.OccurredAt)
		e.SourceIP = net.ParseIP(ip)
		return e, err
	})
}

// RecentIPs returns the addresses username appeared from in the last day.
func (s *AuditStore) RecentIPs(ctx context.Context, username string) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT host(source_ip) FROM login_audit
		WHERE username = $1 AND source_ip IS NOT NULL AND occurred_at > now() - interval '1 day'`, username)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
