package store

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SambaGroupStore assigns and persists the RID each declarative group needs
// to be rendered as a sambaGroupMapping entry -- see samba_group_rids in
// migrations. Declarative groups themselves are config, not a Postgres row;
// this table only tracks the one piece of state (the RID) that has to stay
// stable across reloads/restarts once a Windows client has resolved it into
// an ACL.
type SambaGroupStore struct {
	Pool *pgxpool.Pool
}

// EnsureRIDs returns the current RID for every name in groupNames, assigning
// a fresh one from samba_rid_seq (the same sequence store.CredentialStore
// uses for users, so a user and a group can never collide on one SID) to
// any name seen for the first time. The insert only considers names without a
// row: nextval() is spent even on a row ON CONFLICT then skips, which would
// otherwise use up a RID per group on every search.
func (s *SambaGroupStore) EnsureRIDs(ctx context.Context, groupNames []string) (map[string]int64, error) {
	out, err := s.rids(ctx, groupNames)
	if err != nil || len(out) == len(groupNames) {
		return out, err
	}
	if _, err := s.Pool.Exec(ctx, `
		INSERT INTO samba_group_rids (group_name, samba_rid)
		SELECT n, nextval('samba_rid_seq') FROM (
			SELECT DISTINCT n FROM unnest($1::text[]) AS n
			WHERE NOT EXISTS (SELECT 1 FROM samba_group_rids g WHERE g.group_name = n)
		) missing
		ON CONFLICT (group_name) DO NOTHING`, groupNames); err != nil {
		return nil, err
	}
	// A second query, as the first statement's own snapshot wouldn't include
	// the rows it inserts.
	return s.rids(ctx, groupNames)
}

func (s *SambaGroupStore) rids(ctx context.Context, groupNames []string) (map[string]int64, error) {
	rows, err := s.Pool.Query(ctx, `SELECT group_name, samba_rid FROM samba_group_rids WHERE group_name = ANY($1)`, groupNames)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]int64, len(groupNames))
	for rows.Next() {
		var name string
		var rid int64
		if err := rows.Scan(&name, &rid); err != nil {
			return nil, err
		}
		out[name] = rid
	}
	return out, rows.Err()
}
