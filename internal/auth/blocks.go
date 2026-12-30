package auth

import (
	"context"
	"slices"
	"strings"
	"time"

	"declarativeauth/internal/store"
)

// Blocks shows and lifts, for an administrator, every limit that can keep a
// user from logging in: too many wrong passwords, codes or emails.
type Blocks struct {
	Lockouts *store.LockoutStore
}

// Block is one limit currently in effect.
type Block struct {
	Kind  string // "login", "ip", "reset", "code" or "code_mail"
	IP    string // the blocked address, for Kind "ip"
	Until time.Time
}

// keys maps the counters that concern username, or anyone at ips, to what
// they block.
func (b *Blocks) keys(username string, ips []string) map[string]Block {
	login, reset := &RateLimiter{}, &RateLimiter{KeyPrefix: ResetKeyPrefix}
	keys := map[string]Block{
		login.userKey(username): {Kind: "login"},
		reset.userKey(username): {Kind: "reset"},
		resetMailKey + username: {Kind: "reset"},
		mfaCodeKey + username:   {Kind: "code"},
		mfaMailKey + username:   {Kind: "code_mail"},
	}
	for _, ip := range ips {
		keys[login.ipKey(ip)] = Block{Kind: "ip", IP: ip}
		keys[reset.ipKey(ip)] = Block{Kind: "reset"}
	}
	return keys
}

// Active returns what is blocked right now, at most once per kind and address.
func (b *Blocks) Active(ctx context.Context, username string, ips []string) ([]Block, error) {
	keys := b.keys(username, ips)
	locked, err := b.Lockouts.Locked(ctx, keyNames(keys))
	if err != nil {
		return nil, err
	}
	var out []Block
	for key, until := range locked {
		block := keys[key]
		block.Until = until
		out = append(out, block)
	}
	slices.SortFunc(out, func(x, y Block) int {
		if c := strings.Compare(x.Kind+x.IP, y.Kind+y.IP); c != 0 {
			return c
		}
		return y.Until.Compare(x.Until)
	})
	return slices.CompactFunc(out, func(x, y Block) bool { return x.Kind == y.Kind && x.IP == y.IP }), nil
}

// Clear lifts all of them, and forgets the failures counted so far.
func (b *Blocks) Clear(ctx context.Context, username string, ips []string) error {
	return b.Lockouts.ResetAll(ctx, keyNames(b.keys(username, ips)))
}

func keyNames(keys map[string]Block) []string {
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	return names
}
