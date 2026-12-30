// Package auth ties identity and store together: password hashing,
// credential verification, persisted brute-force backoff, and trusted-proxy
// aware client IP resolution, shared identically by LDAP bind and OIDC/web
// login.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are OWASP-minimum-recommended.
type Argon2Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgon2Params is ~20-50ms per hash on typical hardware, comfortably
// inside the <1s login SLO.
var DefaultArgon2Params = Argon2Params{
	Memory:      19 * 1024,
	Iterations:  2,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

// hashSlots bounds how many passwords are hashed at once: each one needs
// Argon2Params.Memory (19 MiB) for its duration, so a burst of logins could
// otherwise exhaust the container's memory. One per CPU core at most: with fewer
// cores than that, they slow each other down to well below what one alone does.
var hashSlots = make(chan struct{}, 1)

// SetMaxPasswordChecks changes how many passwords can be hashed at once. It
// must be called before the first one is.
func SetMaxPasswordChecks(n int) { hashSlots = make(chan struct{}, n) }

// hashSlotWait is how long a login waits for its turn.
const hashSlotWait = 10 * time.Second

// ErrBusy is returned when too many other logins are being checked.
var ErrBusy = errors.New("too many simultaneous password checks")

// acquireHashSlot waits for a slot; release must be called once done.
func acquireHashSlot(ctx context.Context) (release func(), err error) {
	timer := time.NewTimer(hashSlotWait)
	defer timer.Stop()
	select {
	case hashSlots <- struct{}{}:
		return func() { <-hashSlots }, nil
	case <-timer.C:
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ErrBusy
	}
}

// Hasher hashes and verifies passwords using Argon2id.
type Hasher struct {
	Params Argon2Params

	dummyOnce sync.Once
	dummyHash string
}

// Dummy returns a fixed argon2id hash, generated once and cached, for
// Authenticate to run Verify against when there's no real credential to
// check (unknown username, disabled account, no credential row) -- so that
// path costs the same ~20-50ms as a known-username-wrong-password one,
// instead of returning almost immediately. Skipping Argon2id entirely for
// "user doesn't exist" is a textbook enumeration-via-timing gap; this
// closes it without ever hashing or storing anything derived from a real
// password.
func (h *Hasher) Dummy() string {
	h.dummyOnce.Do(func() {
		hash, err := h.hash("dummy-password-for-constant-cost-comparison")
		if err == nil {
			h.dummyHash = hash
		}
	})
	return h.dummyHash
}

// Hash returns a PHC-formatted argon2id hash string.
func (h *Hasher) Hash(password string) (string, error) {
	release, err := acquireHashSlot(context.Background())
	if err != nil {
		return "", err
	}
	defer release()
	return h.hash(password)
}

func (h *Hasher) hash(password string) (string, error) {
	salt := make([]byte, h.Params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, h.Params.Iterations, h.Params.Memory, h.Params.Parallelism, h.Params.KeyLength)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, h.Params.Memory, h.Params.Iterations, h.Params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// Verify checks password against an encoded hash using a constant-time
// comparison, resistant to timing side-channels.
func (h *Hasher) Verify(password, encoded string) (bool, error) {
	release, err := acquireHashSlot(context.Background())
	if err != nil {
		return false, err
	}
	defer release()
	return h.verify(password, encoded)
}

// verify is Verify for a caller that already holds a hash slot.
func (h *Hasher) verify(password, encoded string) (bool, error) {
	params, salt, key, err := decodeHash(encoded)
	if err != nil {
		return false, err
	}
	candidate := argon2.IDKey([]byte(password), salt, params.Iterations, params.Memory, params.Parallelism, uint32(len(key)))
	return subtle.ConstantTimeCompare(candidate, key) == 1, nil
}

// ValidHashFormat reports whether encoded is a well-formed PHC argon2id
// hash string (the same format Hash produces) -- checked structurally,
// without verifying any password against it. Used to fail loudly at
// config-load time on a malformed declaratively-supplied hash (see
// config.UserSpec.PasswordHash/PasswordHashFile), rather than only
// discovering it's broken the first time someone tries to log in.
func ValidHashFormat(encoded string) bool {
	_, _, _, err := decodeHash(encoded)
	return err == nil
}

func decodeHash(encoded string) (Argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Argon2Params{}, nil, nil, fmt.Errorf("invalid encoded hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return Argon2Params{}, nil, nil, err
	}
	var p Argon2Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Iterations, &p.Parallelism); err != nil {
		return Argon2Params{}, nil, nil, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	// argon2.IDKey panics on, or silently accepts, parameters that make no
	// sense; the upper bounds stop a typo from taking the server down.
	switch {
	case version != argon2.Version:
		err = fmt.Errorf("unsupported argon2 version %d", version)
	case p.Iterations < 1 || p.Iterations > 100:
		err = fmt.Errorf("iterations (t) must be between 1 and 100")
	case p.Parallelism < 1:
		err = fmt.Errorf("parallelism (p) must be at least 1")
	case p.Memory < 8*uint32(p.Parallelism) || p.Memory > 256*1024:
		err = fmt.Errorf("memory (m) must be between 8 KiB per thread and 256 MiB")
	case len(salt) < 8:
		err = fmt.Errorf("salt is shorter than 8 bytes")
	case len(key) < 16 || len(key) > 128:
		err = fmt.Errorf("hash must be between 16 and 128 bytes long")
	}
	if err != nil {
		return Argon2Params{}, nil, nil, err
	}
	return p, salt, key, nil
}
