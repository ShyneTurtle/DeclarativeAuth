package auth

import (
	"context"
	"errors"
	"time"

	"declarativeauth/internal/store"
)

// MFALimiter bounds the guessing of second-factor codes and the emails sent
// with them, per user and across every sign-in attempt. Unlike the login
// lockout it is always on: it can't be used to lock somebody out by merely
// knowing their username, as only a caller with their password gets this far.
type MFALimiter struct {
	Lockouts *store.LockoutStore
}

var (
	mfaCodeParams = store.LockoutParams{Threshold: 10, BackoffBase: time.Minute, BackoffMax: time.Hour, Window: 24 * time.Hour}
	mfaMailParams = store.LockoutParams{Threshold: 5, BackoffBase: time.Minute, BackoffMax: time.Hour, Window: time.Hour}
)

// ReserveCode counts an attempt at a code and reports whether it may be
// checked. It must be called before the check, so that parallel guesses are
// all counted.
func (l *MFALimiter) ReserveCode(ctx context.Context, username string) (bool, error) {
	if l == nil {
		return true, nil
	}
	return l.Lockouts.Reserve(ctx, "mfa-code:"+username, mfaCodeParams)
}

// ReserveMail counts an emailed code and reports whether it may be sent.
func (l *MFALimiter) ReserveMail(ctx context.Context, username string) (bool, error) {
	if l == nil {
		return true, nil
	}
	return l.Lockouts.Reserve(ctx, "mfa-mail:"+username, mfaMailParams)
}

// Reset clears both counters, once a code was right. A correct password alone
// must never do that.
func (l *MFALimiter) Reset(ctx context.Context, username string) error {
	if l == nil {
		return nil
	}
	return errors.Join(
		l.Lockouts.Reset(ctx, "mfa-code:"+username),
		l.Lockouts.Reset(ctx, "mfa-mail:"+username),
	)
}
