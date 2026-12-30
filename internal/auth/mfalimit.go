package auth

import (
	"context"
	"errors"
	"time"

	"declarativeauth/internal/store"
)

// MFALimiter bounds the guessing of second-factor codes, the emails sent with
// them and password reset emails, per user and across every attempt. Unlike the
// login lockout it is always on, as it can't be used to lock somebody out by
// merely knowing their username: only a caller with their password gets as far
// as a code, and refusing one more reset email leaves the last one's link valid.
type MFALimiter struct {
	Lockouts *store.LockoutStore
}

const (
	mfaCodeKey   = "mfa-code:"
	mfaMailKey   = "mfa-mail:"
	resetMailKey = "reset-mail:"
)

var (
	mfaCodeParams = store.LockoutParams{Threshold: 10, BackoffBase: time.Minute, BackoffMax: time.Hour, Window: 24 * time.Hour}
	// Five emails, then none for an hour. Refused requests don't prolong it.
	resetMailParams = store.LockoutParams{Threshold: 4, BackoffBase: time.Hour, BackoffMax: time.Hour, Window: time.Hour}
	mfaMailParams   = store.LockoutParams{Threshold: 5, BackoffBase: time.Minute, BackoffMax: time.Hour, Window: time.Hour}
)

// ReserveCode counts an attempt at a code and reports whether it may be
// checked. It must be called before the check, so that parallel guesses are
// all counted.
func (l *MFALimiter) ReserveCode(ctx context.Context, username string) (bool, error) {
	if l == nil {
		return true, nil
	}
	return l.Lockouts.Reserve(ctx, mfaCodeKey+username, mfaCodeParams)
}

// ReserveMail counts an emailed code and reports whether it may be sent.
func (l *MFALimiter) ReserveMail(ctx context.Context, username string) (bool, error) {
	if l == nil {
		return true, nil
	}
	return l.Lockouts.Reserve(ctx, mfaMailKey+username, mfaMailParams)
}

// ReserveResetMail counts a password reset email and reports whether it may be
// sent.
func (l *MFALimiter) ReserveResetMail(ctx context.Context, username string) (bool, error) {
	if l == nil {
		return true, nil
	}
	return l.Lockouts.Reserve(ctx, resetMailKey+username, resetMailParams)
}

// Reset clears the counters of codes and their emails, once a code was right. A correct password alone
// must never do that.
func (l *MFALimiter) Reset(ctx context.Context, username string) error {
	if l == nil {
		return nil
	}
	return errors.Join(
		l.Lockouts.Reset(ctx, mfaCodeKey+username),
		l.Lockouts.Reset(ctx, mfaMailKey+username),
	)
}
