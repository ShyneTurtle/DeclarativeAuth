package server

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"
)

// AccountSync keeps the stored accounts in line with the declared users, see
// store.AccountStore.Reconcile.
type AccountSync struct {
	Accounts *store.AccountStore
	Logger   *slog.Logger

	mu     sync.Mutex
	synced time.Time // zero while the last attempt failed
}

// Apply brings the database in line with snap, before it takes effect (see
// config.Watcher.BeforeApply). Should the database be unreachable, the new
// configuration is still applied, and Run catches up.
func (s *AccountSync) Apply(snap *identity.Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.synced = time.Time{}
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(time.Second)
		}
		if s.reconcile(context.Background(), snap) {
			return
		}
	}
}

// Run retries after a failure, and otherwise deletes from time to time the
// data of users who have been gone long enough, until ctx is done.
func (s *AccountSync) Run(ctx context.Context, snapshot func() *identity.Snapshot) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			if time.Since(s.synced) > 6*time.Hour {
				s.reconcile(ctx, snapshot())
			}
			s.mu.Unlock()
		}
	}
}

func (s *AccountSync) reconcile(ctx context.Context, snap *identity.Snapshot) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.Accounts.Reconcile(ctx, snap.Users)
	if err != nil {
		s.Logger.Error("could not update stored accounts, will retry", "component", "store", "error", err)
		return false
	}
	s.synced = time.Now()
	if len(res.Removed) > 0 {
		s.Logger.Info("users no longer declared were signed out, their stored data will be deleted later",
			"component", "store", "users", res.Removed, "after", store.RemovedAccountRetention.String())
	}
	if len(res.Purged) > 0 {
		s.Logger.Info("stored data of removed users deleted", "component", "store", "users", res.Purged)
	}
	return true
}
