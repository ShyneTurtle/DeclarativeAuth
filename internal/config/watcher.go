package config

import (
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"declarativeauth/internal/identity"
)

// ReloadResult is passed to the watcher's OnReload callback after each
// successful reload.
type ReloadResult struct {
	Diff SnapshotDiff
}

// Watcher hot-reloads the identity Snapshot into Holder whenever a file under
// IdentityPath changes, debounced and validated.
type Watcher struct {
	IdentityPath string
	Debounce     time.Duration
	Holder       *SnapshotHolder
	Logger       *slog.Logger
	OnReload     func(ReloadResult)
	// BeforeApply is called with every snapshot, the initial one included,
	// just before it takes effect.
	BeforeApply func(*identity.Snapshot)

	metrics WatcherMetrics
}

// WatcherMetrics is an optional set of callbacks the watcher invokes on
// reload outcomes, so internal/metrics can wire up Prometheus counters
// without config depending on the metrics package.
type WatcherMetrics struct {
	ReloadSuccess func()
	ReloadFailure func()
	ChangeCount   func(kind string, n int)
	Duration      func(time.Duration)
}

// SetMetrics wires optional Prometheus counters into the watcher.
func (w *Watcher) SetMetrics(m WatcherMetrics) {
	w.metrics = m
}

// LoadInitial performs the first, non-hot-reload load. Failure here is fatal
// to the caller (no last-good snapshot to fall back to).
func (w *Watcher) LoadInitial() error {
	snap, err := LoadIdentity(w.IdentityPath)
	if err != nil {
		return err
	}
	w.apply(snap)
	if w.Logger != nil {
		w.Logger.Info("identity config loaded",
			"component", "config",
			"users", len(snap.Users),
			"groups", len(snap.Groups),
			"oidc_clients", len(snap.OIDCClients),
		)
	}
	w.warnIfNoUsers(snap)
	w.warnCustomAttributeConflicts(snap)
	return nil
}

// warnIfNoUsers logs a warning when a snapshot declares zero users -- not a
// load error (a fresh/bootstrapping deployment legitimately has none yet),
// but nobody can log in until at least one exists, so it's worth flagging
// loudly rather than only discovering it via failed logins.
func (w *Watcher) warnIfNoUsers(snap *identity.Snapshot) {
	if w.Logger != nil && len(snap.Users) == 0 {
		w.Logger.Warn("identity config declares zero users -- no one can log in until at least one is declared",
			"component", "config")
	}
}

// warnCustomAttributeConflicts logs each custom-attribute conflict recorded
// on a successfully loaded snapshot (see identity.ResolveCustomAttributes).
// Not a load error: the affected attribute is simply dropped for the
// affected user, and the rest of the snapshot -- including that user's
// ability to authenticate -- is unaffected, but it's a real config mistake
// worth surfacing loudly rather than only discovering it via a missing
// attribute someone expected to be there.
func (w *Watcher) warnCustomAttributeConflicts(snap *identity.Snapshot) {
	if w.Logger == nil {
		return
	}
	for _, msg := range snap.CustomAttributeConflicts {
		w.Logger.Warn("custom attribute conflict: "+msg, "component", "config")
	}
}

func (w *Watcher) apply(snap *identity.Snapshot) {
	if w.BeforeApply != nil {
		w.BeforeApply(snap)
	}
	w.Holder.Set(snap)
}

// Run watches for changes and hot-reloads until stop is closed; blocks,
// intended to run in its own goroutine.
//
// It polls: comparing the size and modification time of a handful of files
// costs next to nothing, and unlike filesystem notifications it doesn't care
// how the files got replaced -- edited in place, renamed over, behind a
// symlink that now points elsewhere (Kubernetes ConfigMaps), in a directory
// that was itself replaced, or on a network or Docker Desktop mount that
// doesn't deliver notifications at all.
func (w *Watcher) Run(stop <-chan struct{}) error {
	ticker := time.NewTicker(min(max(w.Debounce, 50*time.Millisecond), time.Second))
	defer ticker.Stop()

	// Empty, so that a change made since LoadInitial is noticed: reloading an
	// unchanged configuration does nothing.
	seen, loaded := "", ""
	changedAt := time.Now()
	for {
		select {
		case <-stop:
			return nil
		case <-ticker.C:
			if state := w.state(); state != seen {
				seen, changedAt = state, time.Now()
			}
			// Wait for the files to settle, so as not to read a half-written
			// one, or half of a change spanning several.
			if seen != loaded && time.Since(changedAt) >= w.Debounce {
				loaded = seen
				w.reload()
			}
		}
	}
}

// state is a fingerprint of everything LoadIdentity reads.
func (w *Watcher) state() string {
	files, err := identityFiles(w.IdentityPath)
	if err != nil {
		return "error: " + err.Error()
	}
	if snap := w.Holder.Get(); snap != nil {
		files = append(files, snap.PasswordHashFiles...) // may be elsewhere
	}
	var b strings.Builder
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			fmt.Fprintf(&b, "%s: %v\n", f, err)
			continue
		}
		fmt.Fprintf(&b, "%s: %d %d\n", f, info.Size(), info.ModTime().UnixNano())
	}
	return b.String()
}

func (w *Watcher) reload() {
	start := time.Now()
	if w.metrics.Duration != nil {
		defer func() { w.metrics.Duration(time.Since(start)) }()
	}
	old := w.Holder.Get()
	snap, err := LoadIdentity(w.IdentityPath)
	if err != nil {
		if w.Logger != nil {
			w.Logger.Error("config reload rejected, keeping last-good snapshot",
				"component", "config", "error", err)
		}
		if w.metrics.ReloadFailure != nil {
			w.metrics.ReloadFailure()
		}
		return
	}
	if old != nil && snap.SourceHash == old.SourceHash {
		return
	}
	diff := DiffSnapshots(old, snap)
	w.apply(snap)

	if w.metrics.ReloadSuccess != nil {
		w.metrics.ReloadSuccess()
	}
	if w.metrics.ChangeCount != nil {
		for kind, n := range diff.counts() {
			if n > 0 {
				w.metrics.ChangeCount(kind, n)
			}
		}
	}
	if w.Logger != nil {
		w.Logger.Info("identity config reloaded",
			"component", "config",
			"users_added", diff.UsersAdded,
			"users_removed", diff.UsersRemoved,
			"users_modified", diff.UsersModified,
			"groups_added", diff.GroupsAdded,
			"groups_removed", diff.GroupsRemoved,
			"groups_modified", diff.GroupsModified,
			"oidc_clients_added", diff.OIDCClientsAdded,
			"oidc_clients_removed", diff.OIDCClientsRemoved,
			"oidc_clients_modified", diff.OIDCClientsModified,
		)
	}
	w.warnIfNoUsers(snap)
	w.warnCustomAttributeConflicts(snap)
	if w.OnReload != nil {
		w.OnReload(ReloadResult{Diff: diff})
	}
}

func (d SnapshotDiff) counts() map[string]int {
	return map[string]int{
		"user_added":           len(d.UsersAdded),
		"user_removed":         len(d.UsersRemoved),
		"user_modified":        len(d.UsersModified),
		"group_added":          len(d.GroupsAdded),
		"group_removed":        len(d.GroupsRemoved),
		"group_modified":       len(d.GroupsModified),
		"oidc_client_added":    len(d.OIDCClientsAdded),
		"oidc_client_removed":  len(d.OIDCClientsRemoved),
		"oidc_client_modified": len(d.OIDCClientsModified),
	}
}
