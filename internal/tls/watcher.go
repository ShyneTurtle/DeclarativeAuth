package tls

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"
)

// watchInterval is how soon a renewed certificate is picked up. They are
// renewed weeks before they expire.
const watchInterval = 10 * time.Second

// Watch reloads the certificate when its files change, until ctx is done. It
// polls for the same reasons as the identity files' watcher, see
// internal/config/watcher.go.
func (s *Source) Watch(ctx context.Context, certFile, keyFile string, logger *slog.Logger) {
	s.watch(ctx, certFile, keyFile, logger, watchInterval)
}

func (s *Source) watch(ctx context.Context, certFile, keyFile string, logger *slog.Logger, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	loaded, rejected := fileState(certFile, keyFile), ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		state := fileState(certFile, keyFile)
		if state == loaded {
			continue
		}
		// Tried again at every tick until it works: one of the two files may
		// not have been replaced yet.
		if err := s.Reload(certFile, keyFile); err != nil {
			if state != rejected && logger != nil {
				logger.Error("tls cert reload rejected, keeping last-good cert", "component", "tls", "error", err)
			}
			rejected = state
			continue
		}
		loaded, rejected = state, ""
		if logger != nil {
			logger.Info("tls cert reloaded", "component", "tls", "expires", s.Expiry())
		}
	}
}

// fileState changes whenever one of the files does. os.Stat follows symlinks,
// which is how cert-manager and Kubernetes swap them.
func fileState(files ...string) string {
	state := ""
	for _, f := range files {
		if info, err := os.Stat(f); err != nil {
			state += "missing;"
		} else {
			state += fmt.Sprintf("%d %d;", info.Size(), info.ModTime().UnixNano())
		}
	}
	return state
}
