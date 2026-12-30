package server

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// maxRequestBody fits any form or JSON sent to this server but the config
	// editor's, which holds a whole identity file.
	maxRequestBody    = 1 << 20
	maxConfigFileBody = 8 << 20
)

// newHTTPServer applies what every HTTP listener needs: a client can't hold a
// connection open, or fill the memory, by sending slowly or without end.
func newHTTPServer(addr string, handler http.Handler, tlsConfig *tls.Config, slowest time.Duration) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           limitBody(handler),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Some pages wait for an email to be sent, which has its own timeout.
		WriteTimeout:   30*time.Second + slowest,
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxRequestBody)
		if strings.HasPrefix(r.URL.Path, "/admin/config/") {
			limit = maxConfigFileBody
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// secureHeaders keeps other sites from framing the pages, to trick someone
// into clicking on them, and from learning their addresses, which for a
// password reset contain a secret.
func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func healthzHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func readyzHandler(pool *pgxpool.Pool, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			// Anyone can ask: the details, such as the database's address,
			// are for the logs.
			logger.Warn("not ready: database unreachable", "component", "server", "error", err)
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
}

func serveHTTPUntilDone(ctx context.Context, srv *http.Server, logger *slog.Logger) error {
	// Listening right away makes a port already in use an error of startup.
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() {
		if srv.TLSConfig != nil {
			errCh <- srv.ServeTLS(ln, "", "") // certs come from srv.TLSConfig.GetCertificate
		} else {
			errCh <- srv.Serve(ln)
		}
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "component", "server", "addr", srv.Addr, "error", err)
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
