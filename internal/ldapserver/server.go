package ldapserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"declarativeauth/internal/auth"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Handler ties the LDAP server to the shared auth/identity core.
type Handler struct {
	Config        Config
	Snapshot      func() *identity.Snapshot
	Authenticator *auth.Authenticator
	Logger        *slog.Logger

	// Credentials, when Config.SambaReadersGroup is set, is consulted by a
	// privileged search to populate sambaNTPassword/sambaSID. Unused (may
	// be nil) otherwise.
	Credentials *store.CredentialStore

	// SambaGroups, when Config.SambaReadersGroup is set, is consulted by a
	// privileged search to assign/persist each declarative group's RID and
	// populate sambaGroupMapping. Unused (may be nil) otherwise -- a nil
	// SambaGroups with SambaReadersGroup set still serves sambaSamAccount
	// user data, just without group SIDs (see sambaGroupAttrsFor).
	SambaGroups *store.SambaGroupStore

	OnBind   func(username string, success bool, sourceIP string, reason string)
	OnSearch func(sourceIP string)
}

const (
	// maxConnections caps what one listener serves at a time: each connection
	// costs memory before its client has proven anything.
	maxConnections = 256

	// An application may keep connections open between searches. One that
	// never logged in has no reason to linger.
	idleTimeout        = 15 * time.Minute
	idleTimeoutUnbound = time.Minute
	// messageTimeout is how long the rest of a message may take to arrive
	// after its first byte.
	messageTimeout = 15 * time.Second
	writeTimeout   = 30 * time.Second
	// drainTimeout is how long Serve waits for requests in progress when
	// shutting down.
	drainTimeout = 5 * time.Second
)

// Server accepts LDAP connections and dispatches Bind/Search requests.
type Server struct {
	Handler *Handler
	// TLSConfig, when non-nil, is the certificate source offered to a
	// StartTLS request on this Server's connections. Leave nil either for a
	// listener that already terminates TLS at accept time (offering
	// StartTLS on top of TLS is nonsensical -- handleExtended rejects it
	// regardless) or to disable StartTLS entirely on a plaintext listener.
	TLSConfig *tls.Config
}

// Serve accepts connections on ln until ctx is cancelled, then gives requests
// in progress a moment to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()

	var active sync.WaitGroup
	defer func() {
		done := make(chan struct{})
		go func() { active.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(drainTimeout):
		}
	}()

	slots := make(chan struct{}, maxConnections)
	delay := time.Duration(0)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Running out of file descriptors, or a client gone before it was
			// accepted: neither is a reason to stop serving everyone else.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.log(slog.LevelWarn, "ldap accept failed, retrying", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		select {
		case slots <- struct{}{}:
		default:
			s.log(slog.LevelWarn, "too many ldap connections, refusing one", "limit", maxConnections)
			conn.Close()
			continue
		}
		active.Add(1)
		go func() {
			defer func() { <-slots; active.Done() }()
			s.handleConn(ctx, conn)
		}()
	}
}

func (s *Server) log(level slog.Level, msg string, args ...any) {
	if s.Handler.Logger != nil {
		s.Handler.Logger.Log(context.Background(), level, msg, append([]any{"component", "ldapserver"}, args...)...)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// A closure, not a bound method value: conn is reassigned in place on a
	// successful StartTLS upgrade, and this must close whichever conn is
	// current when handleConn returns, not the original plaintext one.
	defer func() {
		// A bug that one request sets off must cost that client its
		// connection, not everyone the whole server.
		if p := recover(); p != nil {
			s.log(slog.LevelError, "ldap request panicked", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
		conn.Close()
	}()
	remoteIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())

	// On shutdown, wake up a connection that waits for its next request; one
	// that is being answered finishes first.
	raw := conn
	stop := context.AfterFunc(ctx, func() { _ = raw.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	bindUsername := "" // authenticated identity for this connection, if any

	for {
		idle := idleTimeout
		if bindUsername == "" && !s.Handler.Config.AllowAnonymousBind {
			idle = idleTimeoutUnbound
		}
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		if ctx.Err() != nil {
			return
		}
		packet, err := readMessage(conn, func() { _ = conn.SetReadDeadline(time.Now().Add(messageTimeout)) })
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.log(slog.LevelDebug, "ldap connection read error", "error", err)
			}
			return
		}
		if len(packet.Children) < 2 {
			return
		}
		messageID, ok := packet.Children[0].Value.(int64)
		if !ok {
			return
		}
		op := packet.Children[1]
		if op.ClassType != ber.ClassApplication {
			return
		}
		var controls []requestControl
		if len(packet.Children) > 2 {
			controls = parseControls(packet.Children[2])
		}
		_, isTLS := conn.(*tls.Conn)
		w := timedWriter{conn}

		if tag, answered := responseTag(op.Tag); answered && hasUnknownCritical(controls) {
			// RFC 4511 §4.1.11: the client asked not to go ahead without it.
			if op.Tag == ldap.ApplicationBindRequest {
				bindUsername = ""
			}
			writeResult(w, messageID, tag, ldap.LDAPResultUnavailableCriticalExtension, "", "unsupported critical control")
			continue
		}

		switch op.Tag {
		case ldap.ApplicationBindRequest:
			// RFC 4511 §4.2.1: whatever its outcome, a Bind replaces the
			// previous one. After a failed attempt the client is anonymous.
			bindUsername = s.Handler.handleBind(w, isTLS, remoteIP, messageID, op)
		case ldap.ApplicationUnbindRequest:
			return
		case ldap.ApplicationSearchRequest:
			startTLSAvailable := s.TLSConfig != nil && !isTLS
			s.Handler.handleSearch(w, isTLS, remoteIP, bindUsername, messageID, op, controls, startTLSAvailable)
		case ldap.ApplicationExtendedRequest:
			upgraded, ok := s.Handler.handleExtended(conn, s.TLSConfig, messageID, op)
			if !ok {
				return // handshake failed after a success response already went out; connection is unusable
			}
			if upgraded != nil {
				conn = upgraded
				// RFC 4511 §4.14.1: discard any authentication state
				// established before the channel was encrypted.
				bindUsername = ""
			}
		case ldap.ApplicationAbandonRequest:
			// RFC 4511 §4.11: no response is ever sent for Abandon.
		case ldap.ApplicationAddRequest, ldap.ApplicationModifyRequest, ldap.ApplicationDelRequest,
			ldap.ApplicationModifyDNRequest, ldap.ApplicationCompareRequest:
			// Identity is read-only via LDAP -- a clean per-operation
			// rejection, not a dropped connection: a client issuing e.g. a
			// Compare is making a legitimate request this server simply
			// doesn't implement, not committing a protocol violation.
			tag, _ := responseTag(op.Tag)
			writeResult(w, messageID, tag, ldap.LDAPResultUnwillingToPerform, "", "identity is read-only via LDAP")
		default:
			writeExtendedResult(w, messageID, ldap.LDAPResultProtocolError, "unrecognized operation")
			return
		}
	}
}

// responseTag maps a request's application tag to that of its response, and
// reports whether it gets one at all.
func responseTag(requestTag ber.Tag) (tag ber.Tag, answered bool) {
	switch requestTag {
	case ldap.ApplicationBindRequest:
		return ldap.ApplicationBindResponse, true
	case ldap.ApplicationSearchRequest:
		return ldap.ApplicationSearchResultDone, true
	case ldap.ApplicationAddRequest:
		return ldap.ApplicationAddResponse, true
	case ldap.ApplicationModifyRequest:
		return ldap.ApplicationModifyResponse, true
	case ldap.ApplicationDelRequest:
		return ldap.ApplicationDelResponse, true
	case ldap.ApplicationModifyDNRequest:
		return ldap.ApplicationModifyDNResponse, true
	case ldap.ApplicationCompareRequest:
		return ldap.ApplicationCompareResponse, true
	case ldap.ApplicationExtendedRequest:
		return ldap.ApplicationExtendedResponse, true
	default:
		return 0, false
	}
}
