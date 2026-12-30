package ldapserver

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// handleExtended processes an ExtendedRequest (RFC 4511 §4.12). StartTLS
// and "Who am I?" are supported; anything else gets a clean
// protocolError response, same connection kept alive -- an unrecognized
// extended operation is routine (clients probe for optional capabilities),
// not a reason to drop the session.
//
// On a successful StartTLS, returns the TLS-upgraded net.Conn for the
// caller to swap into its read loop, and true. The caller must also reset
// any pre-StartTLS bind state: RFC 4511 §4.14.1 requires discarding
// authentication established before the channel was encrypted, since it
// wasn't confidentiality- or integrity-protected.
//
// tlsConfig is nil when StartTLS isn't available at all (e.g. no cert
// material could be resolved); a connection that's already TLS (the secure
// listener) always rejects StartTLS regardless of tlsConfig, since layering
// TLS-within-TLS is nonsensical here.
func (h *Handler) handleExtended(conn net.Conn, tlsConfig *tls.Config, boundUser string, messageID int64, op *ber.Packet) (upgraded net.Conn, ok bool) {
	w := timedWriter{conn}
	if len(op.Children) < 1 {
		writeExtendedResponse(w, messageID, ldap.LDAPResultProtocolError, "malformed extended request", "")
		return nil, true
	}
	// requestName is context-tagged ([0] LDAPOID), like BindRequest's
	// password field -- not a plain universal OCTET STRING like Control's
	// fields -- so it doesn't auto-decode into .Value; read the raw bytes
	// the same way bind.go reads the bind password.
	oid := op.Children[0].Data.String()
	if oid == oidWhoAmI {
		authzID := "" // anonymous
		if _, active := h.Snapshot().ActiveUser(boundUser); active {
			authzID = "dn:" + UserDN(h.Config.BaseDN, boundUser)
		}
		p := newLDAPResultPacket(ldap.ApplicationExtendedResponse, ldap.LDAPResultSuccess, "", "")
		p.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 11, authzID, "responseValue"))
		return nil, writeMessage(w, messageID, p) == nil
	}
	if oid != oidStartTLS {
		writeExtendedResponse(w, messageID, ldap.LDAPResultProtocolError, "unsupported extended operation", "")
		return nil, true
	}
	if _, alreadyTLS := conn.(*tls.Conn); alreadyTLS {
		writeExtendedResponse(w, messageID, ldap.LDAPResultOperationsError, "TLS layer already active", oidStartTLS)
		return nil, true
	}
	if tlsConfig == nil {
		writeExtendedResponse(w, messageID, ldap.LDAPResultUnavailable, "StartTLS not available", oidStartTLS)
		return nil, true
	}
	if err := writeExtendedResponse(w, messageID, ldap.LDAPResultSuccess, "", oidStartTLS); err != nil {
		return nil, false
	}

	tlsConn := tls.Server(conn, tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if h.Logger != nil {
			h.Logger.Debug("ldap starttls handshake failed", "component", "ldapserver", "error", err)
		}
		return nil, false
	}
	return tlsConn, true
}
