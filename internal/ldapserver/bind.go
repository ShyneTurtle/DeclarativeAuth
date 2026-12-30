package ldapserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"declarativeauth/internal/auth"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// bindTimeout includes the wait for other password checks in progress.
const bindTimeout = 10 * time.Second

// handleBind processes a BindRequest (simple bind only). Returns the
// authenticated username, empty for an anonymous or failed bind.
func (h *Handler) handleBind(w io.Writer, isTLS bool, sourceIP string, messageID int64, op *ber.Packet) string {
	if len(op.Children) < 3 {
		writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultProtocolError, "", "malformed bind request")
		return ""
	}
	if h.Config.RequireTLS && !isTLS {
		writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultConfidentialityRequired, "", "TLS required: use the secure listener or StartTLS")
		h.audit("", false, sourceIP, "tls_required")
		return ""
	}

	name, _ := op.Children[1].Value.(string)
	authChoice := op.Children[2]

	// Only simple bind (context-specific primitive tag 0) is supported;
	// SASL and any other mechanism is out of scope.
	if authChoice.ClassType != ber.ClassContext || authChoice.Tag != 0 {
		writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultAuthMethodNotSupported, "", "only simple bind is supported")
		return ""
	}
	password := authChoice.Data.String()

	if name == "" && password == "" {
		if h.Config.AllowAnonymousBind {
			writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultSuccess, "", "")
			return ""
		}
		writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultUnwillingToPerform, "", "anonymous bind not allowed")
		h.audit("", false, sourceIP, "anonymous_bind_rejected")
		return ""
	}

	username, ok := UsernameFromBindDN(h.Config.BaseDN, name)
	if !ok {
		writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials, "", "invalid bind DN")
		h.audit("", false, sourceIP, "invalid_bind_dn")
		return ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), bindTimeout)
	defer cancel()
	result, err := h.Authenticator.Authenticate(ctx, username, password, sourceIP)
	if err != nil {
		// Only a rejected login may say so: an application that is told
		// "invalid credentials" while the database is down reports a wrong
		// password to someone who typed the right one.
		var rejected *auth.AuthError
		level := slog.LevelError
		switch {
		case errors.As(err, &rejected):
			writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials, "", "invalid credentials")
			h.audit(username, false, sourceIP, string(rejected.Reason))
			return ""
		case errors.Is(err, auth.ErrBusy):
			writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultBusy, "", "too many logins in progress, try again")
			level = slog.LevelWarn // overloaded, not broken
		default:
			writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultUnavailable, "", "login is unavailable right now")
		}
		if h.Logger != nil {
			h.Logger.Log(ctx, level, "ldap bind could not be checked", "component", "ldapserver", "username", username, "error", err)
		}
		h.audit(username, false, sourceIP, "error")
		return ""
	}

	writeResult(w, messageID, ldap.ApplicationBindResponse, ldap.LDAPResultSuccess, "", "")
	h.audit(result.Username, true, sourceIP, "")
	return result.Username
}

func (h *Handler) audit(username string, success bool, sourceIP, reason string) {
	if h.OnBind != nil {
		h.OnBind(username, success, sourceIP, reason)
	}
}
