package ldapserver

import (
	"io"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// handleCompare answers whether an entry has a given value (RFC 4511 §4.10).
// Apache's "Require ldap-group" is one of its users.
func (h *Handler) handleCompare(w io.Writer, isTLS bool, boundUser string, messageID int64, op *ber.Packet) {
	reply := func(code int, diagnostic string) {
		writeResult(w, messageID, ldap.ApplicationCompareResponse, code, "", diagnostic)
	}
	if len(op.Children) != 2 || len(op.Children[1].Children) != 2 {
		reply(ldap.LDAPResultProtocolError, "malformed compare request")
		return
	}
	dn, _ := op.Children[0].Value.(string)
	attr, _ := op.Children[1].Children[0].Value.(string)
	value := string(op.Children[1].Children[1].ByteValue)

	snap := h.Snapshot()
	boundUser, code, diagnostic := h.authorizeRead(snap, isTLS, boundUser)
	if code != ldap.LDAPResultSuccess {
		reply(code, diagnostic)
		return
	}
	sc, err := h.sambaContextFor(snap, boundUser)
	if err != nil {
		reply(ldap.LDAPResultOther, "internal error")
		return
	}
	entries := h.entriesFor(snap, dn, scopeBaseObject, false, sc)
	if len(entries) == 0 {
		reply(ldap.LDAPResultNoSuchObject, "")
		return
	}
	for _, a := range entries[0].attrs {
		if !strings.EqualFold(a.Name, attr) || len(a.Values) == 0 {
			continue
		}
		if anyValue(a.Values, equalityTest(attr, value)) {
			reply(ldap.LDAPResultCompareTrue, "")
		} else {
			reply(ldap.LDAPResultCompareFalse, "")
		}
		return
	}
	reply(ldap.LDAPResultNoSuchAttribute, "")
}
