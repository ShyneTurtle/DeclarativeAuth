package ldapserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"

	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

const (
	scopeBaseObject   = 0
	scopeSingleLevel  = 1
	scopeWholeSubtree = 2
)

// sambaContext bundles the state a samba-privileged search needs to render
// sambaSamAccount/sambaGroupMapping data, threaded through entriesFor and
// its helpers instead of as separate parameters -- see handleSearch, where
// it's populated once per search, not once per matched entry.
type sambaContext struct {
	privileged bool
	creds      map[string]store.SambaCredential
	groupRIDs  map[string]int64
}

// lists reports whether u is shown. Disabled users aren't: applications may
// trust whoever they find, without ever checking a password. Samba is told
// that they are disabled, and still needs them to name the owners of files.
func (sc sambaContext) lists(u identity.User) bool { return u.Enabled || sc.privileged }

// members is who group is shown to have in it.
func (sc sambaContext) members(snap *identity.Snapshot, group string) []string {
	var listed []string
	for _, name := range snap.FlattenedMembers[group] {
		if sc.lists(snap.Users[name]) {
			listed = append(listed, name)
		}
	}
	return listed
}

type entry struct {
	dn    string
	attrs []Attribute
	// forceAllAttrs bypasses the client's requested-attribute selection --
	// used for RootDSE/subschema, which are informational/capability
	// entries a client fetches by explicit attribute name anyway, and
	// which this server always returns in full rather than tracking which
	// of their attributes count as "operational" per RFC 4512.
	forceAllAttrs bool
}

// attrSelection is a SearchRequest's decoded attribute-selection list
// (RFC 4511 §4.5.1).
type attrSelection struct {
	all   bool            // "*", or the list was empty -- the default
	oper  bool            // "+" (RFC 3673) -- the operational ones
	none  bool            // "1.1" -- explicitly no attributes
	names map[string]bool // named one by one, possibly along with "*"
}

func (sel attrSelection) includes(name string) bool {
	if sel.all {
		return true
	}
	if sel.none {
		return false
	}
	return sel.names[strings.ToLower(name)]
}

// includesExplicit reports whether name was asked for by its exact name --
// unlike includes, a "*"/empty (all) selection does NOT count. Used to gate
// Attribute.Sensitive values: a wildcard dump of "every attribute" must
// never surface the Samba NT hash, only a request that names it directly
// (which is how Samba's own ldapsam backend actually asks for it).
func (sel attrSelection) includesExplicit(name string) bool {
	if sel.none {
		return false
	}
	return sel.names[strings.ToLower(name)]
}

func parseAttrSelection(p *ber.Packet) attrSelection {
	if p == nil || len(p.Children) == 0 {
		return attrSelection{all: true}
	}
	sel := attrSelection{names: make(map[string]bool, len(p.Children))}
	for _, c := range p.Children {
		name, _ := c.Value.(string)
		switch name {
		case "", "*":
			sel.all = true
		case "+":
			sel.oper = true
		case "1.1":
			sel.none = true
		default:
			sel.names[strings.ToLower(name)] = true
		}
	}
	// "1.1" only means something on its own (RFC 4511 §4.5.1.8).
	sel.none = sel.none && !sel.all && !sel.oper && len(sel.names) == 0
	return sel
}

// handleSearch processes a SearchRequest against the current snapshot,
// over user and group entries under baseDN, plus RootDSE/subschema discovery entries, requested-
// attribute selection, typesOnly, and simple paged results (RFC 2696).
func (h *Handler) handleSearch(w io.Writer, isTLS bool, sourceIP, boundUser string, messageID int64, op *ber.Packet, controls []requestControl, startTLSAvailable bool) {
	if h.OnSearch != nil {
		h.OnSearch(sourceIP)
	}
	if len(op.Children) < 8 {
		writeResult(w, messageID, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError, "", "malformed search request")
		return
	}
	baseObject, _ := op.Children[0].Value.(string)
	scope, _ := op.Children[1].Value.(int64)
	sizeLimit, _ := op.Children[3].Value.(int64)
	typesOnly, _ := op.Children[5].Value.(bool)
	filterPacket := op.Children[6]
	requested := parseAttrSelection(op.Children[7])

	// RootDSE discovery (an empty-base, base-scope search) is the very
	// first thing most LDAP client libraries do on connect, before any
	// bind -- rejecting it for lack of a prior bind would break that
	// discovery flow for no confidentiality benefit (it exposes server
	// capabilities, not identity data).
	isRootDSEProbe := baseObject == "" && int(scope) == scopeBaseObject
	snap := h.Snapshot()
	if !isRootDSEProbe {
		var code int
		var diagnostic string
		if boundUser, code, diagnostic = h.authorizeRead(snap, isTLS, boundUser); code != ldap.LDAPResultSuccess {
			writeResult(w, messageID, ldap.ApplicationSearchResultDone, code, "", diagnostic)
			return
		}
	}

	filter, err := parseFilter(filterPacket)
	if err != nil {
		code := ldap.LDAPResultProtocolError
		if errors.Is(err, errUnsupportedFilter) {
			code = ldap.LDAPResultInappropriateMatching
		}
		writeResult(w, messageID, ldap.ApplicationSearchResultDone, code, "", err.Error())
		return
	}

	sc, err := h.sambaContextFor(snap, boundUser)
	if err != nil {
		writeResult(w, messageID, ldap.ApplicationSearchResultDone, ldap.LDAPResultOther, "", "internal error")
		return
	}

	entries := h.entriesFor(snap, baseObject, int(scope), startTLSAvailable, sc)
	if len(entries) == 0 && len(h.entriesFor(snap, baseObject, scopeBaseObject, startTLSAvailable, sc)) == 0 {
		writeResult(w, messageID, ldap.ApplicationSearchResultDone, ldap.LDAPResultNoSuchObject, "", "")
		return
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].dn < entries[j].dn })

	var matched []entry
	for _, e := range entries {
		if filter.matches(e) {
			matched = append(matched, e)
		}
	}

	resultCode := ldap.LDAPResultSuccess
	limited := sizeLimit > 0 && int64(len(matched)) > sizeLimit
	if limited {
		matched = matched[:sizeLimit]
	}

	start, end := 0, len(matched)
	var respControls []*ber.Packet
	if page, ok := findPagedResults(controls); ok {
		start = min(page.offset, len(matched))
		if page.size > 0 && page.size < end-start { // not start+size: the client picks both
			end = start + page.size
		}
		remaining := len(matched) - end
		respControls = append(respControls, pagedResultsControl(remaining, end, remaining > 0))
	}
	if limited && end == len(matched) {
		resultCode = ldap.LDAPResultSizeLimitExceeded
	}

	for _, e := range matched[start:end] {
		if err := writeMessage(w, messageID, buildSearchResultEntry(e, requested, typesOnly)); err != nil {
			return // the client is gone; the next read ends the connection
		}
	}
	writeMessageWithControls(w, messageID, newLDAPResultPacket(ldap.ApplicationSearchResultDone, resultCode, "", ""), respControls)
}

// authorizeRead decides whether a connection may read the directory. It returns
// who does, empty if anonymous.
func (h *Handler) authorizeRead(snap *identity.Snapshot, isTLS bool, boundUser string) (user string, code int, diagnostic string) {
	if h.Config.RequireTLS && !isTLS {
		return "", ldap.LDAPResultConfidentialityRequired, "TLS required: use the secure listener or StartTLS"
	}
	// Checked every time, not just when binding: applications keep their
	// connections open for hours, well past the account being disabled.
	if _, active := snap.ActiveUser(boundUser); !active {
		boundUser = ""
	}
	if boundUser == "" && !h.Config.AllowAnonymousBind {
		return "", ldap.LDAPResultInsufficientAccessRights, "bind required first"
	}
	return boundUser, ldap.LDAPResultSuccess, ""
}

// sambaContextFor loads what is needed to render Samba attributes, once per
// request. Only a bind authenticated as a member of the configured
// samba-readers group -- never anonymous, never any other user -- ever sees
// sambaSamAccount/sambaGroupMapping/sambaDomain data.
func (h *Handler) sambaContextFor(snap *identity.Snapshot, boundUser string) (sambaContext, error) {
	if h.Config.SambaReadersGroup == "" || boundUser == "" || !snap.IsMemberOf(boundUser, h.Config.SambaReadersGroup) {
		return sambaContext{}, nil
	}
	sc := sambaContext{privileged: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if h.Credentials != nil {
		if sc.creds, err = h.Credentials.AllSambaCredentials(ctx); err != nil {
			err = fmt.Errorf("fetching samba credentials: %w", err)
		} else if missing := declaredOnly(snap, sc.creds); len(missing) > 0 {
			var declared map[string]store.SambaCredential
			if declared, err = h.Credentials.EnsureSambaRIDs(ctx, missing); err != nil {
				err = fmt.Errorf("assigning samba user RIDs: %w", err)
			}
			maps.Copy(sc.creds, declared)
		}
	}
	if err == nil && h.SambaGroups != nil {
		groupNames := make([]string, 0, len(snap.Groups))
		for name := range snap.Groups {
			if name != SambaWellKnownGroupName { // its RID is fixed
				groupNames = append(groupNames, name)
			}
		}
		if sc.groupRIDs, err = h.SambaGroups.EnsureRIDs(ctx, groupNames); err != nil {
			err = fmt.Errorf("assigning samba group RIDs: %w", err)
		}
	}
	if err != nil && h.Logger != nil {
		h.Logger.Error("reading samba data failed", "component", "ldapserver", "error", err)
	}
	return sc, err
}

// declaredOnly lists the users with a declared NT hash and no stored one.
func declaredOnly(snap *identity.Snapshot, creds map[string]store.SambaCredential) []string {
	var names []string
	for name, u := range snap.Users {
		if _, stored := creds[name]; u.NTHash != "" && !stored {
			names = append(names, name)
		}
	}
	return names
}

// entriesFor returns the entries in scope of baseObject, none if it doesn't
// exist.
func (h *Handler) entriesFor(snap *identity.Snapshot, baseObject string, scope int, startTLSAvailable bool, sc sambaContext) []entry {
	entries := h.plainEntriesFor(snap, baseObject, scope, startTLSAvailable, sc)
	for i := range entries {
		if !entries[i].forceAllAttrs {
			entries[i].attrs = withOperationalAttrs(h.Config.BaseDN, entries[i])
		}
	}
	return entries
}

func (h *Handler) plainEntriesFor(snap *identity.Snapshot, baseObject string, scope int, startTLSAvailable bool, sc sambaContext) []entry {
	baseDN := h.Config.BaseDN

	if baseObject == "" {
		return []entry{{dn: "", attrs: RootDSEEntry(baseDN, startTLSAvailable), forceAllAttrs: true}}
	}
	if dnEqualFold(baseObject, SubschemaDN) {
		return []entry{{dn: SubschemaDN, attrs: SubschemaEntry(), forceAllAttrs: true}}
	}
	if sc.privileged && dnEqualFold(baseObject, SambaDomainDN(baseDN, h.Config.SambaDomainName)) {
		if scope == scopeSingleLevel {
			return nil // leaf: no children
		}
		return []entry{{dn: SambaDomainDN(baseDN, h.Config.SambaDomainName), attrs: SambaDomainEntry(h.Config.SambaDomainName, h.Config.SambaDomainSID)}}
	}

	if username, ok := UsernameFromLeafDN(baseDN, baseObject); ok {
		if scope == scopeSingleLevel {
			return nil // a user entry is a leaf: no children
		}
		if u, exists := snap.Users[username]; exists && sc.lists(u) {
			samba := h.sambaAttrsFor(username, u, sc)
			return []entry{{dn: UserDN(baseDN, username), attrs: UserEntry(baseDN, u, snap.FlattenedMemberOf[username], samba, snap.ResolvedUserAttributes[username])}}
		}
		return nil
	}
	if name, ok := GroupNameFromDN(baseDN, baseObject); ok {
		if scope == scopeSingleLevel {
			return nil // a group entry is a leaf: no children
		}
		if g, exists := snap.Groups[name]; exists {
			samba := h.sambaGroupAttrsFor(name, sc)
			return []entry{{dn: GroupDN(baseDN, name), attrs: GroupEntry(baseDN, g, sc.members(snap, name), samba, snap.ResolvedGroupAttributes[name])}}
		}
		// "Domain Users" isn't a declared group -- see SambaWellKnownGroupName --
		// so it only resolves here, never via snap.Groups, and only for a
		// samba-privileged search (same gating as every other samba attribute).
		if sc.privileged && name == SambaWellKnownGroupName {
			return []entry{{dn: GroupDN(baseDN, SambaWellKnownGroupName), attrs: SambaWellKnownGroupEntry(h.Config.SambaDomainSID)}}
		}
		return nil
	}
	if dnEqualFold(baseObject, UsersOUDN(baseDN)) {
		return h.usersSubtree(snap, scope, sc)
	}
	if dnEqualFold(baseObject, GroupsOUDN(baseDN)) {
		return h.groupsSubtree(snap, scope, sc)
	}
	if dnEqualFold(baseObject, baseDN) {
		switch scope {
		case scopeBaseObject:
			return []entry{{dn: baseDN, attrs: BaseEntry(baseDN)}}
		case scopeSingleLevel:
			entries := []entry{
				{dn: UsersOUDN(baseDN), attrs: OUEntry("users")},
				{dn: GroupsOUDN(baseDN), attrs: OUEntry("groups")},
			}
			if sc.privileged {
				entries = append(entries, entry{dn: SambaDomainDN(baseDN, h.Config.SambaDomainName), attrs: SambaDomainEntry(h.Config.SambaDomainName, h.Config.SambaDomainSID)})
			}
			return entries
		case scopeWholeSubtree:
			entries := []entry{{dn: baseDN, attrs: BaseEntry(baseDN)}}
			entries = append(entries, h.usersSubtree(snap, scopeWholeSubtree, sc)...)
			entries = append(entries, h.groupsSubtree(snap, scopeWholeSubtree, sc)...)
			if sc.privileged {
				entries = append(entries, entry{dn: SambaDomainDN(baseDN, h.Config.SambaDomainName), attrs: SambaDomainEntry(h.Config.SambaDomainName, h.Config.SambaDomainSID)})
			}
			return entries
		}
	}
	return nil
}

func (h *Handler) usersSubtree(snap *identity.Snapshot, scope int, sc sambaContext) []entry {
	baseDN := h.Config.BaseDN
	var entries []entry
	if scope == scopeBaseObject || scope == scopeWholeSubtree {
		entries = append(entries, entry{dn: UsersOUDN(baseDN), attrs: OUEntry("users")})
	}
	if scope == scopeBaseObject {
		return entries
	}
	for username, u := range snap.Users {
		if !sc.lists(u) {
			continue
		}
		samba := h.sambaAttrsFor(username, u, sc)
		entries = append(entries, entry{dn: UserDN(baseDN, username), attrs: UserEntry(baseDN, u, snap.FlattenedMemberOf[username], samba, snap.ResolvedUserAttributes[username])})
	}
	return entries
}

// sambaAttrsFor builds a user's Samba attributes for a privileged search,
// or nil if the search isn't privileged or no NT hash has been computed for
// this user yet (never logged in / never had a password set since the
// samba-readers-group feature was configured -- see
// auth.Authenticator.Authenticate's lazy backfill and store.CredentialStore.Upsert)
// and none is declared.
func (h *Handler) sambaAttrsFor(username string, u identity.User, sc sambaContext) *SambaUserAttrs {
	if !sc.privileged {
		return nil
	}
	cred, ok := sc.creds[username]
	if !ok {
		return nil
	}
	if u.PasswordHash != "" {
		// Their password is the one in the YAML. The stored hash is what they
		// had before that, which must stop working for Samba too.
		cred.NTHash = ""
	}
	if u.NTHash != "" {
		cred.NTHash = u.NTHash
	}
	return &SambaUserAttrs{
		SID:             fmt.Sprintf("%s-%d", h.Config.SambaDomainSID, cred.RID),
		NTHash:          cred.NTHash,
		Enabled:         u.Enabled,
		PwdLastSet:      strconv.FormatInt(cred.PasswordSetAt.Unix(), 10),
		PrimaryGroupSID: fmt.Sprintf("%s-%d", h.Config.SambaDomainSID, SambaDomainUsersRID),
		UIDNumber:       strconv.FormatInt(cred.RID, 10),
		GIDNumber:       strconv.Itoa(SambaDomainUsersRID),
	}
}

func (h *Handler) groupsSubtree(snap *identity.Snapshot, scope int, sc sambaContext) []entry {
	baseDN := h.Config.BaseDN
	var entries []entry
	if scope == scopeBaseObject || scope == scopeWholeSubtree {
		entries = append(entries, entry{dn: GroupsOUDN(baseDN), attrs: OUEntry("groups")})
	}
	if scope == scopeBaseObject {
		return entries
	}
	for name, g := range snap.Groups {
		samba := h.sambaGroupAttrsFor(name, sc)
		entries = append(entries, entry{dn: GroupDN(baseDN, name), attrs: GroupEntry(baseDN, g, sc.members(snap, name), samba, snap.ResolvedGroupAttributes[name])})
	}
	if sc.privileged {
		if _, declared := snap.Groups[SambaWellKnownGroupName]; !declared {
			entries = append(entries, entry{dn: GroupDN(baseDN, SambaWellKnownGroupName), attrs: SambaWellKnownGroupEntry(h.Config.SambaDomainSID)})
		}
	}
	return entries
}

// sambaGroupAttrsFor builds a declarative group's Samba attributes for a
// privileged search, or nil if the search isn't privileged or no RID has
// been assigned yet (h.SambaGroups is nil -- Samba group support is off
// even though SambaReadersGroup is set, matching sambaAttrsFor's h.Credentials
// nil check for users).
func (h *Handler) sambaGroupAttrsFor(name string, sc sambaContext) *SambaGroupAttrs {
	if !sc.privileged {
		return nil
	}
	rid, ok := sc.groupRIDs[name]
	if name == SambaWellKnownGroupName {
		// Declared or not, this name is the group everyone's primary group
		// SID points at.
		rid, ok = SambaDomainUsersRID, true
	}
	if !ok {
		return nil
	}
	return &SambaGroupAttrs{
		SID:       fmt.Sprintf("%s-%d", h.Config.SambaDomainSID, rid),
		GIDNumber: strconv.FormatInt(rid, 10),
	}
}

func buildSearchResultEntry(e entry, sel attrSelection, typesOnly bool) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "SearchResultEntry")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.dn, "objectName"))

	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttributeList")
	for _, a := range e.attrs {
		if len(a.Values) == 0 {
			continue
		}
		if a.Sensitive {
			if !sel.includesExplicit(a.Name) {
				continue
			}
		} else if a.Operational {
			if !sel.oper && !sel.includesExplicit(a.Name) {
				continue
			}
		} else if !e.forceAllAttrs && !sel.includes(a.Name) {
			continue
		}
		pa := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttribute")
		pa.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, a.Name, "type"))
		vals := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		if !typesOnly {
			for _, v := range a.Values {
				vals.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
			}
		}
		pa.AppendChild(vals)
		attrs.AppendChild(pa)
	}
	p.AppendChild(attrs)
	return p
}
