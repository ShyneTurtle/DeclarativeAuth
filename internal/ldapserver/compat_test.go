package ldapserver

import (
	"slices"
	"strings"
	"testing"

	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// compatClient is an anonymous client of a server with a few users.
func compatClient(t *testing.T) *ldap.Conn {
	t.Helper()
	memberOf := map[string][]string{"jane": {"backend", "engineering"}, "bob": {"engineering"}, "old": {"engineering"}}
	snap := &identity.Snapshot{
		Users: map[string]identity.User{
			"jane": {Username: "jane", Email: "jane@example.com", FirstName: "Jane", Name: "Smith", Enabled: true},
			"bob":  {Username: "bob", DisplayName: "Bob van Dyke", Enabled: true},
			"old":  {Username: "old", Email: "old@example.com", Name: "Old", Enabled: false},
		},
		Groups:                 map[string]identity.Group{"backend": {Name: "backend", MemberOfGroups: []string{"engineering"}}, "engineering": {Name: "engineering"}},
		FlattenedMemberOf:      memberOf,
		FlattenedMembers:       identity.ResolveFlattenedMembers(memberOf),
		ResolvedUserAttributes: map[string]map[string][]string{"jane": {"level": {"10"}, "flags": {"6"}}, "bob": {"level": {"9"}, "entryUUID": {"mine"}}},
	}
	h := anonymousHandler()
	h.Snapshot = func() *identity.Snapshot { return snap }
	c, err := ldap.DialURL("ldap://" + startServer(t, h))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func search(t *testing.T, c *ldap.Conn, base string, scope int, filter string, attrs ...string) []*ldap.Entry {
	t.Helper()
	res, err := c.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil))
	if err != nil {
		t.Fatalf("%s: %v", filter, err)
	}
	return res.Entries
}

func TestFilters(t *testing.T) {
	c := compatClient(t)
	const backend = "cn=backend,ou=groups,dc=example,dc=com"
	for filter, want := range map[string]string{
		"(uid=JANE)":                 "jane",
		"(!(uid=jane))":              "bob",
		"(cn=jane*)":                 "jane",
		"(cn=*smith)":                "jane",
		"(cn=*AN*)":                  "bob jane",
		"(cn=b*an*ke)":               "bob",
		"(cn=b*zz*ke)":               "",
		"(cn=jane smith*smith)":      "", // the parts must not overlap
		"(mail=*)":                   "jane",
		"(!(mail=*))":                "bob",
		"(cn~=jane smith)":           "jane",
		"(level>=10)":                "jane", // as numbers: "9" comes after "10" alphabetically
		"(level<=9)":                 "bob",
		"(uid>=jane)":                "jane",
		"(&)":                        "bob jane",
		"(|)":                        "",
		"(objectClass=person)":       "bob jane",
		"(sn=dyke)":                  "bob",
		"(displayName=jane smith)":   "jane",
		"(!(nsAccountLock=TRUE))":    "bob jane",
		"(memberOf=" + backend + ")": "jane",
		"(memberOf=CN=backend, OU=groups, DC=example, DC=com)": "jane",
		"(memberOf:1.2.840.113556.1.4.1941:=" + backend + ")":  "jane",
		"(flags:1.2.840.113556.1.4.803:=6)":                    "jane",
		"(flags:1.2.840.113556.1.4.803:=1)":                    "",
		"(flags:1.2.840.113556.1.4.804:=3)":                    "jane",
		// Active Directory's "not disabled".
		"(&(objectClass=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))": "bob jane",
		"(uid:caseExactMatch:=JANE)": "",
		"(:caseIgnoreMatch:=JANE)":   "jane",
		"(ou:dn:=users)":             "bob jane",
		"(ou:dn:=groups)":            "",
	} {
		var got []string
		for _, e := range search(t, c, "ou=users,dc=example,dc=com", ldap.ScopeSingleLevel, filter, "uid") {
			got = append(got, e.GetAttributeValue("uid"))
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s found %q, want %q", filter, got, want)
		}
	}
	_, err := c.Search(ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, 0, 0, 0, false, "(uid:1.2.3.4:=jane)", nil, nil))
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultInappropriateMatching) {
		t.Errorf("unknown matching rule: %v", err)
	}
}

func TestDisabledUsersAreHidden(t *testing.T) {
	c := compatClient(t)
	const old, group = "uid=old,ou=users,dc=example,dc=com", "cn=engineering,ou=groups,dc=example,dc=com"
	if _, err := c.Search(ldap.NewSearchRequest(old, ldap.ScopeBaseObject, 0, 0, 0, false, "(objectClass=*)", nil, nil)); !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		t.Errorf("reading the entry: %v", err)
	}
	if _, err := c.Compare(old, "uid", "old"); !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		t.Errorf("comparing with the entry: %v", err)
	}
	for _, base := range []string{"dc=example,dc=com", "ou=groups,dc=example,dc=com", group} {
		found := search(t, c, base, ldap.ScopeWholeSubtree, "(cn=engineering)", "member")
		if len(found) != 1 || len(found[0].GetAttributeValues("member")) != 2 || slices.Contains(found[0].GetAttributeValues("member"), old) {
			t.Errorf("members of the group, searching %s: %v", base, found)
		}
	}
	if found := search(t, c, "dc=example,dc=com", ldap.ScopeWholeSubtree, "(|(uid=old)(member="+old+"))"); len(found) != 0 {
		t.Errorf("found %v", found)
	}
}

func TestSambaSeesDisabledUsers(t *testing.T) {
	h, snap := testSambaHandler(), testSnapshotWithSambaReader()
	snap.Users["old"] = identity.User{Username: "old"}
	snap.FlattenedMembers["samba-readers"] = []string{"jsmith", "old"}
	const old = "uid=old,ou=users,dc=example,dc=com"
	sc := sambaContext{privileged: true, creds: map[string]store.SambaCredential{"old": {RID: 1001}}}
	entries := h.entriesFor(snap, "ou=users,dc=example,dc=com", scopeSingleLevel, true, sc)
	i := slices.IndexFunc(entries, func(e entry) bool { return e.dn == old })
	if i < 0 {
		t.Fatal("not listed")
	}
	if got := attrValues(entries[i].attrs, "sambaAcctFlags"); len(got) != 1 || got[0] != sambaAcctFlags(false) {
		t.Errorf("sambaAcctFlags: %v", got)
	}
	if got := attrValues(entries[i].attrs, "nsAccountLock"); len(got) != 1 || got[0] != "TRUE" {
		t.Errorf("nsAccountLock: %v", got)
	}
	group := h.entriesFor(snap, "cn=samba-readers,ou=groups,dc=example,dc=com", scopeBaseObject, true, sc)[0]
	if got := attrValues(group.attrs, "member"); !slices.Contains(got, old) {
		t.Errorf("member: %v", got)
	}
}

func TestMalformedFilters(t *testing.T) {
	context := func(tag ber.Tag, children ...*ber.Packet) *ber.Packet {
		p := ber.Encode(ber.ClassContext, ber.TypeConstructed, tag, nil, "")
		for _, c := range children {
			p.AppendChild(c)
		}
		return p
	}
	for name, p := range map[string]*ber.Packet{
		"empty not":            context(ldapFilterNot),
		"empty equality":       context(ldapFilterEquality),
		"no attribute":         context(ldapFilterEquality, octets(""), octets("x")),
		"empty substrings":     context(ldapFilterSubstrings),
		"substrings, no parts": context(ldapFilterSubstrings, octets("cn"), ber.NewSequence("")),
		"empty extensible":     context(ldapFilterExtensible),
		"unknown":              context(15),
	} {
		if _, err := parseFilter(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOperationalAttributes(t *testing.T) {
	c := compatClient(t)
	const jane = "uid=jane,ou=users,dc=example,dc=com"
	plain := search(t, c, jane, ldap.ScopeBaseObject, "(objectClass=*)")[0]
	if plain.GetAttributeValue("entryUUID") != "" || plain.GetAttributeValue("displayName") != "Jane Smith" {
		t.Errorf("default attributes: %v", plain.Attributes)
	}
	all := search(t, c, jane, ldap.ScopeBaseObject, "(objectClass=*)", "+")[0]
	id := all.GetAttributeValue("entryUUID")
	if len(id) != 36 || all.GetAttributeValue("entryDN") != jane || all.GetAttributeValue("uid") != "" {
		t.Errorf("operational attributes: %v", all.Attributes)
	}
	if found := search(t, c, "dc=example,dc=com", ldap.ScopeWholeSubtree, "(entryUUID="+id+")", "1.1"); len(found) != 1 || found[0].DN != jane {
		t.Errorf("looking up by entryUUID found %d", len(found))
	}
	if bob := search(t, c, "dc=example,dc=com", ldap.ScopeWholeSubtree, "(uid=bob)", "*", "entryUUID")[0]; bob.GetAttributeValue("entryUUID") != "mine" {
		t.Error("a declared entryUUID was replaced")
	}
	moved := withOperationalAttrs("dc=other", entry{dn: "uid=jane,ou=users,dc=other"})
	if got := attrValues(moved, "entryUUID")[0]; got != id {
		t.Error("entryUUID depends on the base DN")
	}
}

func TestMissingBase(t *testing.T) {
	c := compatClient(t)
	for _, base := range []string{"dc=nowhere", "uid=nobody,ou=users,dc=example,dc=com", "ou=typo,dc=example,dc=com"} {
		_, err := c.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, 0, 0, 0, false, "(objectClass=*)", nil, nil))
		if !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			t.Errorf("%s: %v", base, err)
		}
	}
	// It exists, but has nothing below it.
	if n := len(search(t, c, "uid=jane,ou=users,dc=example,dc=com", ldap.ScopeSingleLevel, "(objectClass=*)")); n != 0 {
		t.Errorf("%d entries below a user", n)
	}
}

func TestCompare(t *testing.T) {
	c := compatClient(t)
	const group = "cn=backend,ou=groups,dc=example,dc=com"
	for value, want := range map[string]bool{"uid=jane, ou=users, dc=example, dc=com": true, "uid=bob,ou=users,dc=example,dc=com": false} {
		if got, err := c.Compare(group, "member", value); err != nil || got != want {
			t.Errorf("%s: %v %v", value, got, err)
		}
	}
	if _, err := c.Compare(group, "nope", "x"); !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) {
		t.Errorf("missing attribute: %v", err)
	}
	if _, err := c.Compare("cn=nope,ou=groups,dc=example,dc=com", "cn", "x"); !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		t.Errorf("missing entry: %v", err)
	}
}

func TestCompareNeedsABind(t *testing.T) {
	h := testHandler()
	h.Snapshot = testSnapshot
	c, err := ldap.DialURL("ldap://" + startServer(t, h))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Compare("uid=jsmith,ou=users,dc=example,dc=com", "uid", "jsmith"); !ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
		t.Errorf("anonymous: %v", err)
	}
	if who, err := c.WhoAmI(nil); err != nil || who.AuthzID != "" {
		t.Errorf("who am I: %v %v", who, err)
	}
}
