package ldapserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// flakyListener fails to accept a few times first, as when out of file
// descriptors.
type flakyListener struct {
	net.Listener
	failures int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, errors.New("accept: too many open files")
	}
	return l.Listener.Accept()
}

func startServer(t *testing.T, h *Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- (&Server{Handler: h}).Serve(ctx, &flakyListener{ln, 2}) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(drainTimeout + time.Second):
			t.Error("Serve did not stop")
		}
	})
	return ln.Addr().String()
}

func anonymousHandler() *Handler {
	h := testHandler()
	h.Config.AllowAnonymousBind = true
	h.Snapshot = testSnapshot
	return h
}

func octets(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func integer(tag ber.Tag, v int64) *ber.Packet {
	return ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, tag, v, "")
}

// rootDSESearch is what anyone may send, whatever the settings.
func rootDSESearch(pageSize int64, cookie string) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchRequest, nil, "")
	op.AppendChild(octets(""))
	for _, p := range []*ber.Packet{
		integer(ber.TagEnumerated, 0), integer(ber.TagEnumerated, 0), integer(ber.TagInteger, 0), integer(ber.TagInteger, 0),
		ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, ""),
		ber.NewString(ber.ClassContext, ber.TypePrimitive, 7, "objectClass", ""),
		ber.NewSequence(""),
	} {
		op.AppendChild(p)
	}
	page := ber.NewSequence("")
	page.AppendChild(integer(ber.TagInteger, pageSize))
	page.AppendChild(octets(cookie))
	control := ber.NewSequence("")
	control.AppendChild(octets(oidPagedResults))
	control.AppendChild(octets(string(page.Bytes())))
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
	controls.AppendChild(control)
	msg := ber.NewSequence("")
	msg.AppendChild(integer(ber.TagInteger, 1))
	msg.AppendChild(op)
	msg.AppendChild(controls)
	return msg.Bytes()
}

// 84 bytes that used to take the whole process down, no login needed.
func TestPageSizeOverflow(t *testing.T) {
	h := testHandler()
	h.Config.RequireTLS = true
	h.Snapshot = testSnapshot
	conn, err := net.Dial("tcp", startServer(t, h))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(rootDSESearch(1<<63-1, "1")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	p, err := ber.ReadPacket(conn)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	if p.Children[1].Tag != ldap.ApplicationSearchResultDone {
		t.Fatalf("answered with tag %d", p.Children[1].Tag)
	}
}

// A bug in one request must not reach the other connections.
func TestPanicOnlyEndsItsConnection(t *testing.T) {
	h := testHandler()
	h.Snapshot = func() *identity.Snapshot { panic("boom") }
	addr := startServer(t, h)
	for range 2 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write(rootDSESearch(0, ""))
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadAll(conn); err != nil {
			t.Fatalf("connection wasn't closed: %v", err)
		}
		conn.Close()
	}
}

func TestReadMessageLimits(t *testing.T) {
	sequence := func(content []byte) []byte {
		n := binary.BigEndian.AppendUint32(nil, uint32(len(content)))
		return append(append([]byte{0x30, 0x84}, n...), content...)
	}
	nested := []byte{0x04, 0x00}
	for range maxBERDepth + 5 {
		nested = sequence(nested)
	}
	for name, tc := range map[string]struct {
		in   []byte
		want error
	}{
		"a gigabyte announced":    {[]byte{0x30, 0x84, 0x40, 0, 0, 0}, errMessageTooLarge},
		"an absurd length":        {[]byte{0x30, 0x88, 1, 2, 3, 4, 5, 6, 7, 8}, errMessageTooLarge},
		"indefinite length":       {bytes.Repeat([]byte{0x30, 0x80}, 1000), errMalformedBER},
		"not a sequence":          {[]byte("GET / HTTP/1.1\r\n\r\n"), errMalformedBER},
		"nested too deep":         {nested, errBERTooComplex},
		"too many elements":       {sequence(bytes.Repeat([]byte{0x04, 0x00}, maxBERElements+1)), errBERTooComplex},
		"child longer than it":    {[]byte{0x30, 0x03, 0x04, 0x05, 'a'}, errMalformedBER},
		"cut short":               {[]byte{0x30, 0x05, 0x04}, io.ErrUnexpectedEOF},
		"closed between messages": {nil, io.EOF},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readMessage(bytes.NewReader(tc.in), func() {}); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	valid := append(rootDSESearch(10, ""), "next"...)
	r := bytes.NewReader(valid)
	if _, err := readMessage(r, func() {}); err != nil {
		t.Fatal(err)
	}
	if r.Len() != len("next") {
		t.Fatalf("read past the end of the message, %d bytes left", r.Len())
	}
	// Decoding nested values inside a control goes through the same checks.
	page := bytes.Repeat([]byte{0x30, 0x80}, 10000)
	if _, present := findPagedResults([]requestControl{{oid: oidPagedResults, value: page}}); !present {
		t.Fatal("control not recognised")
	}
}

func FuzzReadMessage(f *testing.F) {
	f.Add(rootDSESearch(10, "5"))
	f.Add([]byte{0x30, 0x80})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := readMessage(bytes.NewReader(data), func() {})
		if err != nil {
			return
		}
		if len(p.Children) > 2 {
			findPagedResults(parseControls(p.Children[2]))
		}
	})
}

func TestConnectionLimit(t *testing.T) {
	addr := startServer(t, anonymousHandler())
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for range maxConnections {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Skipf("cannot open that many connections here: %v", err)
		}
		open = append(open, c)
	}
	extra, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		t.Fatalf("one connection too many was accepted: %v", err)
	}
	// And a freed slot is available again.
	open[0].Close()
	open = open[1:]
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		l, err := ldap.DialURL("ldap://" + addr)
		if err == nil {
			_, err = l.Search(ldap.NewSearchRequest("", 0, 0, 0, 0, false, "(objectClass=*)", nil, nil))
			l.Close()
		}
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a freed connection slot can't be used: %v", err)
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestSearchControlsAndLimits(t *testing.T) {
	l, err := ldap.DialURL("ldap://" + startServer(t, anonymousHandler()))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	search := func(sizeLimit int, filter string, controls ...ldap.Control) (*ldap.SearchResult, error) {
		return l.Search(ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, 0, sizeLimit, 0, false, filter, []string{"1.1"}, controls))
	}

	all, err := search(0, "(objectClass=*)")
	if err != nil || len(all.Entries) != 5 { // the base, two OUs, a user, a group
		t.Fatalf("got %d entries, %v", len(all.Entries), err)
	}
	if res, err := search(2, "(objectClass=*)"); !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || len(res.Entries) != 2 {
		t.Fatalf("size limit of 2: %v", err)
	}
	if _, err := search(5, "(objectClass=*)"); err != nil {
		t.Fatalf("a size limit that is just enough: %v", err)
	}

	unknown := "1.2.3.4.5"
	if _, err := search(0, "(objectClass=*)", ldap.NewControlString(unknown, true, "")); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnavailableCriticalExtension) {
		t.Fatalf("unknown critical control: %v", err)
	}
	if _, err := search(0, "(objectClass=*)", ldap.NewControlString(unknown, false, "")); err != nil {
		t.Fatalf("unknown optional control: %v", err)
	}
	if _, err := search(0, "(objectClass=*)", ldap.NewControlManageDsaIT(true)); err != nil {
		t.Fatalf("ManageDsaIT: %v", err)
	}

	paged, err := l.SearchWithPaging(ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, 0, 0, 0, false, "(objectClass=*)", nil, nil), 2)
	if err != nil || len(paged.Entries) != 5 {
		t.Fatalf("paged search: %v", err)
	}
}

func TestPresenceIgnoresAttributesWithoutValues(t *testing.T) {
	attrs := []Attribute{{Name: "member", Values: []string{}}, {Name: "cn", Values: []string{"x"}}}
	if (&filterNode{kind: filterPresent, attr: "member"}).matches(attrs) {
		t.Error("(member=*) matched a group without members")
	}
	if !(&filterNode{kind: filterPresent, attr: "cn"}).matches(attrs) {
		t.Error("(cn=*) didn't match")
	}
}

// "*" with attributes named besides it means both (RFC 4511 section 4.5.1.8).
func TestAttrSelection_WildcardAndNamed(t *testing.T) {
	list := ber.NewSequence("")
	list.AppendChild(octets("*"))
	list.AppendChild(octets("sambaNTPassword"))
	sel := parseAttrSelection(list)
	if !sel.includes("cn") || !sel.includesExplicit("sambantpassword") || sel.includesExplicit("cn") {
		t.Fatalf("got %+v", sel)
	}
}

func TestSambaHashOfADeclaredPassword(t *testing.T) {
	h := testSambaHandler()
	sc := sambaContext{privileged: true, creds: map[string]store.SambaCredential{"jsmith": {NTHash: strings.Repeat("A", 32), RID: 1001}}}
	if a := h.sambaAttrsFor("jsmith", identity.User{Username: "jsmith", Enabled: true}, sc); a.NTHash == "" {
		t.Fatal("no hash for a password stored in the database")
	}
	a := h.sambaAttrsFor("jsmith", identity.User{Username: "jsmith", Enabled: true, PasswordHash: "$argon2id$..."}, sc)
	if a == nil || a.NTHash != "" {
		t.Fatalf("the previous password still works for Samba: %+v", a)
	}
}

func TestDeclaredDomainUsersGroupHasTheWellKnownRID(t *testing.T) {
	a := testSambaHandler().sambaGroupAttrsFor(SambaWellKnownGroupName, sambaContext{privileged: true})
	if a == nil || a.SID != "S-1-5-21-1-2-3-513" || a.GIDNumber != "513" {
		t.Fatalf("got %+v", a)
	}
}
