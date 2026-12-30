package auth

import (
	"net/http"
	"testing"
)

func TestClientIP_UntrustedPeerIgnoresHeader(t *testing.T) {
	tp, _ := NewTrustedProxies(nil)
	r := &http.Request{RemoteAddr: "203.0.113.5:1234", Header: http.Header{}}
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	got := tp.ClientIP(r)
	if got.String() != "203.0.113.5" {
		t.Fatalf("expected raw peer IP, got %v", got)
	}
}

func TestClientIP_TrustedPeerHonorsRightmostNonTrustedHop(t *testing.T) {
	tp, _ := NewTrustedProxies([]string{"10.0.0.0/8"})
	r := &http.Request{RemoteAddr: "10.0.0.5:1234", Header: http.Header{}}
	r.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.2")
	got := tp.ClientIP(r)
	if got.String() != "198.51.100.7" {
		t.Fatalf("expected real client IP 198.51.100.7, got %v", got)
	}
}

func TestClientIP_MalformedHeaderFallsBackToPeer(t *testing.T) {
	tp, _ := NewTrustedProxies([]string{"10.0.0.0/8"})
	r := &http.Request{RemoteAddr: "10.0.0.5:1234", Header: http.Header{}}
	r.Header.Set("X-Forwarded-For", "not-an-ip, also-not-an-ip")
	got := tp.ClientIP(r)
	if got.String() != "10.0.0.5" {
		t.Fatalf("expected fallback to peer IP, got %v", got)
	}
}

func TestIsForwardedHTTPS_OnlyTrustedPeer(t *testing.T) {
	tp, _ := NewTrustedProxies([]string{"10.0.0.0/8"})

	untrusted := &http.Request{RemoteAddr: "203.0.113.5:1234", Header: http.Header{}}
	untrusted.Header.Set("X-Forwarded-Proto", "https")
	if tp.IsForwardedHTTPS(untrusted) {
		t.Fatal("expected untrusted peer's X-Forwarded-Proto to be ignored")
	}

	trusted := &http.Request{RemoteAddr: "10.0.0.5:1234", Header: http.Header{}}
	trusted.Header.Set("X-Forwarded-Proto", "https")
	if !tp.IsForwardedHTTPS(trusted) {
		t.Fatal("expected trusted peer's X-Forwarded-Proto to be honored")
	}
}

// The visitor writes the start of the header, so nothing but the end counts.
func TestClientIP_CannotBeFaked(t *testing.T) {
	tp, _ := NewTrustedProxies([]string{"10.0.0.0/8"})
	for name, header := range map[string][]string{
		"proxy adds its own header line": {"1.1.1.1", "203.0.113.9"},
		"proxy adds the port":            {"1.1.1.1, 203.0.113.9:4321"},
		"IPv6 with a port":               {"1.1.1.1, [2001:db8::9]:4321"},
		"two proxies":                    {"1.1.1.1, 203.0.113.9", "10.0.0.2"},
		"unreadable hop":                 {"1.1.1.1, unknown, 203.0.113.9"},
	} {
		want := "203.0.113.9"
		if name == "IPv6 with a port" {
			want = "2001:db8::9"
		}
		r := &http.Request{RemoteAddr: "10.0.0.5:1234", Header: http.Header{"X-Forwarded-For": header}}
		if got := tp.ClientIP(r).String(); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
	// What comes before a hop that can't be read may be the visitor's.
	r := &http.Request{RemoteAddr: "10.0.0.5:1234", Header: http.Header{"X-Forwarded-For": {"1.1.1.1, unknown"}}}
	if got := tp.ClientIP(r).String(); got != "10.0.0.5" {
		t.Errorf("unreadable last hop: got %s, want the proxy's own address", got)
	}
}
