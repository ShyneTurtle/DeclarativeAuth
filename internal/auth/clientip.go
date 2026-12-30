package auth

import (
	"net"
	"net/http"
	"strings"
)

// TrustedProxies determines which CIDRs are allowed to supply forwarded
// client IP/scheme information via X-Forwarded-For / X-Forwarded-Proto.
// Empty by default: forwarded headers are ignored entirely and the raw TCP
// peer address is used, so this is opt-in and never silently trusts a
// spoofable header.
type TrustedProxies struct {
	nets []*net.IPNet
}

// NewTrustedProxies parses a list of CIDR strings.
func NewTrustedProxies(cidrs []string) (*TrustedProxies, error) {
	tp := &TrustedProxies{}
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, err
		}
		tp.nets = append(tp.nets, n)
	}
	return tp, nil
}

func (tp *TrustedProxies) contains(ip net.IP) bool {
	for _, n := range tp.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP resolves the real client IP for an HTTP request: the raw TCP peer
// address, or — only if that peer is in TrustedProxies — the rightmost
// non-trusted hop in X-Forwarded-For. Everything to the left of that hop was
// supplied by the client and means nothing, and the same goes for whatever
// precedes a hop that can't be parsed: the last known hop is used then.
func (tp *TrustedProxies) ClientIP(r *http.Request) net.IP {
	peerIP := peerIPOf(r.RemoteAddr)
	if peerIP == nil || tp == nil || !tp.contains(peerIP) {
		return peerIP
	}
	// A proxy may append its own header line instead of extending the last one.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	last := peerIP
	for i := len(hops) - 1; i >= 0; i-- {
		ip := parseHop(hops[i])
		if ip == nil {
			break
		}
		last = ip
		if !tp.contains(ip) {
			break
		}
	}
	return last
}

// parseHop parses one X-Forwarded-For element, which some proxies write with
// a port ("192.0.2.1:1234", "[2001:db8::1]:1234").
func parseHop(s string) net.IP {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return ip
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return net.ParseIP(host)
	}
	return nil
}

// IsForwardedHTTPS reports whether the effective client-facing scheme is
// HTTPS, trusting X-Forwarded-Proto only when the immediate peer is a
// trusted proxy that terminates TLS.
func (tp *TrustedProxies) IsForwardedHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	peerIP := peerIPOf(r.RemoteAddr)
	if peerIP == nil || tp == nil || !tp.contains(peerIP) {
		return false
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func peerIPOf(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(host)
}
