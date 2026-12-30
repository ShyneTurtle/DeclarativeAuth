package main

import "testing"

func TestLocalAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0:8443":   "127.0.0.1:8443",
		":8443":          "127.0.0.1:8443",
		"[::]:8443":      "127.0.0.1:8443",
		"10.1.2.3:636":   "10.1.2.3:636",
		"[fd00::1]:636":  "[fd00::1]:636",
		"localhost:8080": "localhost:8080",
	} {
		if got, err := localAddr(in); err != nil || got != want {
			t.Errorf("localAddr(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	if _, err := localAddr("8443"); err == nil {
		t.Error("an address without a port should be refused")
	}
}
