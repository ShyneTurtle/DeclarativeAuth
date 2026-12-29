package web

import "testing"

func TestSanitizeReturnTo(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "/",
		"/authorize?a=b&c=%2Fd":  "/authorize?a=b&c=%2Fd",
		"https://evil.example":   "/",
		"//evil.example":         "/",
		`/\evil.example`:         "/",
		"/\t/evil.example":       "/",
		"/\n/evil.example":       "/",
		"/x?return_to=%5C%5Cfoo": "/x?return_to=%5C%5Cfoo",
	} {
		if got := sanitizeReturnTo(in); got != want {
			t.Errorf("sanitizeReturnTo(%q) = %q, want %q", in, got, want)
		}
	}
}
