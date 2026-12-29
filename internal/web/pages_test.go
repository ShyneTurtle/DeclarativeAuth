package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"declarativeauth/internal/appshell"
	"declarativeauth/internal/branding"
)

func renderLogin(t *testing.T, ui *appshell.UI, r *http.Request, data loginPageData) string {
	t.Helper()
	w := httptest.NewRecorder()
	ui.Render(w, r, loginTmpl, data)
	if !strings.Contains(w.Body.String(), "</html>") {
		t.Fatalf("page is cut short, template failed:\n%s", w.Body.String())
	}
	return w.Body.String()
}

func TestLoginPage_BrandAndLanguage(t *testing.T) {
	brand := branding.Default()
	brand.Name = "Acme & Co"
	r := httptest.NewRequest(http.MethodGet, "/login?return_to=%2Fx", nil)
	r.Header.Set("Accept-Language", "fr-FR,fr;q=0.9")
	body := renderLogin(t, &appshell.UI{Brand: brand}, r, loginPageData{Title: "x"})
	for _, want := range []string{`<html lang="fr">`, "x - Acme &amp; Co</title>", "Mot de passe", `rel="icon" href="/branding/`, `value="/login?return_to=%2Fx"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "DeclarativeAuth<") {
		t.Error("default name shown despite custom branding")
	}

	// An explicit choice wins over the browser's preference.
	r.AddCookie(&http.Cookie{Name: appshell.LangCookieName, Value: "en"})
	if body := renderLogin(t, nil, r, loginPageData{}); !strings.Contains(body, `<html lang="en">`) {
		t.Error("language cookie ignored")
	}
}

func TestLoginPage_PasskeyAutofillOnlyWhenEnabled(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	on := renderLogin(t, nil, r, loginPageData{PasskeysEnabled: true})
	if !strings.Contains(on, `autocomplete="username webauthn"`) || !strings.Contains(on, "initLogin(") {
		t.Errorf("passkey autofill not set up:\n%s", on)
	}
	off := renderLogin(t, nil, r, loginPageData{})
	if strings.Contains(off, "webauthn") {
		t.Errorf("passkeys offered while disabled:\n%s", off)
	}
}

func TestHandleLanguage(t *testing.T) {
	for _, c := range []struct{ lang, returnTo, wantCookie, wantLocation string }{
		{"fr", "/login?return_to=%2Fx", "fr", "/login?return_to=%2Fx"},
		{"xx", "/", "", "/"},
		{"en", "https://evil.example", "en", "/"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/language", strings.NewReader(url.Values{"lang": {c.lang}, "return_to": {c.returnTo}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		(&Handlers{}).handleLanguage(w, r)
		got := ""
		for _, ck := range w.Result().Cookies() {
			got = ck.Value
		}
		if got != c.wantCookie || w.Header().Get("Location") != c.wantLocation {
			t.Errorf("%+v: cookie %q, location %q", c, got, w.Header().Get("Location"))
		}
	}
}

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
