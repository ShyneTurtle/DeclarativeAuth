// Package appshell renders every HTML page: it owns the shared page shell,
// the partials both layouts use (head, brand, language picker), and the
// per-request language and branding they need.
package appshell

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"time"

	"declarativeauth/internal/branding"
	"declarativeauth/internal/buildinfo"
	"declarativeauth/internal/i18n"
	"declarativeauth/internal/uiicons"
)

// FS holds the shared page shell (shell.html: tab bar + card), used by both
// the account page (internal/web) and every /admin page (internal/admin).
//
//go:embed shell.html partials.html
var FS embed.FS

// LangCookieName remembers a language picked explicitly on a page.
const LangCookieName = "da_lang"

// Page is one parsed page, per language: template functions are bound at
// parse time, so translating means one template tree per locale.
type Page struct {
	byLang map[string]*template.Template
}

// MustParse combines a file defining "layout" with one defining "content".
func MustParse(layoutFS fs.FS, layoutPath string, pageFS fs.FS, pagePath string) *Page {
	p := &Page{byLang: map[string]*template.Template{}}
	for _, l := range i18n.All() {
		tmpl := template.New("").Funcs(uiicons.FuncMap()).Funcs(template.FuncMap{
			"version": func() string { return buildinfo.Version },
			// Versioned so a new release's pages never run with the
			// previous release's cached scripts or styles.
			"static": func(name string) string { return "/static/" + name + "?v=" + buildinfo.Version },
			"t":      l.T,
			"n":      l.N,
			"time":   timeTag,
		})
		template.Must(tmpl.ParseFS(FS, "partials.html"))
		template.Must(tmpl.ParseFS(layoutFS, layoutPath))
		p.byLang[l.Code] = template.Must(tmpl.ParseFS(pageFS, pagePath))
	}
	return p
}

// timeTag shows a moment in UTC, which boot.js turns into the visitor's own
// time zone and format: the server knows neither.
func timeTag(t time.Time) template.HTML {
	t = t.UTC()
	return template.HTML(`<time datetime="` + t.Format(time.RFC3339) + `">` + t.Format("2006-01-02 15:04 UTC") + `</time>`)
}

// UI renders pages with the operator's branding in the visitor's language.
// Its zero value (or nil) is usable and means the defaults.
type UI struct {
	Brand  *branding.Brand
	Locale *i18n.Locale // when neither the cookie nor the browser decides
	// CSRFToken returns the token for the shell's own form (log out), issuing
	// one if needed: web.IssueCSRFToken, which this package can't import.
	CSRFToken func(w http.ResponseWriter, r *http.Request) string
}

// view is what layouts receive; content templates only get Page.
type view struct {
	Page       any
	Brand      *branding.Brand
	Locale     *i18n.Locale
	Locales    []*i18n.Locale
	JSMessages map[string]string
	CSRFToken  string
	// ReturnTo is where the language picker leads back to; empty hides it.
	ReturnTo string
}

// DefaultLocale is the language for text with no visitor to match, such as an
// email an administrator triggers for someone else.
func (u *UI) DefaultLocale() *i18n.Locale {
	if u == nil || u.Locale == nil {
		return i18n.Default()
	}
	return u.Locale
}

// LocaleFor picks the language for a request: an explicit earlier choice,
// then the browser's preferences, then the configured default.
func (u *UI) LocaleFor(r *http.Request) *i18n.Locale {
	if c, err := r.Cookie(LangCookieName); err == nil {
		if l, ok := i18n.Get(c.Value); ok {
			return l
		}
	}
	return i18n.Match(r.Header.Get("Accept-Language"), u.DefaultLocale())
}

// T translates key for the request's language.
func (u *UI) T(r *http.Request, key string, args ...any) string {
	return u.LocaleFor(r).T(key, args...)
}

// Render writes p with a 200 status, see RenderStatus.
func (u *UI) Render(w http.ResponseWriter, r *http.Request, p *Page, data any) {
	u.RenderStatus(w, r, http.StatusOK, p, data)
}

// RenderStatus writes p; data must have a Title, plus whatever its layout and
// content templates read.
func (u *UI) RenderStatus(w http.ResponseWriter, r *http.Request, status int, p *Page, data any) {
	locale := u.LocaleFor(r)
	v := view{Page: data, Locale: locale, Locales: i18n.All(), JSMessages: locale.JS()}
	if u != nil && u.Brand != nil {
		v.Brand = u.Brand
	} else {
		v.Brand = branding.Default()
	}
	// The response to a form post can't be reloaded in another language.
	if r.Method == http.MethodGet {
		v.ReturnTo = r.URL.RequestURI()
	}
	if u != nil && u.CSRFToken != nil {
		v.CSRFToken = u.CSRFToken(w, r)
	}
	// Personal data and one-time forms, not to be shown again from a cache
	// after logging out.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = p.byLang[locale.Code].ExecuteTemplate(w, "layout", v)
}

// RenderFragment writes only p's content, for a script to insert in a page that
// is already open.
func (u *UI) RenderFragment(w http.ResponseWriter, r *http.Request, p *Page, data any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = p.byLang[u.LocaleFor(r).Code].ExecuteTemplate(w, "content", data)
}
