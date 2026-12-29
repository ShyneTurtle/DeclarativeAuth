package web

import (
	"net/http"

	"declarativeauth/internal/appshell"
	"declarativeauth/internal/i18n"
)

// handleLanguage remembers the language picked at the bottom of a page and
// goes back to it. No CSRF token: the worst a forged request can do is change
// the language of the page.
func (h *Handlers) handleLanguage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if l, ok := i18n.Get(r.FormValue("lang")); ok {
		http.SetCookie(w, &http.Cookie{
			Name: appshell.LangCookieName, Value: l.Code, Path: "/", MaxAge: 365 * 24 * 60 * 60,
			HttpOnly: true, Secure: h.TrustedProxies.IsForwardedHTTPS(r), SameSite: http.SameSiteLaxMode,
		})
	}
	http.Redirect(w, r, sanitizeReturnTo(r.FormValue("return_to")), http.StatusSeeOther)
}
