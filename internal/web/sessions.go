package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"declarativeauth/internal/i18n"
	"declarativeauth/internal/store"

	"github.com/google/uuid"
)

// SessionList is what the "sessions" partial shows: where a user is logged in,
// with buttons posting to Action. The account page and the admin page share it.
type SessionList struct {
	Items     []SessionItem
	Action    string
	CSRFToken string
	// Others is whether there is anything to sign out besides the viewer's own
	// session.
	Others bool
	// Own is whether these are the viewer's own sessions.
	Own bool
}

// SessionItem is one browser, or one application whichever number of times the
// user logged in to it: its sessions are created by its server, so nothing
// tells them apart.
type SessionItem struct {
	ID      string // of a browser's session
	App     string // client ID of an application
	Device  string
	IP      string
	Since   time.Time
	Current bool
}

// List returns username's sessions, as seen by whoever sent r.
func (m *SessionManager) List(r *http.Request, l *i18n.Locale, username, action, csrf string) (SessionList, error) {
	list := SessionList{Action: action, CSRFToken: csrf}
	current := uuid.Nil
	if sess, ok := m.lookup(r); ok {
		current = sess.ID
		list.Own = sess.Username == username
	}
	sessions, err := m.Sessions.ListActive(r.Context(), username)
	if err != nil {
		return list, err
	}
	apps := map[string]bool{}
	for _, s := range sessions {
		item := SessionItem{Since: s.IssuedAt}
		if s.ClientID == store.WebClientID {
			item.ID, item.Device, item.Current = s.ID.String(), DeviceName(l, s.UserAgent), s.ID == current
			if s.IPAddress != nil {
				item.IP = s.IPAddress.String()
			}
		} else if apps[s.ClientID] {
			continue
		} else {
			item.App, apps[s.ClientID] = s.ClientID, true
		}
		list.Others = list.Others || !item.Current
		list.Items = append(list.Items, item)
	}
	return list, nil
}

// RevokeFromForm signs username out of what a button of the "sessions" partial
// stands for: one session, one application, or everything but the viewer's own
// session if that is one of username's. It returns the audit event.
func (m *SessionManager) RevokeFromForm(ctx context.Context, r *http.Request, username string) (event, detail string, err error) {
	if app := r.FormValue("app"); app != "" && app != store.WebClientID {
		return "session_revoked", app, m.Sessions.RevokeClient(ctx, username, app)
	}
	if id, err := uuid.Parse(r.FormValue("session")); err == nil {
		return "session_revoked", "", m.Sessions.RevokeOwn(ctx, username, id)
	}
	if r.FormValue("all") == "" {
		return "", "", nil
	}
	keep := uuid.Nil
	if sess, ok := m.lookup(r); ok {
		keep = sess.ID
	}
	return "sessions_revoked", "", m.Sessions.RevokeAll(ctx, username, keep)
}

// handleRevokeSession serves the buttons of the account page's session list.
func (h *Handlers) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	username, ok := h.Sessions.CurrentUser(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !ValidCSRF(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	event, detail, err := h.Sessions.RevokeFromForm(r.Context(), r, username)
	if err != nil {
		h.SignIn.fail(w, r, username, err)
		return
	}
	if event != "" {
		h.SignIn.RecordAudit(r, username, event, detail)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// Order matters in both: browsers also name those they want to pass for.
var (
	browsers = [][2]string{
		{"Edg", "Edge"}, {"OPR/", "Opera"}, {"SamsungBrowser/", "Samsung Internet"}, {"Vivaldi/", "Vivaldi"},
		{"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"}, {"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"},
	}
	systems = [][2]string{
		{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"},
		{"CrOS", "ChromeOS"}, {"Mac OS X", "macOS"}, {"Linux", "Linux"},
	}
)

// DeviceName describes a User-Agent header, such as "Firefox on Windows". One
// that isn't a known browser's is shown as it is.
func DeviceName(l *i18n.Locale, userAgent string) string {
	find := func(names [][2]string) string {
		for _, n := range names {
			if strings.Contains(userAgent, n[0]) {
				return n[1]
			}
		}
		return ""
	}
	browser, system := find(browsers), find(systems)
	switch {
	case browser != "" && system != "":
		return l.T("sessions.device", browser, system)
	case browser != "":
		return browser
	case userAgent == "":
		return l.T("sessions.unknown_device")
	}
	if runes := []rune(userAgent); len(runes) > 60 {
		return string(runes[:60]) + "…"
	}
	return userAgent
}
