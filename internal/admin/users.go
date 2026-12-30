package admin

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"declarativeauth/internal/auth"
	"declarativeauth/internal/i18n"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"
	"declarativeauth/internal/web"
)

const (
	logPageSize = 50
	// maxLinkTTL bounds how long a reset link can be made to last.
	maxLinkTTL = 30 * 24 * time.Hour
)

// userRow is one line of the user list.
type userRow struct {
	Username    string
	DisplayName string
	Email       string
	Enabled     bool
	URL         string
	LastLogin   *time.Time // nil: none on record
	// NoHistory: their successful logins aren't recorded.
	NoHistory bool
}

func newUserRow(snap *identity.Snapshot, u identity.User, lastLogins map[string]time.Time) userRow {
	row := userRow{
		Username: u.Username, DisplayName: u.DisplayNameOrDefault(), Email: u.Email, Enabled: u.Enabled,
		URL:       "/admin/users/" + url.PathEscape(u.Username),
		NoHistory: snap.LoginHistoryDisabled(u.Username),
	}
	if at, ok := lastLogins[u.Username]; ok {
		row.LastLogin = &at
	}
	return row
}

func (h *Handlers) userRows(ctx context.Context) ([]userRow, error) {
	snap := h.Snapshot()
	users := snap.Users
	names := make([]string, 0, len(users))
	for name := range users {
		names = append(names, name)
	}
	slices.Sort(names)
	lastLogins, err := h.AuditLog.LastLogins(ctx, names)
	rows := make([]userRow, len(names))
	for i, name := range names {
		rows[i] = newUserRow(snap, users[name], lastLogins)
	}
	return rows, err
}

type usersPageData struct {
	pageData
	Error string
	Users []userRow
}

// handleUsers serves the "Users" tab.
func (h *Handlers) handleUsers(w http.ResponseWriter, r *http.Request, _ string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	data := usersPageData{pageData: newPageData(h.UI.T(r, "admin.users"), "users", h.ConfigEditorEnabled)}
	var err error
	if data.Users, err = h.userRows(r.Context()); err != nil {
		data.Error = h.UI.T(r, "common.unavailable")
		if h.Logger != nil {
			h.Logger.Error("reading last logins failed", "component", "admin", "error", err)
		}
	}
	h.UI.Render(w, r, usersTmpl, data)
}

// logRow is one line of a user's access log.
type logRow struct {
	At     time.Time
	Event  string
	Detail string
	IP     string
	Device string
	Failed bool
}

type blockRow struct {
	Label string
	Until time.Time
}

type userPageData struct {
	pageData
	userRow
	CSRFToken string
	Result    string
	Error     string

	// Managed: the password is in the YAML, so it can't be changed here.
	Managed   bool
	MinLength int
	Link      string // just created, shown this once
	LinkUntil time.Time

	Blocks   []blockRow
	Sessions web.SessionList

	Log []logRow
	// Older is where the log continues, empty at its end.
	Older string
}

// handleUser serves everything about one user, and what can be done for them:
// as a fragment for the dialog of the user list, or else as a page.
func (h *Handlers) handleUser(w http.ResponseWriter, r *http.Request, admin string) {
	target, ok := h.Snapshot().Users[r.PathValue("username")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	data := userPageData{
		pageData:  newPageData(target.DisplayNameOrDefault(), "users", h.ConfigEditorEnabled),
		CSRFToken: web.IssueCSRFToken(w, r, h.TrustedProxies.IsForwardedHTTPS(r)),
		Managed:   target.PasswordHash != "",
		MinLength: h.Passwords.MinLength(),
	}
	var err error
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if !web.ValidCSRF(r) {
			data.Error = h.UI.T(r, "common.session_expired")
			break
		}
		err = h.manageUser(ctx, r, admin, target, &data)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err == nil {
		err = h.loadUserPage(ctx, r, target, &data)
	}
	if err != nil {
		if h.Logger != nil {
			h.Logger.Error("managing a user failed", "component", "admin", "username", target.Username, "error", err)
		}
		http.Error(w, h.UI.T(r, "common.unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get("X-Requested-With") == "fetch" {
		h.UI.RenderFragment(w, r, userTmpl, data)
		return
	}
	h.UI.Render(w, r, userTmpl, data)
}

// manageUser does what one of the page's forms asks for.
func (h *Handlers) manageUser(ctx context.Context, r *http.Request, admin string, target identity.User, data *userPageData) error {
	by := func(details ...string) string {
		return strings.Join(append(slices.DeleteFunc(details, func(s string) bool { return s == "" }), byPrefix+admin), ", ")
	}
	action := r.FormValue("action")
	if (action == "link" || action == "password") && (data.Managed || !target.Enabled) {
		return nil // the page says so, without these forms
	}
	switch action {
	case "link":
		ttl, ok := linkTTL(r.FormValue("amount"), r.FormValue("unit"))
		if !ok {
			data.Error = h.UI.T(r, "user.link_bad_duration", int(maxLinkTTL/(24*time.Hour)))
			return nil
		}
		link, err := h.Passwords.CreateLink(ctx, target.Username, ttl)
		if err != nil {
			return err
		}
		data.Link, data.LinkUntil = link, time.Now().Add(ttl)
		h.audit(r, target.Username, "admin_reset_link", by())
	case "password":
		password := r.FormValue("password")
		if password != r.FormValue("password_confirm") {
			data.Error = h.UI.T(r, "reset.mismatch")
			return nil
		}
		problem, err := h.Passwords.SetPassword(ctx, r, target.Username, password)
		if err != nil {
			return err
		}
		if problem != "" {
			data.Error = problem
			return nil
		}
		data.Result = h.UI.T(r, "user.password_set")
		h.audit(r, target.Username, "admin_set_password", by())
	case "unblock":
		ips, err := h.AuditLog.RecentIPs(ctx, target.Username)
		if err != nil {
			return err
		}
		if err := h.Blocks.Clear(ctx, target.Username, ips); err != nil {
			return err
		}
		data.Result = h.UI.T(r, "user.unblocked")
		h.audit(r, target.Username, "admin_unblocked", by())
	default:
		event, detail, err := h.Sessions.RevokeFromForm(ctx, r, target.Username)
		if err != nil {
			return err
		}
		if event != "" {
			data.Result = h.UI.T(r, "user.signed_out")
			h.audit(r, target.Username, event, by(detail))
		}
	}
	return nil
}

// linkTTL reads the duration chosen for a reset link.
func linkTTL(amount, unit string) (time.Duration, bool) {
	n, err := strconv.Atoi(amount)
	size := map[string]time.Duration{"minutes": time.Minute, "hours": time.Hour, "days": 24 * time.Hour}[unit]
	if err != nil || size == 0 || n < 1 || n > int(maxLinkTTL/size) {
		return 0, false
	}
	return time.Duration(n) * size, true
}

func (h *Handlers) loadUserPage(ctx context.Context, r *http.Request, target identity.User, data *userPageData) error {
	locale := h.UI.LocaleFor(r)
	username := target.Username

	lastLogins, err := h.AuditLog.LastLogins(ctx, []string{username})
	if err != nil {
		return err
	}
	data.userRow = newUserRow(h.Snapshot(), target, lastLogins)

	if data.Sessions, err = h.Sessions.List(r, locale, username, data.URL, data.CSRFToken); err != nil {
		return err
	}

	ips, err := h.AuditLog.RecentIPs(ctx, username)
	if err != nil {
		return err
	}
	blocks, err := h.Blocks.Active(ctx, username, ips)
	if err != nil {
		return err
	}
	for _, b := range blocks {
		data.Blocks = append(data.Blocks, blockRow{Label: blockLabel(locale, b), Until: b.Until})
	}

	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	events, err := h.AuditLog.List(ctx, username, before, logPageSize+1)
	if err != nil {
		return err
	}
	if len(events) > logPageSize {
		events = events[:logPageSize]
		data.Older = data.URL + "?before=" + strconv.FormatInt(events[logPageSize-1].ID, 10)
	}
	for _, e := range events {
		data.Log = append(data.Log, newLogRow(locale, e))
	}
	return nil
}

func blockLabel(l *i18n.Locale, b auth.Block) string {
	if b.Kind == "ip" {
		return l.T("user.blocked.ip", b.IP)
	}
	return l.T("user.blocked." + b.Kind)
}

// byPrefix precedes the administrator's name in the detail of an event.
const byPrefix = "by "

func newLogRow(l *i18n.Locale, e store.AuditEvent) logRow {
	row := logRow{
		At: e.OccurredAt, Event: translated(l, "audit.event.", e.EventType),
		Failed: strings.HasSuffix(e.EventType, "_failure"),
	}
	if e.SourceIP != nil {
		row.IP = e.SourceIP.String()
	}
	if e.UserAgent != "" {
		row.Device = web.DeviceName(l, e.UserAgent)
	}
	if rest, admin, ok := cutLast(e.Detail, byPrefix); ok && (rest == "" || strings.HasSuffix(rest, ", ")) {
		row.Detail = rest + l.T("audit.by", admin)
	} else {
		row.Detail = translated(l, "audit.detail.", e.Detail)
	}
	return row
}

// translated is s in words, or as it is if there are none for it.
func translated(l *i18n.Locale, prefix, s string) string {
	if t := l.T(prefix + s); t != prefix+s {
		return t
	}
	return s
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}
