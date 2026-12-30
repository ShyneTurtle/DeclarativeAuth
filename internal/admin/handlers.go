// Package admin is the small, separately-gated operator web UI:
// managing users (as far as they aren't declared: passwords, sessions, access
// log), an SMTP configuration test, a group-inheritance graph view, and
// (feature-flagged, single-instance deployments only) a declarative config
// editor. Every
// route requires the authenticated web session to be a member of the
// configured admin group.
package admin

import (
	"embed"
	"log/slog"
	"net/http"
	"sync"

	"declarativeauth/internal/appshell"
	"declarativeauth/internal/auth"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/mail"
	"declarativeauth/internal/store"
	"declarativeauth/internal/web"
)

//go:embed templates
var templatesFS embed.FS

// mustParse parses page against the shared app shell, the same one
// internal/web uses for the account page.
func mustParse(page string) *appshell.Page {
	return appshell.MustParse(appshell.FS, "shell.html", templatesFS, "templates/"+page)
}

var (
	adminHomeTmpl    = mustParse("admin_home.html")
	configEditorTmpl = mustParse("config_editor.html")
	usersTmpl        = mustParse("users.html")
	userTmpl         = mustParse("user.html")
	forbiddenTmpl    = mustParse("forbidden.html")
)

type pageData struct {
	Title               string
	ConfigEditorEnabled bool
	// Active identifies which top tab to highlight: "users", "admin" (the
	// group graph and the email test) or "config". The "My account" tab is never active from
	// within the admin package -- it always points back to the web app.
	Active string
	// IsAdmin is true on every page but the refusal one -- they are reached only via
	// Handlers.gate, which already requires admin-group membership -- but
	// shell.html (shared with the account page, where this varies per
	// viewer) reads it unconditionally, so it still needs to be set here.
	IsAdmin bool
}

// newPageData is the one place that constructs pageData, so IsAdmin can't
// be forgotten by a future handler the way a bare struct literal would
// allow.
func newPageData(title, active string, configEditorEnabled bool) pageData {
	return pageData{Title: title, ConfigEditorEnabled: configEditorEnabled, Active: active, IsAdmin: true}
}

// Handlers wires the /admin/* surface.
type Handlers struct {
	UI                  *appshell.UI
	Snapshot            func() *identity.Snapshot
	CurrentUser         web.CurrentUserFunc
	AdminGroup          string
	Mail                *mail.Client
	IdentityPath        string
	ConfigEditorEnabled bool
	TrustedProxies      interface {
		IsForwardedHTTPS(r *http.Request) bool
	}

	// What the user list and pages are made of.
	Sessions  *web.SessionManager
	Passwords *web.ResetHandlers
	AuditLog  *store.AuditStore
	Blocks    *auth.Blocks

	OnSMTPTest func(success bool)
	// Audit records what an administrator did, see web.SignIn.RecordAudit.
	Audit func(r *http.Request, username, event, detail string)

	Logger *slog.Logger

	saving sync.Mutex
}

func (h *Handlers) audit(r *http.Request, username, event, detail string) {
	if h.Audit != nil {
		h.Audit(r, username, event, detail)
	}
}

// NewMux builds the http.ServeMux for /admin/*, with every route gated
// behind admin-group membership.
func (h *Handlers) NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", h.gate(h.handleAdmin))
	mux.HandleFunc("/admin/smtp-test", h.gate(h.handleAdmin))
	mux.HandleFunc("/admin/graph", h.gate(h.handleAdmin))
	mux.HandleFunc("/admin/users", h.gate(h.handleUsers))
	mux.HandleFunc("/admin/users/{username}", h.gate(h.handleUser))
	if h.ConfigEditorEnabled {
		// File identity is a path relative to h.IdentityPath, discovered
		// dynamically (see config.ListIdentityFiles) rather than a fixed
		// users/groups/oidc-clients enum, matching how LoadIdentity itself
		// finds config -- any file name, any nesting. {file...} captures
		// the rest of the path, slashes included.
		mux.HandleFunc("/admin/config", h.gate(h.handleConfigIndex))
		mux.HandleFunc("/admin/config/validate", h.gate(h.handleConfigValidate))
		mux.HandleFunc("/admin/config/edit/{file...}", h.gate(h.handleConfigEdit))
		mux.HandleFunc("/admin/config/save/{file...}", h.gate(h.handleConfigSave))
		mux.HandleFunc("/admin/config/download/{file...}", h.gate(h.handleConfigDownload))
	}
	return mux
}

func (h *Handlers) gate(next func(w http.ResponseWriter, r *http.Request, username string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username, ok := h.CurrentUser(r)
		if !ok {
			http.Redirect(w, r, "/login?return_to="+r.URL.Path, http.StatusSeeOther)
			return
		}
		if !h.Snapshot().IsMemberOf(username, h.AdminGroup) {
			// IsAdmin stays false, so the shell shows no admin tabs.
			h.UI.RenderStatus(w, r, http.StatusForbidden, forbiddenTmpl, pageData{Title: h.UI.T(r, "admin.forbidden_title")})
			return
		}
		next(w, r, username)
	}
}
