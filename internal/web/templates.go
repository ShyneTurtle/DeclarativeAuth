package web

import (
	"embed"

	"declarativeauth/internal/appshell"
)

//go:embed templates static
var assetsFS embed.FS

// mustParse is for the narrow pre-login auth pages (login, reset, MFA
// verify, error), which use this package's own "layout" (see
// templates/layout.html).
func mustParse(page string) *appshell.Page {
	return appshell.MustParse(assetsFS, "templates/layout.html", assetsFS, "templates/"+page)
}

// mustParseShell is for pages that belong to the shared tabbed app shell
// (currently just the account page) -- see internal/appshell.
func mustParseShell(page string) *appshell.Page {
	return appshell.MustParse(appshell.FS, "shell.html", assetsFS, "templates/"+page)
}

var (
	loginTmpl        = mustParse("login.html")
	logoutTmpl       = mustParse("logout.html")
	errorTmpl        = mustParse("error.html")
	resetRequestTmpl = mustParse("reset_request.html")
	resetSentTmpl    = mustParse("reset_sent.html")
	resetConfirmTmpl = mustParse("reset_confirm.html")
	homeTmpl         = mustParseShell("home.html")
	mfaVerifyTmpl    = mustParse("mfa_verify.html")
	totpSetupTmpl    = mustParse("totp_setup.html")
)
