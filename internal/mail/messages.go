package mail

import (
	"html"
	"time"

	"declarativeauth/internal/i18n"
)

// SendReset sends a password reset/setup email containing link, which
// expires after ttl.
func (c *Client) SendReset(l *i18n.Locale, to, link string, ttl time.Duration) error {
	intro := l.T("mail.reset_intro", c.Config.AppName)
	expires := l.T("mail.reset_expires", l.Duration(ttl))
	text := l.T("mail.hello") + "\n\n" + intro + "\n\n" +
		l.T("mail.reset_link") + "\n" + link + "\n\n" +
		expires + "\n\n" + l.T("mail.reset_ignore") + "\n"
	body := paragraph(html.EscapeString(l.T("mail.hello"))) +
		paragraph(html.EscapeString(intro)) +
		paragraph(`<a href="`+html.EscapeString(link)+`">`+html.EscapeString(l.T("mail.reset_link"))+`</a>`) +
		paragraph(html.EscapeString(expires)) +
		paragraph(html.EscapeString(l.T("mail.reset_ignore")))
	return c.send("reset", to, l.T("mail.reset_subject", c.Config.AppName), text, body)
}

// SendMFACode emails a one-time email-MFA verification code, sent after a
// successful password login for any account that requires (or has
// self-enabled) email-based MFA.
func (c *Client) SendMFACode(l *i18n.Locale, to, code string) error {
	intro := l.T("mail.code")
	return c.send("mfa", to, l.T("mail.code_subject", c.Config.AppName),
		intro+" "+code,
		paragraph(html.EscapeString(intro)+" <strong>"+html.EscapeString(code)+"</strong>"))
}

// SendTest sends a fixed-content test email, used by the admin UI's SMTP
// test page to verify SMTP configuration without needing a real reset flow.
func (c *Client) SendTest(l *i18n.Locale, to string) error {
	msg := l.T("mail.test", c.Config.AppName)
	return c.send("test", to, l.T("mail.test_subject", c.Config.AppName), msg, paragraph(html.EscapeString(msg)))
}

func paragraph(inner string) string { return "<p>" + inner + "</p>\n" }
