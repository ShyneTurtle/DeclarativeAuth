package config

import (
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"unicode"

	"declarativeauth/internal/store"
)

// checkName rejects names that would be ambiguous or break one of the formats
// they end up in: LDAP DNs, logs, HTTP headers and forms.
func checkName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("empty name")
	case strings.TrimSpace(name) != name:
		return fmt.Errorf("name %q starts or ends with a space", name)
	case strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return fmt.Errorf("name %q contains an invisible character", name)
	case strings.HasPrefix(name, "#") || strings.ContainsAny(name, `,=+<>;"\`):
		return fmt.Errorf("name %q contains a character with a special meaning in LDAP (one of , = + < > ; \" \\ or a leading #)", name)
	}
	return nil
}

func checkUsername(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if strings.ContainsAny(name, " :/") {
		return fmt.Errorf("username %q contains a space, a colon or a slash", name)
	}
	// The limit passkeys set on a user's identifier.
	if len(name) > 64 {
		return fmt.Errorf("username %q is longer than 64 bytes", name)
	}
	return nil
}

func checkEmail(email string) error {
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return fmt.Errorf("%q is not a plain email address", email)
	}
	return nil
}

func checkClient(c OIDCClientSpec) error {
	if err := checkName(c.ClientID); err != nil {
		return err
	}
	if c.ClientID == store.WebClientID {
		return fmt.Errorf("clientID %q is reserved", c.ClientID)
	}
	if c.Public && c.ClientSecret != "" {
		return fmt.Errorf("%q is public, so it can't have a clientSecret", c.ClientID)
	}
	for _, list := range [][]string{c.RedirectURIs, c.PostLogoutRedirectURIs} {
		for _, uri := range list {
			u, err := url.Parse(uri)
			if err != nil || u.Scheme == "" || strings.Contains(uri, "#") {
				return fmt.Errorf("%q: redirect URI %q must be absolute and have no fragment", c.ClientID, uri)
			}
			switch strings.ToLower(u.Scheme) {
			case "javascript", "data", "vbscript":
				return fmt.Errorf("%q: redirect URI %q would run a script", c.ClientID, uri)
			}
		}
	}
	for _, s := range c.Scopes {
		if s == "" || strings.ContainsFunc(s, unicode.IsSpace) {
			return fmt.Errorf("%q: invalid scope %q", c.ClientID, s)
		}
	}
	return nil
}

// uniqueNames detects names that only differ by case. LDAP ignores case, and
// people don't expect "Alice" and "alice" to be two accounts.
type uniqueNames map[string]string

func (u uniqueNames) add(name, owner string) (existing string, ok bool) {
	key := strings.ToLower(name)
	if existing, taken := u[key]; taken {
		return existing, false
	}
	u[key] = owner
	return "", true
}

// withoutDuplicates keeps the first of each value.
func withoutDuplicates(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
