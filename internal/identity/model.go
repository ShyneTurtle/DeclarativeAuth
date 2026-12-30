// Package identity holds the core, DB-independent domain model: users, groups,
// and their resolved (flattened) group membership.
package identity

import (
	"slices"
	"strings"
	"time"
)

// Group is a declared group, optionally itself a member of parent groups.
type Group struct {
	Name           string
	Description    string
	MemberOfGroups []string
	// RequireMFA, when true, means every member of this group -- direct or
	// transitive, same as any other membership property -- must complete
	// email-based MFA at login. See Snapshot.MFARequiredByDeclaration.
	RequireMFA bool
	// DisableLoginHistory is User.DisableLoginHistory for every member, direct
	// or transitive.
	DisableLoginHistory bool
	// CustomAttributes are arbitrary out-of-schema LDAP attributes set on
	// this group's own entry (e.g. a costCenter code), keyed by attribute
	// name. See UserCustomAttributes/DirectUserCustomAttributes for the
	// variants that target member users' entries instead of this group's
	// own, and ResolveCustomAttributes for how all of these get merged.
	CustomAttributes map[string][]string
	// UserCustomAttributes are custom attributes pushed onto the LDAP entry
	// of every user transitively (flattened) in this group, rather than
	// onto this group's own entry -- e.g. every engineering member getting
	// department: Engineering without declaring it on each user
	// individually. See DirectUserCustomAttributes for the
	// direct-membership-only variant.
	UserCustomAttributes map[string][]string
	// DirectUserCustomAttributes is UserCustomAttributes' direct-membership
	// counterpart: only pushed to users who list this exact group in their
	// own MemberOfGroups, not transitive/nested members.
	DirectUserCustomAttributes map[string][]string
}

// User is a declared user with direct group memberships.
type User struct {
	Username       string
	Email          string
	FirstName      string
	Name           string
	DisplayName    string
	Enabled        bool
	MemberOfGroups []string
	// MFAEnabled declaratively forces email-based MFA on for this specific
	// user, regardless of group membership. This is separate from a user's
	// own self-service MFA preference (stored in Postgres, not here): the
	// declarative flag can only turn MFA on, never override a self-service
	// opt-in off.
	MFAEnabled bool
	// DisableLoginHistory keeps successful logins out of the audit log, for
	// service accounts that log in all day long.
	DisableLoginHistory bool
	// PasswordHash is an optional pre-computed Argon2id hash (config.UserSpec's
	// passwordHash or passwordHashFile, resolved at load time), declared
	// directly instead of set via the CLI or the self-service reset flow.
	// When set, it's the ONLY credential ever checked for this user --
	// Postgres-stored credentials are bypassed entirely (see
	// auth.Authenticator.Authenticate) -- and the self-service reset flow
	// and the CLI's admin set-password both refuse to touch the account,
	// since anything they'd write to Postgres would silently have no effect
	// on login. Intended for accounts that are themselves config-managed
	// (LDAP service/bind accounts, CI users) rather than a person who'd want
	// self-service password changes.
	PasswordHash string
	// NTHash is the declared hash for Samba, uppercase, or empty to use the one
	// derived from the user's password.
	NTHash string
	// CustomAttributes are arbitrary out-of-schema LDAP attributes declared
	// directly on this user (e.g. a phone number), keyed by attribute name.
	// See Group.UserCustomAttributes for the group-pushed equivalent and
	// ResolveCustomAttributes for how conflicts between the two are handled.
	CustomAttributes map[string][]string
}

// DisplayNameOrDefault returns the user's explicit DisplayName if set,
// otherwise "FirstName Name" (whichever half is present), falling back to
// the username if neither is declared. This is the single source of truth
// for the LDAP "cn" attribute and the OIDC "name" claim, so both stay
// consistent.
func (u User) DisplayNameOrDefault() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	switch {
	case u.FirstName != "" && u.Name != "":
		return u.FirstName + " " + u.Name
	case u.FirstName != "":
		return u.FirstName
	case u.Name != "":
		return u.Name
	default:
		return u.Username
	}
}

// OIDCClient is a statically declared OIDC relying party -- no dynamic
// client registration, declared the same way as users/groups: in
// oidc-clients.yaml (optional; absent/empty means no clients registered),
// hot-reloaded along with the rest of the identity Snapshot. The discovery
// documents (/.well-known/openid-configuration, /.well-known/jwks.json) are
// independent of this list and always served regardless.
type OIDCClient struct {
	ClientID     string
	RedirectURIs []string
	// PostLogoutRedirectURIs are the URIs this client may ask to be
	// redirected to after RP-Initiated Logout (see
	// oidcserver.Provider.handleEndSession) -- validated by exact match,
	// same as RedirectURIs, and for the same open-redirect reason.
	PostLogoutRedirectURIs []string
	// Public, when true, marks this a public client (SPA/mobile): no
	// ClientSecret, PKCE required. When false, it's confidential and
	// ClientSecret must be set.
	Public       bool
	ClientSecret string
	// Scopes are the non-standard scopes the client may be granted.
	Scopes []string
}

// Snapshot is an immutable, fully-resolved view of the declarative identity
// config at a point in time. A new Snapshot is built on every successful
// config load/reload and swapped in atomically.
type Snapshot struct {
	Users       map[string]User
	Groups      map[string]Group
	OIDCClients map[string]OIDCClient
	// FlattenedMemberOf is, per user, every group they're transitively a
	// member of -- the LDAP "memberOf" side.
	FlattenedMemberOf map[string][]string
	// FlattenedMembers is the inverse of FlattenedMemberOf: per group,
	// every user transitively in it -- the LDAP "member" side (see
	// ResolveFlattenedMembers).
	FlattenedMembers map[string][]string
	// ResolvedUserAttributes is, per username, the fully merged set of
	// custom LDAP attributes that apply to them -- their own declared
	// User.CustomAttributes, plus every (transitively) member group's
	// UserCustomAttributes, plus every directly-member group's
	// DirectUserCustomAttributes. See ResolveCustomAttributes.
	ResolvedUserAttributes map[string]map[string][]string
	// ResolvedGroupAttributes is, per group name, that group's own declared
	// Group.CustomAttributes -- no merging is needed here, since nothing
	// else ever targets a group's own entry.
	ResolvedGroupAttributes map[string]map[string][]string
	// CustomAttributeConflicts lists every case where a user ended up with
	// the same custom attribute key from more than one declared source
	// (e.g. two groups both push "department" via UserCustomAttributes, or
	// a group's push collides with the user's own CustomAttributes). The
	// conflicting key is dropped from ResolvedUserAttributes for that user
	// rather than guessed at -- see config.LoadIdentity, which treats this
	// as a config mistake worth surfacing loudly (config.Watcher logs each
	// entry) but never a reason to reject a load or leave the server unable
	// to authenticate.
	CustomAttributeConflicts []string
	LoadedAt                 time.Time
	SourceHash               string
	// PasswordHashFiles are the files users' password and NT hashes were read
	// from.
	PasswordHashFiles []string
}

// IsMemberOf reports whether username is (transitively) a member of group.
func (s *Snapshot) IsMemberOf(username, group string) bool {
	for _, g := range s.FlattenedMemberOf[username] {
		if g == group {
			return true
		}
	}
	return false
}

// ActiveUser returns the declared user, provided their account is enabled. It
// is what decides whether anything issued earlier -- a session, a token, a
// pending sign-in -- still works.
func (s *Snapshot) ActiveUser(username string) (User, bool) {
	u, ok := s.Users[username]
	return u, ok && u.Enabled
}

// MFARequiredByDeclaration reports whether username is required to
// complete email-based MFA purely by declarative configuration: either
// their own User.MFAEnabled override, or membership (direct or transitive)
// in any group with Group.RequireMFA set. This does not account for a
// user's own self-service MFA preference, which lives in Postgres, not the
// declarative snapshot -- see auth.MFAPolicy for the combined decision.
func (s *Snapshot) MFARequiredByDeclaration(username string) bool {
	if u, ok := s.Users[username]; ok && u.MFAEnabled {
		return true
	}
	for _, g := range s.FlattenedMemberOf[username] {
		if grp, ok := s.Groups[g]; ok && grp.RequireMFA {
			return true
		}
	}
	return false
}

// LoginHistoryDisabled reports whether username's successful logins are left out
// of the audit log, by their own setting or a group's.
func (s *Snapshot) LoginHistoryDisabled(username string) bool {
	return s.Users[username].DisableLoginHistory || slices.ContainsFunc(s.FlattenedMemberOf[username], func(g string) bool {
		return s.Groups[g].DisableLoginHistory
	})
}

// UsernameForEmail finds the username whose declared email matches (linear
// scan; the identity set is small and this only runs on the reset/setup
// email-lookup path, not the login hot path).
func (s *Snapshot) UsernameForEmail(email string) (string, bool) {
	if email == "" {
		return "", false // not every account has one
	}
	for username, u := range s.Users {
		if strings.EqualFold(u.Email, email) {
			return username, true
		}
	}
	return "", false
}

// ResolveIdentifier maps a user-supplied identifier -- typed into a login
// or password-reset form, so it could be either a username or an email --
// to the canonical username. An exact username match wins first (so a
// username that happens to look like an email still resolves to itself),
// falling back to a declared email match. This is the single place that
// definition lives, shared by every flow that accepts "username or email"
// (login, password reset) so they can never disagree on which account a
// given identifier means.
func (s *Snapshot) ResolveIdentifier(identifier string) (username string, ok bool) {
	if _, exists := s.Users[identifier]; exists {
		return identifier, true
	}
	if u, exists := s.UsernameForEmail(identifier); exists {
		return u, true
	}
	return identifier, false
}
