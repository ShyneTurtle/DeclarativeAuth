package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"declarativeauth/internal/auth"
	"declarativeauth/internal/identity"

	"sigs.k8s.io/yaml"
)

// configAPIVersion is the apiVersion every recognized declarative config
// file must declare, alongside a recognized "kind" (see loadFile below).
const configAPIVersion = "declarativeauth.io/v1"

// LoadIdentity recursively scans every .yaml/.yml file under dir (skipping
// dotfiles/dot-directories, e.g. Kubernetes ConfigMap/Secret's internal
// "..data" symlink and timestamped backing directories), parses the documents
// carrying a recognized header (apiVersion: declarativeauth.io/v1, kind:
// UserList | GroupList | OIDCClientList), and returns a fully-resolved
// Snapshot. YAML without our apiVersion is ignored, so the identity directory
// can be organized however you like: any file names, nested subdirectories,
// several documents per file, unrelated YAML mixed in. Anything that may be
// ours but can't be understood -- a syntax error, a misspelled kind or field --
// is an error, see readDocuments.
//
// Both users.yaml-equivalent and groups.yaml-equivalent content are
// optional: zero declared groups is fine as long as no user references
// one (see identity.CheckReferences), and zero declared users doesn't fail
// the load at all -- callers (the CLI, the hot-reload watcher) are
// expected to warn about that themselves, since "no one can log in yet" is
// a legitimate transient state (e.g. bootstrapping a fresh deployment)
// rather than a config error.
func LoadIdentity(dir string) (*identity.Snapshot, error) {
	files, err := yamlFilesUnder(dir)
	if err != nil {
		return nil, err
	}

	groups := map[string]identity.Group{}
	users := map[string]identity.User{}
	groupNames, usernames, emails := uniqueNames{}, uniqueNames{}, uniqueNames{}
	oidcClients := map[string]identity.OIDCClient{}
	var rawBytes []byte

	var docs []document
	for _, path := range files {
		d, content, err := readDocuments(path)
		if err != nil {
			return nil, err
		}
		docs = append(docs, d...)
		if len(d) > 0 {
			rawBytes = append(rawBytes, content...)
		}
	}
	var hashFiles []string

	for _, doc := range docs {
		f, b := doc.Source, doc.Raw
		switch doc.Kind {
		case "GroupList":
			var gf GroupFile
			if err := yaml.UnmarshalStrict(b, &gf); err != nil {
				return nil, fmt.Errorf("parsing %s: %w", f, err)
			}
			for _, g := range gf.Groups {
				if err := checkName(g.Name); err != nil {
					return nil, fmt.Errorf("%s: group: %w", f, err)
				}
				if existing, ok := groupNames.add(g.Name, g.Name); !ok {
					return nil, fmt.Errorf("%s: duplicate group name %q (already declared as %q)", f, g.Name, existing)
				}
				customAttr, err := normalizeCustomAttributes(f, fmt.Sprintf("group %q customAttribute", g.Name), g.CustomAttribute)
				if err != nil {
					return nil, err
				}
				userCustomAttr, err := normalizeCustomAttributes(f, fmt.Sprintf("group %q userCustomAttribute", g.Name), g.UserCustomAttribute)
				if err != nil {
					return nil, err
				}
				directUserCustomAttr, err := normalizeCustomAttributes(f, fmt.Sprintf("group %q directUserCustomAttribute", g.Name), g.DirectUserCustomAttribute)
				if err != nil {
					return nil, err
				}
				groups[g.Name] = identity.Group{
					Name:                       g.Name,
					Description:                g.Description,
					MemberOfGroups:             withoutDuplicates(g.MemberOfGroups),
					RequireMFA:                 g.RequireMFA,
					DisableLoginHistory:        g.DisableLoginHistory,
					CustomAttributes:           customAttr,
					UserCustomAttributes:       userCustomAttr,
					DirectUserCustomAttributes: directUserCustomAttr,
				}
			}

		case "UserList":
			var uf UserFile
			if err := yaml.UnmarshalStrict(b, &uf); err != nil {
				return nil, fmt.Errorf("parsing %s: %w", f, err)
			}
			for _, u := range uf.Users {
				if err := checkUsername(u.Username); err != nil {
					return nil, fmt.Errorf("%s: user: %w", f, err)
				}
				if existing, ok := usernames.add(u.Username, u.Username); !ok {
					return nil, fmt.Errorf("%s: duplicate username %q (already declared as %q)", f, u.Username, existing)
				}
				if u.Email != "" {
					if err := checkEmail(u.Email); err != nil {
						return nil, fmt.Errorf("%s: user %q: %w", f, u.Username, err)
					}
					if existing, ok := emails.add(u.Email, u.Username); !ok {
						return nil, fmt.Errorf("%s: duplicate email %q (users %q and %q)", f, u.Email, existing, u.Username)
					}
				}
				enabled := true
				if u.Enabled != nil {
					enabled = *u.Enabled
				}
				passwordHash, hashSourceBytes, err := resolvePasswordHash(dir, f, u)
				if err != nil {
					return nil, err
				}
				rawBytes = append(rawBytes, hashSourceBytes...)
				if u.PasswordHashFile != "" {
					hashFiles = append(hashFiles, secretPath(dir, u.PasswordHashFile))
				}
				ntHash, hashSourceBytes, err := resolveNTHash(dir, f, u)
				if err != nil {
					return nil, err
				}
				rawBytes = append(rawBytes, hashSourceBytes...)
				if u.NTHashFile != "" {
					hashFiles = append(hashFiles, secretPath(dir, u.NTHashFile))
				}
				customAttr, err := normalizeCustomAttributes(f, fmt.Sprintf("user %q customAttribute", u.Username), u.CustomAttribute)
				if err != nil {
					return nil, err
				}
				users[u.Username] = identity.User{
					Username:            u.Username,
					Email:               u.Email,
					FirstName:           u.FirstName,
					Name:                u.Name,
					DisplayName:         u.DisplayName,
					Enabled:             enabled,
					MemberOfGroups:      withoutDuplicates(u.MemberOfGroups),
					MFAEnabled:          u.MFAEnabled,
					DisableLoginHistory: u.DisableLoginHistory,
					PasswordHash:        passwordHash,
					NTHash:              ntHash,
					CustomAttributes:    customAttr,
				}
			}

		case "OIDCClientList":
			var cf OIDCClientFile
			if err := yaml.UnmarshalStrict(b, &cf); err != nil {
				return nil, fmt.Errorf("parsing %s: %w", f, err)
			}
			for _, c := range cf.Clients {
				if err := checkClient(c); err != nil {
					return nil, fmt.Errorf("%s: OIDC client: %w", f, err)
				}
				if _, exists := oidcClients[c.ClientID]; exists {
					return nil, fmt.Errorf("%s: duplicate OIDC clientID %q", f, c.ClientID)
				}
				if len(c.RedirectURIs) == 0 {
					return nil, fmt.Errorf("%s: OIDC client %q has no redirectURIs", f, c.ClientID)
				}
				if !c.Public && c.ClientSecret == "" {
					return nil, fmt.Errorf("%s: confidential OIDC client %q (public: false) must set clientSecret", f, c.ClientID)
				}
				oidcClients[c.ClientID] = identity.OIDCClient{
					ClientID:               c.ClientID,
					RedirectURIs:           c.RedirectURIs,
					PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
					Public:                 c.Public,
					ClientSecret:           c.ClientSecret,
					Scopes:                 c.Scopes,
				}
			}
		}
	}

	// A login form takes either, so an account named like someone else's email
	// would capture their logins.
	for email, owner := range emails {
		if other, taken := usernames[email]; taken && other != owner {
			return nil, fmt.Errorf("username %q is the email address of user %q", other, owner)
		}
	}
	if err := identity.CheckReferences(users, groups); err != nil {
		return nil, err
	}
	if err := identity.DetectCycle(groups); err != nil {
		return nil, err
	}

	flattened := identity.ResolveFlattenedMemberOf(users, groups)
	resolvedUserAttrs, resolvedGroupAttrs, attrConflicts := identity.ResolveCustomAttributes(users, groups, flattened)

	return &identity.Snapshot{
		Users:                    users,
		Groups:                   groups,
		OIDCClients:              oidcClients,
		FlattenedMemberOf:        flattened,
		FlattenedMembers:         identity.ResolveFlattenedMembers(flattened),
		ResolvedUserAttributes:   resolvedUserAttrs,
		ResolvedGroupAttributes:  resolvedGroupAttrs,
		CustomAttributeConflicts: attrConflicts,
		LoadedAt:                 time.Now(),
		SourceHash:               hashBytes(rawBytes),
		PasswordHashFiles:        hashFiles,
	}, nil
}

// IdentityFile is one recognized declarative config file found by
// ListIdentityFiles.
type IdentityFile struct {
	// Path is relative to the identity directory, with forward slashes
	// regardless of OS -- suitable for both display and round-tripping
	// back into ResolveIdentityFile.
	Path string
	// Kind is "UserList", "GroupList", or "OIDCClientList" (that of the first
	// document), or empty if the file is currently broken.
	Kind string
}

// ListIdentityFiles walks dir exactly like LoadIdentity does and returns
// every file that LoadIdentity would actually fold into the Snapshot --
// same recursive discovery, same apiVersion/kind header check -- so
// callers like the admin config editor show precisely "the files this
// server is reading", not a hardcoded users.yaml/groups.yaml/
// oidc-clients.yaml list that stops matching reality the moment someone
// splits or renames a file. Order is stable (sorted by path) across calls.
func ListIdentityFiles(dir string) ([]IdentityFile, error) {
	files, err := yamlFilesUnder(dir)
	if err != nil {
		return nil, err
	}
	var out []IdentityFile
	for _, f := range files {
		// One we can't read is still listed, for the editor to repair it.
		kind := ""
		docs, _, err := readDocuments(f)
		if err == nil && len(docs) == 0 {
			continue
		}
		if len(docs) > 0 {
			kind = docs[0].Kind
		}
		rel, err := filepath.Rel(dir, f)
		if err != nil {
			return nil, err
		}
		out = append(out, IdentityFile{Path: filepath.ToSlash(rel), Kind: kind})
	}
	return out, nil
}

// ResolveIdentityFile validates that relPath (as returned by
// ListIdentityFiles, or typed by an operator into the admin config editor)
// actually resolves to a path inside dir, and returns that absolute path.
// Without this check, a crafted relPath like "../../etc/something" could
// read or write outside the identity directory entirely.
func ResolveIdentityFile(dir, relPath string) (string, error) {
	if relPath == "" {
		return "", fmt.Errorf("empty file path")
	}
	cleaned := filepath.Clean(filepath.FromSlash(relPath))
	if filepath.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid file path %q", relPath)
	}
	return filepath.Join(dir, cleaned), nil
}

// resolvePasswordHash resolves a UserSpec's PasswordHash/PasswordHashFile
// into the hash string identity.User.PasswordHash should carry, plus the
// raw bytes actually read for it. Those raw bytes get folded into the
// overall SourceHash right alongside the containing file's own bytes, so a
// mounted secret's content -- not just the YAML that references it -- is
// part of what determines whether a reload actually changed anything (a
// rotated secret must count as a change even if users.yaml itself didn't).
func resolvePasswordHash(dir, f string, u UserSpec) (hash string, raw []byte, err error) {
	if u.PasswordHash != "" && u.PasswordHashFile != "" {
		return "", nil, fmt.Errorf("%s: user %q sets both passwordHash and passwordHashFile, use only one", f, u.Username)
	}
	if u.PasswordHash != "" {
		if !auth.ValidHashFormat(u.PasswordHash) {
			return "", nil, fmt.Errorf("%s: user %q passwordHash is not a recognized $argon2id$ hash", f, u.Username)
		}
		return u.PasswordHash, []byte(u.PasswordHash), nil
	}
	if u.PasswordHashFile != "" {
		b, err := os.ReadFile(secretPath(dir, u.PasswordHashFile))
		if err != nil {
			return "", nil, fmt.Errorf("%s: user %q passwordHashFile %s: %w", f, u.Username, u.PasswordHashFile, err)
		}
		hash := strings.TrimSpace(string(b))
		if !auth.ValidHashFormat(hash) {
			return "", nil, fmt.Errorf("%s: user %q passwordHashFile %s does not contain a recognized $argon2id$ hash", f, u.Username, u.PasswordHashFile)
		}
		return hash, b, nil
	}
	return "", nil, nil
}

// resolveNTHash is resolvePasswordHash for NTHash/NTHashFile. Its errors leave
// the value out: it may be a mistyped but nearly usable hash.
func resolveNTHash(dir, f string, u UserSpec) (hash string, raw []byte, err error) {
	if u.NTHash != "" && u.NTHashFile != "" {
		return "", nil, fmt.Errorf("%s: user %q sets both ntHash and ntHashFile, use only one", f, u.Username)
	}
	field, value := "ntHash", u.NTHash
	if u.NTHashFile != "" {
		field = "ntHashFile " + u.NTHashFile
		if raw, err = os.ReadFile(secretPath(dir, u.NTHashFile)); err != nil {
			return "", nil, fmt.Errorf("%s: user %q %s: %w", f, u.Username, field, err)
		}
		value = string(raw)
	} else if value == "" {
		return "", nil, nil
	}
	if hash, err = auth.ParseNTHash(value); err != nil {
		return "", nil, fmt.Errorf("%s: user %q %s: %w", f, u.Username, field, err)
	}
	return hash, raw, nil
}

func secretPath(dir, file string) string {
	if filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(dir, file)
}

// reservedAttributeNames are the fixed LDAP attribute names this server
// already emits itself -- every schema field plus every Samba/posix
// attribute internal/ldapserver.UserEntry/GroupEntry can render. A
// declared customAttribute/userCustomAttribute/directUserCustomAttribute
// is not allowed to collide with one of these and silently fight over the
// same wire attribute.
var reservedAttributeNames = map[string]bool{
	"objectclass": true, "uid": true, "cn": true, "givenname": true, "sn": true,
	"mail": true, "memberof": true, "member": true, "description": true,
	"sambasid": true, "sambantpassword": true, "sambaacctflags": true,
	"sambapwdlastset": true, "sambaprimarygroupsid": true, "sambadomainname": true,
	"sambagrouptype": true, "uidnumber": true, "gidnumber": true,
	"homedirectory": true, "loginshell": true, "memberuid": true, "gecos": true,
	"displayname": true,
}

// customAttributeNamePattern matches a syntactically valid LDAP attribute
// description (RFC 4512's "keystring": a letter, then letters/digits/hyphens).
var customAttributeNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)

// normalizeCustomAttributes converts a customAttribute/userCustomAttribute/
// directUserCustomAttribute YAML map -- arbitrary JSON-ish values, since
// sigs.k8s.io/yaml round-trips YAML through encoding/json -- into the
// map[string][]string identity.User/identity.Group actually carry: every
// LDAP attribute is inherently multi-valued, so a scalar is shorthand for
// a one-element list. Rejects anything that can't be represented as an
// LDAP attribute value (a nested map, or a list containing one) and any
// name that isn't syntactically a valid LDAP attribute description or that
// this server already uses for its own schema -- these are structural
// config mistakes, not the kind of ambiguous-but-harmless conflict
// identity.ResolveCustomAttributes handles at merge time, so (like every
// other malformed-declaration error in this file) they fail the whole load
// rather than being dropped and warned about.
func normalizeCustomAttributes(f, context string, raw map[string]interface{}) (map[string][]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[string][]string, len(raw))
	names := uniqueNames{}
	for name, v := range raw {
		if existing, ok := names.add(name, name); !ok {
			return nil, fmt.Errorf("%s: %s: attribute %q is declared twice (also as %q)", f, context, name, existing)
		}
		if !customAttributeNamePattern.MatchString(name) {
			return nil, fmt.Errorf("%s: %s: attribute name %q is not a valid LDAP attribute name (must start with a letter, followed only by letters, digits, or hyphens)", f, context, name)
		}
		if reservedAttributeNames[strings.ToLower(name)] {
			return nil, fmt.Errorf("%s: %s: attribute name %q is reserved (already used by this server's own schema)", f, context, name)
		}
		values, err := customAttributeValueStrings(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: attribute %q: %w", f, context, name, err)
		}
		out[name] = values
	}
	return out, nil
}

// customAttributeValueStrings normalizes one declared value into the
// []string an LDAP attribute's values actually are: a scalar becomes a
// one-element list, a list is normalized element-by-element, and anything
// else (a nested map, a nested list, null) is rejected as unrepresentable.
func customAttributeValueStrings(v interface{}) ([]string, error) {
	list, ok := v.([]interface{})
	if !ok {
		s, err := customAttributeScalarString(v)
		if err != nil {
			return nil, err
		}
		return []string{s}, nil
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("value is an empty list")
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, err := customAttributeScalarString(item)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// customAttributeScalarString formats a single JSON-ish scalar the way it
// would appear as one LDAP attribute value. Numbers are formatted in fixed
// (never scientific) notation, but note this still round-trips through
// float64 (encoding/json's default number representation) -- a value that
// needs exact large-integer precision (an ID longer than ~15 digits) or
// that must keep leading zeros (a phone extension like "0100") should be
// quoted as a YAML string instead of written as a bare number.
func customAttributeScalarString(v interface{}) (string, error) {
	switch val := v.(type) {
	case string:
		return val, nil
	case bool:
		return strconv.FormatBool(val), nil
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64), nil
	default:
		return "", fmt.Errorf("value %v is not representable as an LDAP attribute value (must be a string, number, boolean, or a list of those)", v)
	}
}
