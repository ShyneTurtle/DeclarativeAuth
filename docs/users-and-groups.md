# Users, groups and OIDC clients

These live in YAML files, in the directory set by
`DECLARATIVEAUTH_IDENTITY_PATH` (default: `/etc/declarativeauth/identity`).
Name and organize the files as you like: every `.yaml` and `.yml` file is read,
subdirectories included. Files without one of our `kind`s are ignored.

Changes apply within about a second, without a restart. If a file has a
mistake, the server logs it and keeps using the last valid version. To check
your files beforehand:

```sh
declarativeauth validate-config -identity-path ./identity
```

## Users

```yaml
apiVersion: declarativeauth.io/v1
kind: UserList
users:
  - username: jsmith
    email: jsmith@example.com
    firstName: Jane
    name: Smith
    enabled: true
    memberOfGroups: [backend-team]
```

| Field | |
|---|---|
| `username` | Required. People can log in with it or with their email. |
| `email` | Needed for password resets and emailed login codes. |
| `firstName`, `name` | First and last name. |
| `displayName` | Full name, if "firstName name" isn't right. |
| `enabled` | `false` blocks the account without deleting it, and hides it from [LDAP](ldap.md). |
| `memberOfGroups` | Groups the user is directly in. |
| `mfaEnabled` | `true` requires a second factor at login. |
| `disableLoginHistory` | `true` stops recording successful logins. |
| `passwordHash`, `passwordHashFile` | See [service accounts](#service-accounts). |
| `ntHash`, `ntHashFile` | Password for Samba file shares, see [Samba](samba.md#declaring-the-hash). |
| `customAttribute` | Extra LDAP attributes, such as a phone number. |

**Setting a password.** The user can go through "Forgot password?" on the login
page. As an administrator, you can also set it yourself, or create a link that
lets them choose it: open the "Users" page and click "Manage" next to their name.
From the command line:

```sh
declarativeauth admin set-password -username jsmith -password '...'
```

**Removing a user** signs them out right away. Their password, passkeys and
authenticator app are deleted 30 days later. If you put the same person back
before that, they get everything back. If you give the username to someone
else (different name or email), that person starts from zero.

## Groups

```yaml
apiVersion: declarativeauth.io/v1
kind: GroupList
groups:
  - name: engineering
  - name: backend-team
    memberOfGroups: [engineering]
```

Everyone in `backend-team` is now in `engineering` too, however deep the
nesting goes. Applications see the complete list of groups.

| Field | |
|---|---|
| `name` | Required. |
| `description` | Shown in LDAP. |
| `memberOfGroups` | Parent groups. |
| `requireMFA` | `true` requires a second factor from all members. |
| `disableLoginHistory` | `true` stops recording the successful logins of all members. |
| `customAttribute` | Extra LDAP attributes on the group itself. |
| `userCustomAttribute` | Extra LDAP attributes on every member. |
| `directUserCustomAttribute` | Same, but only for direct members. |

If two groups give a user different values for the same extra attribute, the
user gets neither and the server logs a warning.

## OIDC clients

One entry per application that uses "Log in with DeclarativeAuth":

```yaml
apiVersion: declarativeauth.io/v1
kind: OIDCClientList
clients:
  - clientID: grafana
    clientSecret: a-long-random-string
    redirectURIs: [https://grafana.example.com/login/generic_oauth]
```

| Field | |
|---|---|
| `clientID` | Required. |
| `redirectURIs` | Required. Where the application receives its users back. Must match exactly. |
| `clientSecret` | Required unless `public` is `true`. |
| `public` | `true` for applications that can't keep a secret, such as a mobile or browser-only app. |
| `postLogoutRedirectURIs` | Where the application may send users after logging out. |
| `scopes` | Scopes allowed besides `openid`, `profile`, `email` and `groups`. |

In the application, enter the address of your server
(`DECLARATIVEAUTH_OIDC_ISSUER`). Most find the rest by themselves. Otherwise, it
is all listed at `/.well-known/openid-configuration`.

## Service accounts

An application that searches LDAP needs an account of its own. Its password can
be declared along with it, so there's no command to run after each install:

```sh
declarativeauth admin hash-password -password '...'
```

Put the result in `passwordHash`, or in a separate file named by
`passwordHashFile` if your YAML is in Git. A path that doesn't start with `/` is
relative to the identity directory. Such a password can only be changed there.

Some applications log in on every request, which fills the login history. With
`disableLoginHistory: true` on the account, or on a group of such accounts, successful
logins are no longer recorded. Failed logins and changes to the account still are.

There are complete examples in [`examples/identity/`](../examples/identity/).
