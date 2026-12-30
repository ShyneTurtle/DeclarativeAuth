# Connecting an application over LDAP

The directory is read-only. With `DECLARATIVEAUTH_LDAP_BASE_DN=dc=example,dc=com`,
enter this in your application:

| Setting | Value |
|---|---|
| Address | `ldaps://auth.example.com:636` |
| Bind DN | `uid=svc-myapp,ou=users,dc=example,dc=com` |
| User base | `ou=users,dc=example,dc=com` |
| User filter | `(&(objectClass=person)(uid=%s))` |
| Group base | `ou=groups,dc=example,dc=com` |
| Group filter | `(&(objectClass=groupOfNames)(member=%s))` |
| Unique ID | `entryUUID` |

`%s` is where the application puts the username or the user's DN; it may use
another placeholder, such as `{0}`. The bind DN is an account for the
application itself, see
[service accounts](users-and-groups.md#service-accounts).

**To only let in a group**, use this user filter. It includes members of nested
groups:

```
(&(objectClass=person)(uid=%s)(memberOf=cn=myapp-users,ou=groups,dc=example,dc=com))
```

**To log in with either a username or an email:**

```
(&(objectClass=person)(|(uid=%s)(mail=%s)))
```

**To leave out disabled users** from a user list, add `(!(nsAccountLock=TRUE))`.
They can't log in either way.

## Attributes

| Users | |
|---|---|
| `uid` | Username |
| `cn`, `displayName` | Full name |
| `givenName`, `sn` | First and last name |
| `mail` | Email |
| `memberOf` | All groups, including through nesting |

| Groups | |
|---|---|
| `cn` | Name |
| `description` | Description |
| `member` | All members, including through nesting |

[Custom attributes](users-and-groups.md) are added to these. A few more are only
returned when asked for by name, or with `+`:

| | |
|---|---|
| `entryUUID` | An ID computed from the username or group name. It changes if you rename them. |
| `entryDN` | The entry's own DN |
| `nsAccountLock` | `TRUE` for disabled users |

## What is supported

- Logging in with a DN, a username or an email, and a password. No SASL.
- All standard search filters, and Active Directory's nested group filter
  (`memberOf:1.2.840.113556.1.4.1941:=`).
- Compare, "Who am I?", StartTLS and paged results.
- No changes: users can't change their password over LDAP.

LDAP logins only check the password. To also check a code from an authenticator
app, for a VPN for example, use the [verify API](verify-api.md).

## Trying it out

```sh
ldapsearch -x -H ldaps://auth.example.com \
  -D uid=svc-myapp,ou=users,dc=example,dc=com -W \
  -b dc=example,dc=com "(uid=jsmith)" "*" "+"
```
