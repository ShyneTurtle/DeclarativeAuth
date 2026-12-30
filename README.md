# DeclarativeAuth

A lightweight authentication server where **who exists is a file, not a
database row**. You declare users, groups (with recursive group
inheritance), and OIDC clients in hot-reloaded YAML files; DeclarativeAuth 
exposes that identity through both an LDAP server and an OIDC provider, so any
downstream system can authenticate against it. Postgres is used for dynamic
data: password hashes, sessions, password-reset tokens, audit history, and
brute-force lockouts. The process configuration is done through env variables.

```
              users.yaml / groups.yaml   (declarative, hot-reloaded, "who exists")
                        |
                        v
                 DeclarativeAuth  <----->  Postgres  (password hashes, sessions, logs)
                   /    |     \
                  /     |      \
              LDAP    OIDC    web login/reset page
             server  provider  (+ small admin UI)
```

## Why this exists

Managing users using a UI is nice & pretty, until you need to do something with that data.

Config file can be versioned, edited, generated, shared however you like - it's just files, not database records.

This is a lightweight & secure alternative to hard to heavy (authentik), hard to maintain (kanidm) or basic (lldap) auth systems.

## Features

- **Declarative identity**: YAML, hot-reloaded, with recursive group
  inheritance (diamond-safe, cycle-detected). A user who is removed or disabled
  is signed out right away.
- **Single static binary**, ~27MB container image, a few MB of RSS at idle.
- **Passkey (WebAuthn) support**, including autofill: browsers and password
  managers suggest passkeys right in the username field.
  One unlocked with a fingerprint, face or PIN signs in directly; others still
  go through MFA if the account has it.
- **Your branding**: name, logo and favicon, see [Your name and logo](#your-name-and-logo).
- **Translated** pages and emails (English, French).
- **Username or email, interchangeably**, both resolve to the same account.
- **OIDC provider**: authorization code + PKCE, refresh token rotation with
  reuse detection, `client_credentials` for service clients, token
  introspection/revocation (RFC 7662/7009), RP-Initiated Logout, CORS on the
  public-client endpoints, and Postgres-backed signing keys (ES256 or RS256)
  that rotate automatically and work across replicas
- **LDAP v3 server** (read-only: bind, search, compare) with fully flattened
  `memberOf`, so LDAP-only clients don't need to understand nested groups.
- **Insecure-configuration guards**: the browser refuses to submit any password 
  field at all when the page wasn't loaded over a secure connection. 
  The server logs an explicit warning at startup for insecure configurations.
- **SMTP-based password reset & MFA**: configurable minimum length & strength
  policy, group & per-user enforceable MFA (users can still opt in even when
  not enforced, but they can't opt out if they are).
- **Authenticator-app (TOTP) second factor**: opt-in via
  `DECLARATIVEAUTH_TOTP_ENCRYPTION_KEY`, see [MFA](docs/login-security.md#second-factor).
- **Persisted brute-force backoff**, shared across LDAP and OIDC/web login,
  opt-in (disabled by default -- a hard lockout is itself a DoS lever; see
  `DECLARATIVEAUTH_RATE_LIMIT_THRESHOLD` in `examples/.env.example`).
- **Environment-variable configuration**
- **Hardened password storage**: Argon2id.
- **Reverse-proxy aware**: correct client IP/scheme handling for rate
  limiting and audit logs when deployed behind a load balancer.
- **Observability**: Prometheus metrics, structured JSON logs, `/healthz` and `/readyz`.
- **Admin UI** (gated by a group setting): see users and their access log, reset
  passwords, lift login limits, sign people out, send test emails, view the
  group-inheritance graph, and optionally edit/save the declarative files from the browser
  (can be disabled, single-instance deployments only (might change in the future)).

## Demo: Try it out

```sh
docker compose -f deploy/demo/docker-compose.yaml up -d --build
```

This spins up DeclarativeAuth, Postgres and a
[mailcatcher](https://mailcatcher.me/) (so you can see password-reset
emails without a real SMTP server) using the example identity in
[`examples/identity/`](examples/identity/), no persistence, unsecure listeners,
nothing to configure. It is only reachable from the computer it runs on. See [`deploy/demo/`](deploy/demo/):

| What | Where |
|---|---|
| Home page (name/email, passkeys) | http://localhost:8080/ |
| Login page | http://localhost:8080/login |
| Password reset | http://localhost:8080/reset |
| Admin UI | http://localhost:8080/admin |
| Caught emails (mailcatcher) | http://localhost:1080 |
| Prometheus metrics | http://localhost:9090/metrics |
| LDAP | `ldap://localhost:1389` |

The example identity declares users but no passwords.
You can either use the forgot password form, or set one via CLI:

```sh
docker compose -f deploy/demo/docker-compose.yaml exec declarativeauth \
  /declarativeauth admin set-password \
  -username jsmith -password Secret123!
```

Then log in at http://localhost:8080/login with `jsmith` / `Secret123!`,
or query LDAP directly:

```sh
ldapsearch -x -H ldap://localhost:1389 \
  -D uid=jsmith,ou=users,dc=example,dc=com -w Secret123! \
  -b ou=users,dc=example,dc=com "(memberOf=cn=engineering,ou=groups,dc=example,dc=com)" uid memberOf
```

## Run your own

With Docker Compose, on a home server for example:

1. **Get the files.** Copy the [`deploy/compose/`](deploy/compose/) directory to your
   server, and go into it.

2. **Edit the settings.** Copy `.env.example` to `.env`, then change:
   - the database password;
   - `DECLARATIVEAUTH_OIDC_ISSUER`, the exact address people will use:
     `https://auth.example.com:8443`, or without the port if you put a reverse proxy
     in front;
   - `DECLARATIVEAUTH_LDAP_BASE_DN`, such as `dc=example,dc=com`;
   - your mail server (`DECLARATIVEAUTH_SMTP_...`). The first login needs it, as
     administrators get a code by email.

3. **Declare yourself.** In `identity/users.yaml`, put your own email address on the
   `admin` user.

4. **Start it**, and choose your password:

   ```sh
   docker compose up -d
   docker compose exec declarativeauth \
     /declarativeauth admin set-password -username admin -password '...'
   ```

5. **Log in** at the address from step 2. Your browser warns about the
   certificate until you [add your own](docs/deployment.md#https-and-ldaps) or use a
   [reverse proxy](docs/deployment.md#behind-a-reverse-proxy).

Next, [add users and groups](docs/users-and-groups.md), then connect your
applications.

For Kubernetes, start from [`deploy/kubernetes/`](deploy/kubernetes/).

## Documentation

| | |
|---|---|
| [Users, groups and OIDC clients](docs/users-and-groups.md) | Everything that goes in the YAML files |
| [Running it for real](docs/deployment.md) | Certificates, reverse proxy, Kubernetes, CPU and memory, monitoring |
| [Passwords, MFA and passkeys](docs/login-security.md) | Who needs a second factor, lost phones, blocking attackers |
| [Applications over LDAP](docs/ldap.md) | What to enter in the application, attributes, filters |
| [Samba file shares](docs/samba.md) | |
| [Verify API](docs/verify-api.md) | For VPNs and other services without a browser |
| [All settings](examples/.env.example) | Every environment variable, with its default |

## Your name and logo

```sh
DECLARATIVEAUTH_BRANDING_NAME=Example Corp
DECLARATIVEAUTH_BRANDING_LOGO_FILE=/branding/logo.svg
```

The files must be mounted into the container. A favicon and a separate logo for
dark mode can be set too. Pages are in English or French, depending on the
visitor's browser; [adding a language](CONTRIBUTING.md#adding-a-language) takes one
file.

## Commands

```
declarativeauth serve                 run the server
declarativeauth validate-config       check your YAML files
declarativeauth migrate               update the database (serve also does it)
declarativeauth admin set-password    set someone's password
declarativeauth admin reset-mfa       remove someone's authenticator app
declarativeauth admin hash-password   make a hash to put in a YAML file
```

Add `-h` to any of them for its options.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see
[SECURITY.md](SECURITY.md).
