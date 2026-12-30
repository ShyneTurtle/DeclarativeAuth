# Contributing

## Local dev setup

This project was developed without a local Go toolchain, using a Docker-based
dev container (WSL on Windows). To reproduce it:

```sh
docker compose -f deploy/dev/docker-compose.dev.yml up -d --build
docker compose -f deploy/dev/docker-compose.dev.yml exec dev go build ./...
```

The dev container includes Go, `staticcheck`, `govulncheck`, and `ldap-utils`, and
is networked with a Postgres and a mailcatcher service (matching what CI
uses). If you have the Go version in `go.mod` or later installed natively, you can of course just work
directly against the repo instead.

> Note: `deploy/demo/docker-compose.yaml` and `deploy/compose/docker-compose.yaml`
> are *different* stacks — they build the production image for manual
> click-through testing (`deploy/demo/`, throwaway) or a homelab-ready
> single-instance deployment (`deploy/compose/`, persistent), rather than a
> Go toolchain dev environment. All three default to different Compose
> project names (derived from their directory), so running one won't
> recreate another's containers.

## Running tests

```sh
# Unit tests (fast, no external services)
go test ./...

# Integration tests (needs Postgres; mailcatcher optional -- reset/admin
# email tests skip themselves if unreachable)
DATABASE_URL="postgres://declarativeauth:declarativeauth@localhost:5432/declarativeauth?sslmode=disable" \
  go test ./test/integration/... -tags=integration
```

## Lint

```sh
gofmt -l .          # must produce no output
go vet ./...
staticcheck ./...   # go install honnef.co/go/tools/cmd/staticcheck@latest
govulncheck ./...   # go install golang.org/x/vuln/cmd/govulncheck@latest
```

All of the above run in CI (`.github/workflows/ci.yaml`) on every push/PR.

## Adding a migration

Add a new `internal/store/migrations/000NN_description.sql` file with
`-- +goose Up` / `-- +goose Down` sections (see existing migrations for the
pattern). Migrations run automatically on `declarativeauth serve` startup,
or standalone via `declarativeauth migrate`; the `Down` part is never run by
DeclarativeAuth itself. The files and the table recording what was applied are
those of [goose](https://github.com/pressly/goose), whose CLI can be used to undo
one: `goose -dir internal/store/migrations postgres "$DATABASE_URL" down`.

## Adding a dependency

Think twice. This is a security-sensitive program that should stay easy to audit
and to keep up to date, so small needs (metrics, QR codes, migrations, watching
files) are covered by our own code. Libraries are for what is easy to get
dangerously wrong or too large to redo: cryptography, WebAuthn, the Postgres
driver, YAML.

## Adding a language

Copy `internal/i18n/locales/en.json` to `<language tag>.json` (e.g. `de.json`)
and translate the values, keeping the `%s`/`%d` placeholders in the same order.
It is picked up automatically. Keys ending in `.one`/`.other` are plural forms;
add `.few`, `.many`... if the language has them. `go test ./internal/i18n` reports
missing or mismatched messages.

## Where things are

```
cmd/declarativeauth   command line
internal/server       starts everything and connects it together
internal/config       reads the YAML files and environment variables
internal/identity     users and groups, nested groups
internal/auth         checks passwords, MFA rules, lockouts
internal/store        Postgres: passwords, sessions, audit log, migrations
internal/ldapserver   LDAP server
internal/oidcserver   OIDC provider
internal/verifyapi    verify API
internal/web          login, password reset, passkeys, account page
internal/admin        admin page, user management, config editor
internal/appshell     page layout shared by web and admin
internal/branding     name, logo, favicon
internal/i18n         translations
internal/mail         sending emails
internal/tls          certificates
internal/totp         authenticator app codes
internal/qr           QR codes
internal/metrics      Prometheus metrics
test/integration      tests with a real database, mail server and LDAP client
deploy/dev            development container
```

LDAP, the web login and the verify API all check passwords through
`internal/auth`, and all take groups from the same `identity.Snapshot`. Keep it that
way, so that they never disagree.

## Code conventions

- No comments explaining *what* code does when names already convey it;
  comments are reserved for non-obvious *why* (see `internal/config/watcher.go`
  for an example — why it polls).
- Every exported identifier gets a doc comment.
- Each `internal/<pkg>` has a package-level doc comment on its main file
  explaining its single responsibility.
