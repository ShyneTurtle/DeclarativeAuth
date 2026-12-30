# Running it for real

- [Which image to use](#which-image-to-use)
- [HTTPS and LDAPS](#https-and-ldaps)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
- [Kubernetes](#kubernetes)
- [How much CPU and memory](#how-much-cpu-and-memory)
- [Several instances](#several-instances)
- [Monitoring](#monitoring)

Every setting is an environment variable, described in
[`examples/.env.example`](../examples/.env.example).

## Which image to use

`ghcr.io/shyneturtle/declarativeauth` has these tags:

| Tag | What you get |
|---|---|
| `1.2.3` | Exactly that version |
| `v1` | The latest 1.x.x version |
| `latest` | The latest version, even if it is a new major one |
| `preview` | The version published last, release candidates included |

## HTTPS and LDAPS

Each address you set opens a port:

| | Encrypted | Not encrypted |
|---|---|---|
| Web and OIDC | `DECLARATIVEAUTH_OIDC_SECURE_LISTEN_ADDR` | `DECLARATIVEAUTH_OIDC_LISTEN_ADDR` |
| LDAP | `DECLARATIVEAUTH_LDAP_SECURE_LISTEN_ADDR` | `DECLARATIVEAUTH_LDAP_LISTEN_ADDR` |

Give it your certificate with `DECLARATIVEAUTH_TLS_CERT_FILE` and
`DECLARATIVEAUTH_TLS_KEY_FILE`. When the files are renewed, the new certificate is
picked up without a restart. Without a certificate, the server makes a
self-signed one, which is only good for trying things out.

The unencrypted LDAP port still refuses passwords until the client switches to
TLS (StartTLS). To allow them anyway, set `DECLARATIVEAUTH_LDAP_REQUIRE_TLS=false`.

At startup, the server logs a warning for each risky setting.

## Behind a reverse proxy

If nginx, Traefik or Caddy handles HTTPS for you:

1. Set `DECLARATIVEAUTH_OIDC_LISTEN_ADDR=0.0.0.0:8080` and point the proxy to it.
2. Set `DECLARATIVEAUTH_OIDC_ISSUER` to the public address, such as
   `https://auth.example.com`.
3. Have the proxy send `X-Forwarded-For` and `X-Forwarded-Proto`.
4. If the proxy runs on another machine, add its IP range to
   `DECLARATIVEAUTH_NETWORK_TRUSTED_PROXIES`. A proxy on the Docker host is
   trusted already.

If there is no proxy at all, set
`DECLARATIVEAUTH_NETWORK_TRUST_DEFAULT_GATEWAY=false`.

## Kubernetes

[`deploy/kubernetes/`](../deploy/kubernetes/) has everything needed, with a
Postgres cluster managed by [CloudNativePG](https://cloudnative-pg.io/) and
certificates from [cert-manager](https://cert-manager.io/). Go through the files
and replace the example names, addresses and passwords.

The first time, the pods restart once or twice while the database starts. Then set
your administrator's password:

```sh
kubectl exec deploy/declarativeauth -- /declarativeauth admin set-password \
  -username admin -password '...'
```

## How much CPU and memory

The server itself needs about 10 MB. Logins are what costs: passwords are
stored with Argon2id, which is slow and memory-hungry **on purpose**, so that
stolen passwords are hard to crack.

By default, passwords are checked one at a time and others wait their turn.
That is plenty for most setups. If many people or applications log in at the
same moment, raise `DECLARATIVEAUTH_PASSWORD_MAX_CHECKS`, **together with** the CPU
and memory limits:

| `PASSWORD_MAX_CHECKS` | CPU cores | Memory limit | Logins per second |
|---|---|---|---|
| 1 (default) | 1 | 100 MB | about 35 |
| 2 | 2 | 150 MB | about 70 |
| 4 | 4 | 256 MB | about 130 |
| 8 | 8 | 450 MB | about 225 |

These were measured on a recent laptop. Expect less from a small server, but the
proportions stay the same.

- Never set it higher than the number of cores. Two checks sharing one core are
  three times slower than one after the other.
- If you set a memory limit, set `GOMEMLIMIT` to about 80% of it (such as
  `GOMEMLIMIT=80MiB` for 100 MB).
- Too low a CPU limit makes every login slow: with a quarter of a core, one takes
  about half a second.
- What counts is logins at the same moment, not how many users you have. Watch out
  for applications that check the password over LDAP on every request.
- When it can't keep up, logins wait up to 10 seconds, then get "try again". The
  log says `too many simultaneous password checks`.

## Several instances

Run as many as you like on the same Postgres database: sessions, keys and
lockouts are shared. Give them all the same settings and identity files, and
leave the config editor off, since it only changes the files of one instance.

## Monitoring

- `/healthz`: the server is running.
- `/readyz`: it can also reach its database.
- Prometheus metrics, on `DECLARATIVEAUTH_METRICS_LISTEN_ADDR` at `/metrics`. Don't
  expose that port publicly.

Logins, password changes and admin actions are recorded in the `login_audit`
table, with IP addresses. The "Users" page shows them for each user, under "Manage".
To keep that table small:

- Only the last 10,000 entries of each kind (logins, failed logins...) are kept for
  each user. Change it with `DECLARATIVEAUTH_AUDIT_MAX_PER_USER`, `0` for no limit.
- Set `DECLARATIVEAUTH_AUDIT_RETENTION` to also delete entries after some time, such as
  `8760h` for a year.
- For service accounts that log in all day, set
  [`disableLoginHistory`](users-and-groups.md#service-accounts).

Deleting entries makes room for new ones, but doesn't shrink the table on disk. If it
was already large, run `VACUUM FULL login_audit` in Postgres once. Logins may hang while
it runs, so pick a quiet moment.
