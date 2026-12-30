# Passwords, MFA and passkeys

## Second factor

A user needs a second factor if any of these is true:

- one of their groups has `requireMFA: true`;
- they have `mfaEnabled: true`;
- they turned it on themselves, on their account page.

By default, it is a code sent by email.

**Authenticator apps** (Aegis, Google Authenticator...) are available once you set
an encryption key:

```sh
DECLARATIVEAUTH_TOTP_ENCRYPTION_KEY=   # paste the output of: openssl rand -hex 32
```

Keep that key safe. If it changes, everyone has to set up their app again.
Users who need a second factor are then asked to set up an app the next time
they log in.

**Someone lost their phone?** They can still have a code emailed to them when
logging in, and set up a new app from their account page. After a password reset
though, only the app is accepted, because the reset link itself came by email. To
remove the app from their account:

```sh
declarativeauth admin reset-mfa -username jsmith
```

## Passkeys

Users add passkeys on their account page, then log in without a password. A
passkey unlocked with a fingerprint, face or PIN is enough by itself. For one that
isn't, users with MFA are still asked for a code.

Passkeys are tied to your domain name: if it changes, they stop working.

## Seeing and ending sessions

The account page lists the browsers and apps a user is logged in with, and can sign
them out. Administrators can do the same for anyone from the "Users" page.

Signing out an app stops it from renewing its access, but the app decides how long
its own session lasts after that.

## Password rules

`DECLARATIVEAUTH_PASSWORD_POLICY_MIN_LENGTH` (default 8) and
`DECLARATIVEAUTH_PASSWORD_POLICY_MIN_STRENGTH` (0 to 4, default 2).

## Blocking repeated attempts

This is **off by default**, because it can be turned against you: anyone who
knows a username can lock that person out by failing on purpose. To turn it on,
set `DECLARATIVEAUTH_RATE_LIMIT_THRESHOLD` (failures per user) or
`DECLARATIVEAUTH_RATE_LIMIT_IP_THRESHOLD` (failures per IP address).

To let someone back in right away, open the "Users" page, click "Manage" next to their
name, then "Clear login limits". This also unblocks the addresses they tried from in
the last day.

Some limits are always on: attempts at guessing MFA codes, login code emails, and
password reset emails (5 per hour for each user).

## Emails

Emails carry reset links and login codes, so they are only sent through a mail
server that supports encryption. A mail server in a container next to this one
is exempt. For another one on a network you trust, set
`DECLARATIVEAUTH_SMTP_REQUIRE_TLS=false`.

You can send a test email from the admin page.
