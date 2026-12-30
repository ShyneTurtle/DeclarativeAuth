# Verify API

For a service that asks for the password itself and can't open a browser, such as a
VPN. It checks the password, the authenticator app code, and optionally a group,
in one request.

> Anyone who can reach this API can try passwords. Keep it on your internal network.

1. Set `DECLARATIVEAUTH_VERIFY_SECURE_LISTEN_ADDR=0.0.0.0:9443`. It always uses HTTPS.
2. Create an account for the service, in a group named `credential-verifiers`
   (or the one set in `DECLARATIVEAUTH_VERIFY_CALLER_GROUP`).
3. Send requests with that account's username and password:

```sh
curl -u svc-vpn:its-password https://auth.internal:9443/v1/verify -d '{
  "username": "jsmith",
  "password": "...",
  "code": "123456",
  "group": "vpn-users"
}'
```

`code` is required for users who need a second factor, and ignored for others.
`group` is optional.

| Answer | |
|---|---|
| `200` | `{"ok": true, "username": "jsmith"}` |
| `401` or `403` | `{"ok": false, "reason": "bad_password"}` |

The reason is for your logs. Don't show it to users: it would tell an attacker what
they got right.
