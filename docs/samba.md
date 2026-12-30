# Samba file shares

A Samba server can use DeclarativeAuth for its users and groups.

**Before you start:** Windows file sharing needs a weaker form of the password (an
NT hash). When Samba support is on, anyone who gets hold of that hash can use it
like the password. Only the group you choose can read it.

1. Create a group with one service account in it for Samba, `samba-readers` for
   example.
2. On the Samba server, run `net getlocalsid` and keep the result. It must never
   change afterwards.
3. Configure DeclarativeAuth:

   ```sh
   DECLARATIVEAUTH_LDAP_SAMBA_READERS_GROUP=samba-readers
   DECLARATIVEAUTH_LDAP_SAMBA_DOMAIN_SID=S-1-5-21-...
   DECLARATIVEAUTH_LDAP_SAMBA_DOMAIN_NAME=FILESERVER
   ```

   The name is Samba's `netbios name` (by default, the machine's hostname), or its
   `workgroup` if it is a domain controller.
4. Configure Samba, in `smb.conf`:

   ```ini
   [global]
   netbios name = FILESERVER
   passdb backend = ldapsam:ldaps://auth.example.com
   ldap suffix = dc=example,dc=com
   ldap user suffix = ou=users
   ldap group suffix = ou=groups
   ldap admin dn = uid=svc-samba,ou=users,dc=example,dc=com
   ldap ssl = off
   ```

   `ldap ssl` is about StartTLS, which `ldaps://` doesn't need.
5. Give Samba the service account's password: `smbpasswd -w '...'`
6. Have the machine itself look up users and groups in LDAP, with SSSD or
   `libnss-ldapd`. Without this, Samba can't tell which groups someone is in.
7. Check with `pdbedit -L -v` and `net groupmap list`.

A user shows up in Samba after they log in once or set a password, unless you
declare their hash.

## Declaring the hash

You can also put a user's hash in the YAML. Accounts with a `passwordHash`, such as
a scanner that saves to a share, need this to use Samba:

```sh
declarativeauth admin hash-password -nt -password '...'
```

```yaml
  - username: scanner
    ntHash: "8846F7EAEE8FB117AD06BDD830B7586C"
```

Keep the quotes: a hash made only of digits would be read as a number.

- Anyone who sees this hash can use it like the password. If your YAML is in Git,
  put it in a separate file and name that file in `ntHashFile` instead.
- It only applies to Samba. The password for everything else is still the one the
  user set, or the `passwordHash`.
- It always wins: if the user changes their password, their Samba password stays
  the declared one.
