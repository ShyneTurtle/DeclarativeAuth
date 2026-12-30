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

A user shows up in Samba after they log in once or set a password. Accounts with
a `passwordHash` in the YAML can't use Samba.
