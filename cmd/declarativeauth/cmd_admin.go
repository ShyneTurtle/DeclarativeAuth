package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"declarativeauth/internal/auth"
	"declarativeauth/internal/config"
	"declarativeauth/internal/identity"
	"declarativeauth/internal/store"

	"github.com/jackc/pgx/v5/pgxpool"
)

func runAdmin(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: declarativeauth admin <set-password|hash-password|reset-mfa> [flags]")
	}
	switch args[0] {
	case "set-password":
		return runAdminSetPassword(args[1:])
	case "hash-password":
		return runAdminHashPassword(args[1:])
	case "reset-mfa":
		return runAdminResetMFA(args[1:])
	default:
		return fmt.Errorf("unknown admin subcommand %q", args[0])
	}
}

// accountFlags are the flags of the subcommands that act on a stored account.
type accountFlags struct {
	dsn, username, identityPath *string
	undeclared                  *bool
}

func addAccountFlags(fs *flag.FlagSet) accountFlags {
	return accountFlags{
		dsn:          fs.String("dsn", os.Getenv(config.EnvDatabaseDSN), "Postgres DSN (defaults to $"+config.EnvDatabaseDSN+")"),
		username:     fs.String("username", "", "the user's username (not their email)"),
		identityPath: fs.String("identity-path", defaultIdentityPath(), "identity directory to look the user up in (defaults to $"+config.EnvIdentityPath+")"),
		undeclared:   fs.Bool("undeclared", false, "go ahead even if the user isn't declared (yet), or the identity directory can't be read from here"),
	}
}

// open checks that the user is declared, so that a typo doesn't silently act
// on nobody, and connects to the database. The user is nil if undeclared.
func (f accountFlags) open(ctx context.Context) (*pgxpool.Pool, *identity.User, error) {
	if *f.username == "" || *f.dsn == "" {
		return nil, nil, fmt.Errorf("-username and -dsn (or $%s) are required", config.EnvDatabaseDSN)
	}
	var user *identity.User
	snap, err := config.LoadIdentity(*f.identityPath)
	if err == nil {
		if u, ok := snap.Users[*f.username]; ok {
			user = &u
		} else {
			err = fmt.Errorf("no user %q is declared in %s", *f.username, *f.identityPath)
		}
	}
	if err != nil && !*f.undeclared {
		return nil, nil, fmt.Errorf("%w (use -identity-path to look elsewhere, or -undeclared to skip this check)", err)
	}
	pool, err := store.Open(ctx, *f.dsn, 2, 0)
	return pool, user, err
}

// audit records what was done from the command line. It has been done by now,
// so failing to is only reported.
func (f accountFlags) audit(ctx context.Context, pool *pgxpool.Pool, event string) {
	if err := (&store.AuditStore{Pool: pool}).Write(ctx, store.AuditEvent{Username: *f.username, EventType: event, Detail: "command line"}); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not record this in the audit log:", err)
	}
}

func runAdminSetPassword(args []string) error {
	fs := flag.NewFlagSet("admin set-password", flag.ExitOnError)
	account := addAccountFlags(fs)
	password := fs.String("password", "", "new password (avoid in shell history; prefer an env-var driven wrapper script)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *password == "" {
		return fmt.Errorf("-password is required")
	}
	ctx := context.Background()
	pool, user, err := account.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	if user != nil && user.PasswordHash != "" {
		return fmt.Errorf("%s's password is set declaratively (passwordHash/passwordHashFile in the identity config) -- edit that instead, a Postgres credential here would be ignored", user.Username)
	}

	hasher := &auth.Hasher{Params: auth.DefaultArgon2Params}
	encoded, err := hasher.Hash(*password)
	if err != nil {
		return err
	}
	if err := (&store.AccountStore{Pool: pool}).ChangePassword(ctx, *account.username, encoded, auth.NTHash(*password), false); err != nil {
		return err
	}
	account.audit(ctx, pool, "admin_set_password")
	fmt.Printf("password set for %s, who is now signed out everywhere\n", *account.username)
	return nil
}

// runAdminResetMFA is the way back in for a user who lost the phone with their
// authenticator app.
func runAdminResetMFA(args []string) error {
	fs := flag.NewFlagSet("admin reset-mfa", flag.ExitOnError)
	account := addAccountFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	pool, _, err := account.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	removed, err := (&store.AccountStore{Pool: pool}).ResetMFA(ctx, *account.username)
	if err != nil {
		return err
	}
	if err := (&auth.MFALimiter{Lockouts: &store.LockoutStore{Pool: pool}}).Reset(ctx, *account.username); err != nil {
		return err
	}
	account.audit(ctx, pool, "admin_reset_mfa")
	if removed {
		fmt.Printf("authenticator app removed for %s\n", *account.username)
	} else {
		fmt.Printf("%s had no authenticator app; their MFA attempts were reset\n", *account.username)
	}
	return nil
}

// runAdminHashPassword prints an Argon2id hash for a password without
// touching Postgres or any identity file -- the intended way to compute the
// value for a user's declarative passwordHash field, or the content of a
// Docker/Kubernetes secret referenced via passwordHashFile, entirely
// offline (e.g. in CI when building the secret), replacing the
// init-container-that-runs-admin-set-password pattern.
func runAdminHashPassword(args []string) error {
	fs := flag.NewFlagSet("admin hash-password", flag.ExitOnError)
	password := fs.String("password", "", "password to hash (avoid in shell history; prefer an env-var driven wrapper script)")
	nt := fs.Bool("nt", false, "print the NT hash Samba needs (for ntHash/ntHashFile) instead")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *password == "" {
		return fmt.Errorf("-password is required")
	}
	if *nt {
		fmt.Println(auth.NTHash(*password))
		return nil
	}

	hasher := &auth.Hasher{Params: auth.DefaultArgon2Params}
	encoded, err := hasher.Hash(*password)
	if err != nil {
		return err
	}
	fmt.Println(encoded)
	return nil
}
