package main

import (
	"flag"
	"fmt"
	"os"

	"declarativeauth/internal/config"
)

func runValidateConfig(args []string) error {
	fs := flag.NewFlagSet("validate-config", flag.ExitOnError)
	identityPath := fs.String("identity-path", defaultIdentityPath(), "directory recursively scanned for identity YAML (users/groups/OIDC clients) (defaults to $"+config.EnvIdentityPath+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Ignored, "validate-config ./identity" would report on another directory.
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q: the directory goes in -identity-path", fs.Arg(0))
	}

	snap, err := config.LoadIdentity(*identityPath)
	if err != nil {
		return err
	}

	disabled := 0
	for _, u := range snap.Users {
		if !u.Enabled {
			disabled++
		}
	}
	fmt.Printf("config valid: %d groups, %d users (%d disabled), %d oidc clients\n", len(snap.Groups), len(snap.Users), disabled, len(snap.OIDCClients))
	if len(snap.Users) == 0 {
		fmt.Println("warning: zero users declared -- no one can log in until at least one is declared")
	}
	for _, msg := range snap.CustomAttributeConflicts {
		fmt.Println("warning: custom attribute conflict:", msg)
	}
	return nil
}

func defaultIdentityPath() string {
	if path := os.Getenv(config.EnvIdentityPath); path != "" {
		return path
	}
	return "/etc/declarativeauth/identity"
}
