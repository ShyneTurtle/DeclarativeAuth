package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"time"

	"declarativeauth/internal/config"
	"declarativeauth/internal/store"
)

// runHealthcheck checks the server running in the same container and exits 0/1
// accordingly. It exists because the runtime image is distroless (no shell, no
// curl/wget), so Docker's HEALTHCHECK -- which can only exec a binary already
// in the image -- has nothing else to call; this doubles as that binary.
//
// With a web listener it asks for /readyz (not /healthz) deliberately: it also
// pings Postgres, so a healthy status actually means "can serve logins", not
// just "process is alive". Without one, it checks that the other listener
// accepts connections and pings Postgres itself.
func runHealthcheck(args []string) error {
	cfg, err := config.LoadServerConfigFromEnv()
	if err != nil {
		return err
	}

	// Prefer the secure listener when both are configured, since that's the
	// one an operator actually cares is healthy in a TLS deployment.
	switch {
	case cfg.OIDC.SecureListenAddr != "":
		return checkReadyz("https", cfg.OIDC.SecureListenAddr)
	case cfg.OIDC.ListenAddr != "":
		return checkReadyz("http", cfg.OIDC.ListenAddr)
	}
	for _, addr := range []string{cfg.LDAP.SecureListenAddr, cfg.LDAP.ListenAddr, cfg.Verify.SecureListenAddr} {
		if addr != "" {
			return checkListener(addr, cfg.Database.DSN)
		}
	}
	return fmt.Errorf("no listener is configured")
}

// localAddr is where to reach, from here, what listens on addr: an address of
// "all of them" is reachable over loopback, a specific one isn't.
func localAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("parsing listen address: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

func checkReadyz(scheme, listenAddr string) error {
	addr, err := localAddr(listenAddr)
	if err != nil {
		return err
	}
	// Self-check: the cert's SAN won't include this address in most
	// deployments, and there's no attacker-in-the-middle position between a
	// process and itself, so skipping verification here is safe and avoids
	// needing the CA bundle at healthcheck time.
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err := client.Get(scheme + "://" + addr + "/readyz")
	if err != nil {
		return fmt.Errorf("readyz check failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz returned %d", resp.StatusCode)
	}
	return nil
}

func checkListener(listenAddr, dsn string) error {
	addr, err := localAddr(listenAddr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listener check failed: %w", err)
	}
	conn.Close()
	pool, err := store.Open(ctx, dsn, 1, 2*time.Second)
	if err != nil {
		return err
	}
	pool.Close()
	return nil
}
