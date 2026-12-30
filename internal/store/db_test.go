package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReloadCertificates(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ca.crt")
	writeCA := func(serial int64) *x509.CertPool {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ca := &x509.Certificate{SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		content := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(content)
		return pool
	}

	first := writeCA(1)
	dsn := "postgres://u:p@db-1,db-2/x?sslmode=verify-full&pool_max_conns=3&sslrootcert=" + filepath.ToSlash(file)
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	reload := reloadCertificates(dsn)
	check := func(when string, want *x509.CertPool) {
		t.Helper()
		conn := cfg.ConnConfig.Copy()
		if err := reload(context.Background(), conn); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if !conn.TLSConfig.RootCAs.Equal(want) || conn.TLSConfig.ServerName != "db-1" {
			t.Errorf("%s: wrong CA or name for the first host", when)
		}
		if len(conn.Fallbacks) != 1 || !conn.Fallbacks[0].TLSConfig.RootCAs.Equal(want) || conn.Fallbacks[0].TLSConfig.ServerName != "db-2" {
			t.Errorf("%s: wrong CA or name for the second host", when)
		}
	}
	check("at first", first)
	check("once renewed", writeCA(2))
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	check("while missing", first)
}
