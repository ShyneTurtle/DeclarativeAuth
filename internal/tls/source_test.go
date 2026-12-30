package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writePair(t *testing.T, dir string) time.Time {
	t.Helper()
	cert, err := generateSelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"tls.crt": {Type: "CERTIFICATE", Bytes: cert.Certificate[0]},
		"tls.key": {Type: "PRIVATE KEY", Bytes: key},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cert.Leaf.NotAfter
}

func TestSelfSignedCertificateIsRenewedBeforeItExpires(t *testing.T) {
	s, err := NewSelfSignedSource()
	if err != nil {
		t.Fatal(err)
	}
	first := s.cert.Load()
	if left := time.Until(s.Expiry()); left < 300*24*time.Hour {
		t.Fatalf("certificate only lasts %s", left)
	}
	if got, _ := s.GetCertificate(nil); got != first {
		t.Fatal("certificate was replaced for no reason")
	}
	old := *first
	leaf := *first.Leaf
	leaf.NotAfter = time.Now().Add(24 * time.Hour)
	old.Leaf = &leaf
	s.cert.Store(&old)
	got, err := s.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if time.Until(got.Leaf.NotAfter) < 300*24*time.Hour {
		t.Fatal("a certificate about to expire was not renewed")
	}
}

func TestWatchReloadsCertificate(t *testing.T) {
	dir := t.TempDir()
	writePair(t, dir)
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	s, err := NewSource(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	before := s.cert.Load()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.watch(ctx, crt, key, nil, 5*time.Millisecond)
	time.Sleep(20 * time.Millisecond)

	// Half of the change: the old pair must keep being served.
	other := t.TempDir()
	writePair(t, other)
	move := func(name string) {
		if err := os.Rename(filepath.Join(other, name), filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	move("tls.crt")
	time.Sleep(50 * time.Millisecond)
	if s.cert.Load() != before {
		t.Fatal("loaded a certificate that doesn't match its key")
	}
	move("tls.key")
	var now *tls.Certificate
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if now = s.cert.Load(); now != before {
			return
		}
	}
	t.Fatal("renewed certificate was never loaded")
}
