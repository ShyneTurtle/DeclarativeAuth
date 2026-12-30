// Package tls loads and hot-rotates the certificate used to terminate
// HTTPS and LDAPS, with a self-signed dev fallback. Both listeners share one
// certificate pair by default.
package tls

import (
	"crypto/tls"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Source serves the current certificate via GetCertificate, so rotation
// (Watcher) never requires rebuilding a listener's tls.Config.
type Source struct {
	cert atomic.Pointer[tls.Certificate]

	selfSigned bool
	renewing   sync.Mutex
}

// NewSource loads an initial cert/key pair from disk.
func NewSource(certFile, keyFile string) (*Source, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading TLS cert/key: %w", err)
	}
	s := &Source{}
	s.cert.Store(&cert)
	return s, nil
}

// NewSelfSignedSource generates and serves an ephemeral, dev-only cert.
func NewSelfSignedSource() (*Source, error) {
	cert, err := generateSelfSigned()
	if err != nil {
		return nil, err
	}
	s := &Source{selfSigned: true}
	s.cert.Store(cert)
	return s, nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (s *Source) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s.selfSigned && time.Until(s.Expiry()) < selfSignedRenewal {
		s.renewing.Lock()
		defer s.renewing.Unlock()
		if time.Until(s.Expiry()) < selfSignedRenewal { // not renewed while waiting
			cert, err := generateSelfSigned()
			if err != nil {
				return nil, err
			}
			s.cert.Store(cert)
		}
	}
	return s.cert.Load(), nil
}

// Expiry is when the certificate currently served stops being valid.
func (s *Source) Expiry() time.Time {
	if leaf := s.cert.Load().Leaf; leaf != nil {
		return leaf.NotAfter
	}
	return time.Time{}
}

// Reload re-reads the cert/key pair from disk and atomically swaps it in.
// On failure, the previous cert keeps serving (mirrors the identity-config
// reload safety model).
func (s *Source) Reload(certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	s.cert.Store(&cert)
	return nil
}

// Config builds a *tls.Config backed by this Source.
func (s *Source) Config(minVersion uint16) *tls.Config {
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}
	return &tls.Config{
		GetCertificate: s.GetCertificate,
		MinVersion:     minVersion,
	}
}
