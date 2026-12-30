package server

import (
	"context"
	stdtls "crypto/tls"
	"log/slog"
	"net"

	"declarativeauth/internal/config"
	"declarativeauth/internal/metrics"
	dtls "declarativeauth/internal/tls"
)

// buildTLSConfig resolves the effective cert/key source for a TLS-terminating
// listener: a listener-specific cert/key pair if set; the shared top-level
// cert/key pair; or an ephemeral self-signed dev cert as a last resort. Only
// called for a listener whose secure address is actually set (see
// LDAPConfig.SecureListenAddr / OIDCConfig.SecureListenAddr) -- a plaintext
// listener never calls this and reverse-proxy-TLS-termination mode is simply
// not calling it at all. When file-backed, a hot-rotation watcher goroutine
// is started, stopping when ctx is cancelled. name identifies the listener in
// the certificate expiry metric.
func buildTLSConfig(ctx context.Context, name string, top config.TLSConfig, listener config.TLSListenerConfig, logger *slog.Logger, reg *metrics.Registry) (*stdtls.Config, error) {
	certFile, keyFile := listener.CertFile, listener.KeyFile
	if certFile == "" {
		certFile = top.CertFile
	}
	if keyFile == "" {
		keyFile = top.KeyFile
	}

	var src *dtls.Source
	var err error
	if certFile == "" || keyFile == "" {
		if logger != nil {
			logger.Warn("self-signed certificate in use, not for production", "component", "tls")
		}
		src, err = dtls.NewSelfSignedSource()
	} else {
		src, err = dtls.NewSource(certFile, keyFile)
		if err == nil {
			go src.Watch(ctx, certFile, keyFile, logger)
		}
	}
	if err != nil {
		return nil, err
	}
	if reg != nil {
		reg.OnCollect(func() { reg.TLSCertExpiry.Set(float64(src.Expiry().Unix()), name) })
	}
	return src.Config(parseMinVersion(top.MinVersion)), nil
}

// parseMinVersion maps the config's tls.minVersion string ("1.2" or "1.3")
// to the crypto/tls constant; an unset value returns 0, which Source.Config
// treats as its own default (TLS 1.2). Others are refused at startup.
func parseMinVersion(v string) uint16 {
	switch v {
	case "1.3":
		return stdtls.VersionTLS13
	case "1.2":
		return stdtls.VersionTLS12
	default:
		return 0
	}
}

func listenLDAP(addr string, tlsConfig *stdtls.Config) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tlsConfig != nil {
		return stdtls.NewListener(ln, tlsConfig), nil
	}
	return ln, nil
}
