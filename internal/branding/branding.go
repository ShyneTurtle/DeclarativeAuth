// Package branding loads the operator's name, logo and favicon and serves the
// images, falling back to DeclarativeAuth's own when they aren't configured.
package branding

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"

	"declarativeauth/internal/config"
)

// DefaultName is shown when no brand name is configured.
const DefaultName = "DeclarativeAuth"

// maxAssetSize keeps a mistakenly huge image from slowing every login page.
const maxAssetSize = 1 << 20

//go:embed default.svg
var defaultMark []byte

// Brand is what pages and emails need to present themselves as the operator's.
type Brand struct {
	Name     string
	Logo     *Asset
	LogoDark *Asset // nil: Logo is used in dark mode too
	Favicon  *Asset
}

// Asset is one image, held in memory.
type Asset struct {
	URL         string // versioned by content, so a changed image is never served stale
	contentType string
	etag        string
	data        []byte
}

// Default returns DeclarativeAuth's own branding.
func Default() *Brand {
	mark, err := newAsset("logo", defaultMark)
	if err != nil {
		panic(err)
	}
	return &Brand{Name: DefaultName, Logo: mark, Favicon: mark}
}

// Load reads the configured images. A missing or unusable one is an error
// rather than a silent fallback, so a typo is noticed at startup. With a logo
// but no favicon, the logo is used for both.
func Load(cfg config.BrandingConfig) (*Brand, error) {
	b := Default()
	if cfg.Name != "" {
		b.Name = cfg.Name
	}
	if strings.ContainsFunc(b.Name, unicode.IsControl) {
		return nil, fmt.Errorf("%s: must not contain control characters", config.EnvBrandingName)
	}
	if cfg.LogoDarkFile != "" && cfg.LogoFile == "" {
		return nil, fmt.Errorf("%s requires %s to be set", config.EnvBrandingLogoDarkFile, config.EnvBrandingLogoFile)
	}
	for _, f := range []struct {
		env, path, name string
		set             func(*Asset)
	}{
		{config.EnvBrandingLogoFile, cfg.LogoFile, "logo", func(a *Asset) { b.Logo, b.Favicon = a, a }},
		{config.EnvBrandingLogoDarkFile, cfg.LogoDarkFile, "logo-dark", func(a *Asset) { b.LogoDark = a }},
		{config.EnvBrandingFaviconFile, cfg.FaviconFile, "favicon", func(a *Asset) { b.Favicon = a }},
	} {
		if f.path == "" {
			continue
		}
		data, err := os.ReadFile(f.path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.env, err)
		}
		asset, err := newAsset(f.name, data)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", f.env, f.path, err)
		}
		f.set(asset)
	}
	return b, nil
}

func newAsset(name string, data []byte) (*Asset, error) {
	if len(data) > maxAssetSize {
		return nil, fmt.Errorf("image is larger than %d KiB", maxAssetSize>>10)
	}
	contentType := http.DetectContentType(data)
	if !strings.HasPrefix(contentType, "image/") {
		// SVG is XML, which DetectContentType only knows as text.
		if !bytes.Contains(data, []byte("<svg")) {
			return nil, fmt.Errorf("not a supported image (SVG, PNG, JPEG, WebP, GIF or ICO)")
		}
		contentType = "image/svg+xml"
	}
	sum := sha256.Sum256(data)
	version := hex.EncodeToString(sum[:6])
	return &Asset{
		URL:         "/branding/" + name + "?v=" + version,
		contentType: contentType,
		etag:        `"` + version + `"`,
		data:        data,
	}, nil
}

// RegisterRoutes serves the images under /branding/, and the favicon at
// /favicon.ico too since browsers ask for it there on non-HTML responses.
func (b *Brand) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("/branding/logo", b.Logo)
	mux.Handle("/branding/favicon", b.Favicon)
	mux.Handle("/favicon.ico", b.Favicon)
	if b.LogoDark != nil {
		mux.Handle("/branding/logo-dark", b.LogoDark)
	}
}

// ServeHTTP serves the image. The CSP matters for SVG, which can carry
// scripts: harmless inside <img>, but they'd run on this origin if someone
// opened the file directly.
func (a *Asset) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", a.contentType)
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("ETag", a.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.data))
}
