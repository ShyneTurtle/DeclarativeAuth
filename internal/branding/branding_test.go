package branding

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"declarativeauth/internal/config"
)

func write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	svg = `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`
	png = "\x89PNG\r\n\x1a\nrest"
)

func TestLoad_Defaults(t *testing.T) {
	b, err := Load(config.BrandingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Name != DefaultName || b.Logo == nil || b.Favicon == nil || b.LogoDark != nil {
		t.Errorf("unexpected defaults: %+v", b)
	}
}

func TestLoad_CustomAssetsAreServed(t *testing.T) {
	b, err := Load(config.BrandingConfig{Name: "Acme", LogoFile: write(t, "l", svg), LogoDarkFile: write(t, "d", png)})
	if err != nil {
		t.Fatal(err)
	}
	if b.Name != "Acme" || b.Favicon != b.Logo {
		t.Errorf("expected the logo to double as favicon: %+v", b)
	}
	mux := http.NewServeMux()
	b.RegisterRoutes(mux)
	for path, want := range map[string]string{b.Logo.URL: "image/svg+xml", b.LogoDark.URL: "image/png", "/favicon.ico": "image/svg+xml", "/branding/favicon": "image/svg+xml"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != want {
			t.Errorf("%s: got %d %q, want 200 %q", path, w.Code, w.Header().Get("Content-Type"), want)
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
			t.Errorf("%s: served without a sandboxing CSP", path)
		}
	}
}

func TestLoad_Rejects(t *testing.T) {
	logo := write(t, "l", png)
	for name, cfg := range map[string]config.BrandingConfig{
		"missing file":           {LogoFile: filepath.Join(t.TempDir(), "nope.svg")},
		"not an image":           {FaviconFile: write(t, "f", "hello")},
		"too large":              {LogoFile: write(t, "big", png+strings.Repeat("x", maxAssetSize))},
		"dark logo without logo": {LogoDarkFile: logo},
		"newline in name":        {Name: "Acme\r\nBcc: x@example.com"},
	} {
		if _, err := Load(cfg); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
