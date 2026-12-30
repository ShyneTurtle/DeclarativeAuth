package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"declarativeauth/internal/config"
	"declarativeauth/internal/web"
)

// validateEdit re-validates relPath's proposed content against everything
// else currently in the identity directory, by copying the *entire* real
// identity tree into a scratch directory, overlaying relPath's proposed
// content on top, and running it through the exact same
// internal/config.LoadIdentity path used at startup/reload/CLI
// validate-config -- no separate/divergent validation logic to keep in
// sync. Copying the whole tree (not just the file being edited) matters
// because identity content can now be split across arbitrarily many/nested
// files (see internal/config.LoadIdentity), and because a relative
// passwordHashFile reference needs the same directory layout during
// live-validation as it has for the real running server, or it would
// report a spurious "file not found".
func (h *Handlers) validateEdit(relPath, content string) error {
	tmpDir, err := os.MkdirTemp("", "declarativeauth-edit-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	if err := copyDirTree(h.IdentityPath, tmpDir); err != nil {
		return fmt.Errorf("preparing validation scratch copy: %w", err)
	}

	target, err := config.ResolveIdentityFile(tmpDir, relPath)
	if err != nil {
		return err
	}
	if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
		return err
	}

	if _, err := config.LoadIdentity(tmpDir); err != nil {
		// The scratch directory's name means nothing to the reader.
		return errors.New(strings.ReplaceAll(err.Error(), tmpDir+string(filepath.Separator), ""))
	}
	// A file without our header is valid, but ignored: saving it would make
	// everything it declares disappear.
	files, err := config.ListIdentityFiles(tmpDir)
	if err != nil {
		return err
	}
	if !knownFile(files, relPath) {
		return fmt.Errorf("%s: apiVersion and kind are missing, so this file would be ignored", relPath)
	}
	return nil
}

// copyDirTree copies every file LoadIdentity may read under src into dst,
// preserving the relative directory layout.
func copyDirTree(src, dst string) error {
	files, err := config.IdentityFilesUnder(src)
	if err != nil {
		return err
	}
	for _, f := range files {
		rel, err := filepath.Rel(src, f)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// saveFile replaces target's content, provided it still is what base (see
// contentHash) says. It writes in place rather than renaming a new file over
// it: that fails when the file is itself a mount, and would change its owner.
func (h *Handlers) saveFile(target, content, base string) error {
	h.saving.Lock()
	defer h.saving.Unlock()
	old, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	if contentHash(old) != base {
		return errChanged
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		if restoreErr := os.WriteFile(target, old, 0o644); restoreErr != nil {
			return fmt.Errorf("%w (and restoring the previous content failed: %v)", err, restoreErr)
		}
		return err
	}
	return nil
}

var errChanged = errors.New("the file changed in the meantime")

func contentHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// writable reports whether the server may write to path: the identity
// directory is often mounted read-only.
func writable(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

type configEditorData struct {
	pageData
	Files       []config.IdentityFile
	FilePath    string
	FilePathJS  template.JS
	Content     string
	CSRFToken   string
	CSRFTokenJS template.JS
	Error       string
	Success     bool
	// Base is the hash of the content on disk that this edit is based on.
	Base     string
	ReadOnly bool
}

// knownFile reports whether relPath is one of the files ListIdentityFiles
// actually discovered -- i.e. the operator is editing/saving/downloading a
// real declarative config file, not an arbitrary path that merely resolves
// somewhere inside the identity directory.
func knownFile(files []config.IdentityFile, relPath string) bool {
	for _, f := range files {
		if f.Path == relPath {
			return true
		}
	}
	return false
}

// handleConfigIndex serves /admin/config: it has no file of its own to
// show, so it redirects to whichever declarative config file sorts first
// -- there's no more fixed "users.yaml" to default to now that files are
// discovered dynamically (see config.ListIdentityFiles), same as
// LoadIdentity itself no longer assumes any particular file name exists.
func (h *Handlers) handleConfigIndex(w http.ResponseWriter, r *http.Request, username string) {
	files, err := config.ListIdentityFiles(h.IdentityPath)
	if err != nil {
		http.Error(w, "listing config files: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if len(files) == 0 {
		h.renderEditor(w, r, "", files, "", "", "", false)
		return
	}
	http.Redirect(w, r, "/admin/config/edit/"+files[0].Path, http.StatusSeeOther)
}

func (h *Handlers) handleConfigEdit(w http.ResponseWriter, r *http.Request, username string) {
	relPath := r.PathValue("file")
	files, err := config.ListIdentityFiles(h.IdentityPath)
	if err != nil {
		http.Error(w, "listing config files: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !knownFile(files, relPath) {
		http.NotFound(w, r)
		return
	}
	target, err := config.ResolveIdentityFile(h.IdentityPath, relPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body, err := os.ReadFile(target)
	if err != nil {
		http.Error(w, "reading "+relPath+": "+err.Error(), http.StatusInternalServerError)
		return
	}
	h.renderEditor(w, r, relPath, files, string(body), contentHash(body), "", false)
}

func (h *Handlers) renderEditor(w http.ResponseWriter, r *http.Request, relPath string, files []config.IdentityFile, content, base, errMsg string, success bool) {
	secure := h.TrustedProxies.IsForwardedHTTPS(r)
	csrf := web.IssueCSRFToken(w, r, secure)
	title := h.UI.T(r, "config.title")
	readOnly := false
	if relPath != "" {
		target, err := config.ResolveIdentityFile(h.IdentityPath, relPath)
		readOnly = err != nil || !writable(target)
		title = h.UI.T(r, "config.title_file", relPath)
	}
	h.UI.Render(w, r, configEditorTmpl, configEditorData{
		pageData:    newPageData(title, "config", h.ConfigEditorEnabled),
		Files:       files,
		FilePath:    relPath,
		FilePathJS:  jsString(relPath),
		Content:     content,
		CSRFToken:   csrf,
		CSRFTokenJS: jsString(csrf),
		Error:       errMsg,
		Success:     success,
		Base:        base,
		ReadOnly:    readOnly,
	})
}

func (h *Handlers) handleConfigValidate(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost || !web.ValidCSRF(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	relPath := r.FormValue("file")
	files, err := config.ListIdentityFiles(h.IdentityPath)
	if err != nil || !knownFile(files, relPath) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	content := fileContent(r)
	err = h.validateEdit(relPath, content)

	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"valid": false, "error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"valid": true})
}

func (h *Handlers) handleConfigSave(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	relPath := r.PathValue("file")
	content := fileContent(r)
	base := r.FormValue("base")

	files, err := config.ListIdentityFiles(h.IdentityPath)
	if err != nil {
		http.Error(w, "listing config files: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !knownFile(files, relPath) {
		http.NotFound(w, r)
		return
	}

	if !web.ValidCSRF(r) {
		h.renderEditor(w, r, relPath, files, content, base, h.UI.T(r, "common.session_expired"), false)
		return
	}
	if err := h.validateEdit(relPath, content); err != nil {
		h.renderEditor(w, r, relPath, files, content, base, h.UI.T(r, "config.not_saved", err), false)
		return
	}
	target, err := config.ResolveIdentityFile(h.IdentityPath, relPath)
	if err != nil {
		h.renderEditor(w, r, relPath, files, content, base, h.UI.T(r, "config.bad_path", err), false)
		return
	}
	// The hot-reload watcher picks this up as a normal file write, same as any
	// external update.
	if err := h.saveFile(target, content, base); errors.Is(err, errChanged) {
		h.renderEditor(w, r, relPath, files, content, base, h.UI.T(r, "config.changed"), false)
		return
	} else if err != nil {
		h.renderEditor(w, r, relPath, files, content, base, h.UI.T(r, "config.write_failed", err), false)
		return
	}
	h.audit(r, username, "config_file_saved", relPath)
	h.renderEditor(w, r, relPath, files, content, contentHash([]byte(content)), "", true)
}

// fileContent is the submitted file. Browsers submit line breaks as CRLF.
func fileContent(r *http.Request) string {
	return strings.ReplaceAll(r.FormValue("content"), "\r\n", "\n")
}

func (h *Handlers) handleConfigDownload(w http.ResponseWriter, r *http.Request, username string) {
	relPath := r.PathValue("file")
	files, err := config.ListIdentityFiles(h.IdentityPath)
	if err != nil {
		http.Error(w, "listing config files: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !knownFile(files, relPath) {
		http.NotFound(w, r)
		return
	}
	target, err := config.ResolveIdentityFile(h.IdentityPath, relPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body, err := os.ReadFile(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(relPath)}))
	w.Header().Set("Content-Type", "application/x-yaml")
	_, _ = w.Write(body)
}

func jsString(s string) template.JS {
	b, _ := json.Marshal(s)
	return template.JS(b)
}
