package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// identityFiles recursively lists every file under dir, in a deterministic
// (sorted) order so SourceHash is stable across reloads that change nothing.
//
// Symlinks are followed, dir itself included: that is how Kubernetes mounts a
// ConfigMap, and how many tools switch a directory from one version to the
// next. Dotfiles and dot-directories are skipped -- most notably the "..data"
// link of a Kubernetes volume, through which every declared file would be
// found a second time.
func identityFiles(dir string) ([]string, error) {
	var files []string
	// Real paths of the directories being listed, to stop at a link that
	// leads back to one of its own parents.
	parents := map[string]bool{}
	var walk func(dir string) error
	walk = func(dir string) error {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return err
		}
		if parents[real] {
			return nil
		}
		parents[real] = true
		defer delete(parents, real)
		entries, err := os.ReadDir(real)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			info, err := os.Stat(path)
			if errors.Is(err, fs.ErrNotExist) && !isYAML(path) {
				continue // a dangling link that isn't ours to care about
			}
			if err != nil {
				return err
			}
			if info.IsDir() {
				if err := walk(path); err != nil {
					return err
				}
			} else if info.Mode().IsRegular() {
				files = append(files, path)
			}
		}
		return nil
	}
	if err := walk(dir); err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// IdentityFilesUnder lists every file LoadIdentity may read under dir,
// password hash files included.
func IdentityFilesUnder(dir string) ([]string, error) { return identityFiles(dir) }

// yamlFilesUnder is identityFiles for *.yaml/*.yml files only.
func yamlFilesUnder(dir string) ([]string, error) {
	all, err := identityFiles(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, f := range all {
		if isYAML(f) {
			files = append(files, f)
		}
	}
	return files, nil
}

func isYAML(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return true
	}
	return false
}

// document is one YAML document of ours.
type document struct {
	Kind string
	// Source names it in error messages.
	Source string
	Raw    []byte
}

// documentStart matches a line starting a YAML document, or ending one ("...").
// YAML gives these meaning at the start of a line even inside a block of text,
// so splitting on them needs no further parsing.
var documentStart = regexp.MustCompile(`(?m)^(---|\.\.\.)([ \t\r\n]|\z)`)

// readDocuments returns the documents of a YAML file that carry one of our
// headers. Others are skipped -- the identity directory may hold unrelated
// YAML -- but what looks like a mistake in one of ours is an error: ignoring
// it would make every user it declares silently disappear.
func readDocuments(path string) ([]document, []byte, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var starts []int
	for _, m := range documentStart.FindAllIndex(content, -1) {
		starts = append(starts, m[0])
	}
	var parts [][]byte
	from := 0
	for _, s := range starts {
		parts = append(parts, content[from:s])
		from = s
		if content[s] == '.' {
			from += len("...")
		}
	}
	parts = append(parts, content[from:])

	var docs []document
	n := 0
	for _, raw := range parts {
		if len(strings.TrimSpace(string(raw))) == 0 {
			continue
		}
		n++
		source := path
		if n > 1 {
			source = fmt.Sprintf("%s (document %d)", path, n)
		}
		var content any
		if err := yaml.Unmarshal(raw, &content); err != nil {
			return nil, nil, fmt.Errorf("parsing %s: %w", source, err)
		}
		fields, ok := content.(map[string]any)
		if !ok {
			continue
		}
		apiVersion, _ := fields["apiVersion"].(string)
		kind, _ := fields["kind"].(string)
		known := kind == "GroupList" || kind == "UserList" || kind == "OIDCClientList"
		switch {
		case apiVersion == configAPIVersion && known:
			docs = append(docs, document{Kind: kind, Source: source, Raw: raw})
		case apiVersion == configAPIVersion:
			return nil, nil, fmt.Errorf("%s: unknown kind %q (expected UserList, GroupList or OIDCClientList)", source, kind)
		case strings.Contains(strings.ToLower(apiVersion), "declarativeauth"), apiVersion == "" && known:
			return nil, nil, fmt.Errorf("%s: apiVersion is %q (expected %q)", source, apiVersion, configAPIVersion)
		}
	}
	return docs, content, nil
}
