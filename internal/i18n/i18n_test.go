package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var verb = regexp.MustCompile(`%[a-z]`)

func TestLocalesMatchSourceLanguage(t *testing.T) {
	for _, l := range All() {
		if l.Name == "" {
			t.Errorf("%s: language.name is empty", l.Code)
		}
		for key, want := range Default().messages {
			got, ok := l.messages[key]
			if !ok {
				t.Errorf("%s: missing %q", l.Code, key)
				continue
			}
			if !slices.Equal(verb.FindAllString(got, -1), verb.FindAllString(want, -1)) {
				t.Errorf("%s: %q has different placeholders than %s: %q vs %q", l.Code, key, DefaultCode, got, want)
			}
		}
		for key := range l.messages {
			_, known := Default().messages[key]
			// A language may need plural forms the source language lacks.
			base, _, _ := cutLast(key)
			_, plural := Default().messages[base+".other"]
			if !known && !plural {
				t.Errorf("%s: unknown key %q", l.Code, key)
			}
		}
	}
}

func cutLast(s string) (string, string, bool) {
	i := strings.LastIndex(s, ".")
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// Keys are plain strings in templates, scripts and handlers, so a typo would
// otherwise only show up as a raw key on the page.
func TestKeysUsedInSourceExist(t *testing.T) {
	uses := regexp.MustCompile(`(?:\bt|\bT|\bN|\bn|userError|describe)(?:\(|\s)(?:r, |err, )?"([a-z]+(?:\.[a-z0-9_]+)+)"`)
	found := 0
	for _, dir := range []string{"../web", "../admin", "../appshell", "../mail"} {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range uses.FindAllStringSubmatch(string(b), -1) {
				found++
				_, ok := Default().messages[m[1]]
				_, plural := Default().messages[m[1]+".other"]
				if !ok && !plural {
					t.Errorf("%s uses unknown key %q", path, m[1])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found < 80 {
		t.Errorf("only %d key uses found, the pattern no longer matches the code", found)
	}
}

func TestMatch(t *testing.T) {
	fr, _ := Get("fr")
	cases := []struct {
		header   string
		fallback *Locale
		want     string
	}{
		{"", Default(), "en"},
		{"", fr, "fr"},
		{"fr-CA,fr;q=0.9,en;q=0.8", Default(), "fr"},
		{"en-GB", fr, "en"},
		{"ja,fr;q=0.5", Default(), "fr"},
		{"ja", fr, "fr"},
		{"ja", Default(), "en"},
		{"!!not a header", fr, "fr"},
	}
	for _, c := range cases {
		if got := Match(c.header, c.fallback).Code; got != c.want {
			t.Errorf("Match(%q, %s) = %s, want %s", c.header, c.fallback.Code, got, c.want)
		}
	}
}

func TestPluralsAndDurations(t *testing.T) {
	fr, _ := Get("fr")
	for _, c := range []struct{ got, want string }{
		{Default().N("admin.graph_members", 0), "0 members"},
		{Default().N("admin.graph_members", 1), "1 member"},
		{fr.N("admin.graph_members", 0), "0 membre"},
		{fr.N("admin.graph_members", 2), "2 membres"},
		{Default().Duration(30 * time.Minute), "30 minutes"},
		{Default().Duration(90 * time.Minute), "90 minutes"},
		{fr.Duration(time.Hour), "1 heure"},
		{Default().T("no.such_key"), "no.such_key"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}
