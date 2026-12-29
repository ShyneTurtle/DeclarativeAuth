// Package i18n holds the UI and email translations and picks the best
// language for a request. Each language is one embedded JSON file under
// locales/ (named after its BCP 47 tag); adding a language is adding a file.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

//go:embed locales/*.json
var localesFS embed.FS

// DefaultCode is the source language: every other locale is checked against
// it, and it fills in for a missing message.
const DefaultCode = "en"

// jsPrefix marks the messages static scripts need, see Locale.JS.
const jsPrefix = "js."

// Locale is one language's message catalog.
type Locale struct {
	Code     string // BCP 47 tag, also the <html lang> value
	Name     string // the language's own name, e.g. "Français"
	tag      language.Tag
	messages map[string]string
}

var (
	byCode  = map[string]*Locale{}
	ordered []*Locale // DefaultCode first, then by code
	matcher language.Matcher
)

func init() {
	entries, err := localesFS.ReadDir("locales")
	if err != nil {
		panic(err)
	}
	for _, e := range entries {
		raw, err := localesFS.ReadFile(path.Join("locales", e.Name()))
		if err != nil {
			panic(err)
		}
		code := strings.TrimSuffix(e.Name(), ".json")
		l := &Locale{Code: code, tag: language.MustParse(code)}
		if err := json.Unmarshal(raw, &l.messages); err != nil {
			panic(fmt.Sprintf("i18n: %s: %v", e.Name(), err))
		}
		l.Name = l.messages["language.name"]
		byCode[code] = l
		ordered = append(ordered, l)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if (ordered[i].Code == DefaultCode) != (ordered[j].Code == DefaultCode) {
			return ordered[i].Code == DefaultCode
		}
		return ordered[i].Code < ordered[j].Code
	})
	tags := make([]language.Tag, len(ordered))
	for i, l := range ordered {
		tags[i] = l.tag
	}
	matcher = language.NewMatcher(tags)
}

// All lists every available locale, DefaultCode first.
func All() []*Locale { return ordered }

// Get returns the locale with exactly this code.
func Get(code string) (*Locale, bool) {
	l, ok := byCode[code]
	return l, ok
}

// Default returns the source-language locale.
func Default() *Locale { return byCode[DefaultCode] }

// Match picks the best locale for an Accept-Language header, or fallback if
// none of the requested languages is available.
func Match(acceptLanguage string, fallback *Locale) *Locale {
	tags, _, err := language.ParseAcceptLanguage(acceptLanguage)
	if err != nil || len(tags) == 0 {
		return fallback
	}
	_, i, confidence := matcher.Match(tags...)
	if confidence == language.No {
		return fallback
	}
	return ordered[i]
}

// T returns the message for key, formatted with args if there are any. An
// unknown key is returned as is, so a mistake is visible but never fatal.
func (l *Locale) T(key string, args ...any) string {
	msg, ok := l.messages[key]
	if !ok {
		if msg, ok = Default().messages[key]; !ok {
			return key
		}
	}
	if len(args) == 0 {
		return msg
	}
	return fmt.Sprintf(msg, args...)
}

// N returns the plural form of key matching n: the message key.one,
// key.few... per the language's own rules, or key.other. n is its argument.
func (l *Locale) N(key string, n int) string {
	form := "other"
	switch plural.Cardinal.MatchPlural(l.tag, n, 0, 0, 0, 0) {
	case plural.Zero:
		form = "zero"
	case plural.One:
		form = "one"
	case plural.Two:
		form = "two"
	case plural.Few:
		form = "few"
	case plural.Many:
		form = "many"
	}
	if _, ok := l.messages[key+"."+form]; !ok {
		form = "other"
	}
	return l.T(key+"."+form, n)
}

// Duration renders d in words, in whole hours when exact and otherwise in
// minutes, e.g. "30 minutes".
func (l *Locale) Duration(d time.Duration) string {
	if d >= time.Hour && d%time.Hour == 0 {
		return l.N("duration.hours", int(d/time.Hour))
	}
	return l.N("duration.minutes", int(d.Round(time.Minute)/time.Minute))
}

// JS returns the messages used by the static scripts (every "js." key),
// which each page embeds as window.daMessages.
func (l *Locale) JS() map[string]string {
	out := map[string]string{}
	for key := range Default().messages {
		if strings.HasPrefix(key, jsPrefix) {
			out[key] = l.T(key)
		}
	}
	return out
}
