// Package l10n says Trafend's texts in the language the user reads: Simplified
// Chinese, English or Japanese.
//
// The code is written in Chinese, and a Chinese text is its own key: T("已放行")
// looks "已放行" up in the catalog of the language in use, and says it as it is
// in Chinese, or when the catalog lacks it. A catalog is a JSON object per file
// under catalog/<lang>/ (en, ja), from a Chinese text to its translation:
//
//	{"已放行": "Allowed", "过去 24 小时上传了 %s": "Uploaded %s in the last 24 hours"}
//
// A format keeps its verbs; a translation may reorder them with explicit
// indexes (%[2]s). A text with a count may give English two forms, as an
// array of the singular and the plural: {"%d 个应用": ["%d app", "%d apps"]}.
//
// Texts that are not said where they are written (a table of labels, a
// catalog's data) are marked with N, and said with T where they are shown.
// TestCatalogs in package app finds every T, Tf, Tn and N with a literal and
// every Chinese literal outside them, so a text cannot go untranslated.
package l10n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"
	"sync/atomic"
)

// The languages Trafend speaks. Chinese is the source.
const (
	Chinese  = "zh-Hans"
	English  = "en"
	Japanese = "ja"
)

// Languages lists them, the fallback (English) first.
var Languages = []string{English, Japanese, Chinese}

//go:embed catalog
var builtin embed.FS

var (
	lang atomic.Pointer[string]
	mu   sync.RWMutex
	// cats[lang][chinese] is a string or []string (singular, plural).
	cats = map[string]map[string]any{}
)

func init() {
	if err := Register(builtin, "catalog"); err != nil {
		panic(err)
	}
	SetLang(Chinese)
}

// Register adds the catalogs under dir of fsys: dir/<lang>/*.json.
func Register(fsys fs.FS, dir string) error {
	langs, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return err
	}
	for _, l := range langs {
		if !l.IsDir() {
			continue
		}
		files, err := fs.ReadDir(fsys, path.Join(dir, l.Name()))
		if err != nil {
			return err
		}
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".json") {
				continue
			}
			data, err := fs.ReadFile(fsys, path.Join(dir, l.Name(), f.Name()))
			if err != nil {
				return err
			}
			if err := Add(l.Name(), data); err != nil {
				return fmt.Errorf("l10n: %s/%s: %w", l.Name(), f.Name(), err)
			}
		}
	}
	return nil
}

// Add merges a catalog of language tag, a JSON object as in the package
// comment. A downloaded catalog's own translations come in this way.
func Add(tag string, data []byte) error {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	tag = Normalize(tag)
	mu.Lock()
	defer mu.Unlock()
	c := cats[tag]
	if c == nil {
		c = map[string]any{}
		cats[tag] = c
	}
	for k, v := range m {
		switch v := v.(type) {
		case string:
			c[k] = v
		case []any:
			forms := make([]string, 0, len(v))
			for _, f := range v {
				s, ok := f.(string)
				if !ok {
					return fmt.Errorf("%q: a form is not a string", k)
				}
				forms = append(forms, s)
			}
			if len(forms) == 0 {
				return fmt.Errorf("%q: no forms", k)
			}
			c[k] = forms
		default:
			return fmt.Errorf("%q: not a string or an array of strings", k)
		}
	}
	return nil
}

// Normalize maps a language tag to one Trafend speaks: Chinese for any
// Chinese, Japanese, else English.
func Normalize(tag string) string {
	t := strings.ToLower(strings.ReplaceAll(tag, "_", "-"))
	switch {
	case t == "zh" || strings.HasPrefix(t, "zh-"):
		return Chinese
	case t == "ja" || strings.HasPrefix(t, "ja-"):
		return Japanese
	}
	return English
}

// SetLang says texts in the language of tag from now on.
func SetLang(tag string) {
	t := Normalize(tag)
	lang.Store(&t)
}

// Lang is the language in use: Chinese, English or Japanese.
func Lang() string { return *lang.Load() }

// T says the Chinese text zh in the language in use.
func T(zh string) string { return In(Lang(), zh) }

// Tf formats the Chinese format zh, said in the language in use.
func Tf(zh string, args ...any) string { return fmt.Sprintf(T(zh), args...) }

// Tn is Tf for a text with a count n, whose English has a singular and a
// plural form.
func Tn(n int, zh string, args ...any) string {
	return fmt.Sprintf(form(Lang(), zh, n), args...)
}

// C says zh in the language in use where the same Chinese needs different
// words elsewhere: its catalogs' key is zh, "#" and ctx ("拦截#button").
// Chinese says zh.
func C(ctx, zh string) string {
	if Lang() == Chinese {
		return zh
	}
	if s := T(zh + "#" + ctx); s != zh+"#"+ctx {
		return s
	}
	return T(zh)
}

// N marks zh as a text to translate, said with T where it is shown. It
// returns zh.
func N(zh string) string { return zh }

// In says the Chinese text zh in language tag.
func In(tag, zh string) string { return form(Normalize(tag), zh, -1) }

// Has reports whether tag's catalog has zh.
func Has(tag, zh string) bool {
	mu.RLock()
	defer mu.RUnlock()
	_, ok := cats[Normalize(tag)][zh]
	return ok
}

// Entries returns a copy of tag's catalog: each text's forms.
func Entries(tag string) map[string][]string {
	mu.RLock()
	defer mu.RUnlock()
	out := map[string][]string{}
	for k, v := range cats[Normalize(tag)] {
		switch v := v.(type) {
		case string:
			out[k] = []string{v}
		case []string:
			out[k] = v
		}
	}
	return out
}

func form(tag, zh string, n int) string {
	if tag == Chinese {
		return zh
	}
	mu.RLock()
	v, ok := cats[tag][zh]
	mu.RUnlock()
	if !ok {
		return zh
	}
	switch v := v.(type) {
	case string:
		return v
	case []string:
		if n != 1 && len(v) > 1 {
			return v[1]
		}
		return v[0]
	}
	return zh
}
