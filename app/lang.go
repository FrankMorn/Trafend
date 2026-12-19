package main

import (
	"context"
	"embed"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// The UI's own translations, next to the core's in package l10n: a JSON
// file per part of the UI under l10n/<lang>/.
//
//go:embed l10n
var uiCatalogs embed.FS

func init() {
	if err := l10n.Register(uiCatalogs, "l10n"); err != nil {
		panic(err)
	}
}

// langChoices are the settings page's languages: "" follows the system.
// Each language is named in itself.
var langChoices = []struct{ tag, label string }{
	{"", l10n.N("跟随系统")},
	{l10n.Chinese, "简体中文"}, // l10n:keep
	{l10n.English, "English"},
	{l10n.Japanese, "日本語"}, // l10n:keep
}

// uiLang is the language of the UI's text, which picks the glyphs of Han
// characters: Chinese ones in the Chinese UI, Japanese ones in the
// Japanese.
func uiLang() string { return l10n.Lang() }

// setupLang makes the app speak the language the user reads best of
// Trafend's, or the one they chose, and follow it as it changes.
func (st *state) setupLang() {
	mygo.App.SetLanguages(l10n.Languages...)
	// Up to 0.1.1 the app chose Simplified Chinese at every start, which
	// MyGo keeps: follow the system once, as if nothing was chosen.
	if !st.prefs.LangReset {
		mygo.App.SetLocale("")
		st.prefs.LangReset = true
		st.savePrefs()
	}
	chosen = mygo.App.ChosenLocale()
	st.applyLang(mygo.App.Locale())
	mygo.App.OnLocaleChanged(func(tag string) { st.postUI(func() { st.applyLang(tag) }) })
}

// applyLang says the UI's texts and the core's in the language of tag.
func (st *state) applyLang(tag string) {
	t := l10n.Normalize(tag)
	shownLang.Store(&t)
	l10n.SetLang(t)
	if st.panel != nil {
		st.panel.SetTitle(panelTitle())
	}
	st.trayChanged()
	st.r.dirty = true
	if st.r.connected {
		st.refreshAll() // tells the core, and gets its texts in the new language
	}
}

// tellCoreLang tells the core the language its texts are to be in.
// An embedded core shares package l10n with the UI and sets the language it
// kept as it starts: the UI's own choice is in shownLang, set again here.
// It reports whether the core is being told a new language: refreshAll then
// waits for it, or the texts it asks for at once would come in the old one.
func (st *state) tellCoreLang() bool {
	lang := shownLang.Load()
	if lang == nil {
		return false
	}
	l10n.SetLang(*lang)
	if !st.r.connected || (st.r.told == st.r.c && st.r.toldLang == *lang) {
		return false
	}
	c, tag := st.r.c, *lang
	st.r.told, st.r.toldLang = c, tag // once: a core too old to know ui.lang fails every time
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		c.Call(ctx, apitypes.MLang, map[string]string{"lang": tag}, nil)
		cancel()
		st.postUI(func() {
			if st.r.c == c {
				st.refreshAll()
			}
		})
	}()
	return true
}

// shownLang is the language the UI shows, once setupLang chose it.
var shownLang atomic.Pointer[string]

// chooseLang keeps the user's choice of language ("" follows the system).
func chooseLang(tag string) {
	chosen = tag
	mygo.App.SetLocale(tag)
}

// chosen is the language chosen in settings, "" while the app follows the
// system: kept here, as asking MyGo waits for the main thread.
var chosen string

// chosenLang is the index in langChoices of the language in use as chosen.
func chosenLang() int {
	if chosen == "" {
		return 0
	}
	tag := l10n.Normalize(chosen)
	for i, c := range langChoices {
		if c.tag == tag {
			return i
		}
	}
	return 0
}
