package main

import (
	"embed"
	"strings"
	"sync"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/theme"
)

// Country flags from flag-icons (MIT, flags/LICENSE), drawn small by
// tools/genflags.
//
//go:embed flags/*.png flags/LICENSE
var flagFiles embed.FS

var (
	flagMu    sync.Mutex
	flagCache = map[string]*ui.Bitmap{}
)

// flagOf returns the flag of an ISO country code, nil when there is none.
func flagOf(code string) *ui.Bitmap {
	code = strings.ToLower(code)
	flagMu.Lock()
	defer flagMu.Unlock()
	if bm, ok := flagCache[code]; ok {
		return bm
	}
	var bm *ui.Bitmap
	if b, err := flagFiles.ReadFile("flags/" + code + ".png"); err == nil {
		bm, _ = ui.DecodeBitmap(b)
	}
	flagCache[code] = bm
	return bm
}

// countryFlag shows a country's flag, 16×12, with a hairline so white flags show.
func countryFlag(c *ui.Context, tk *theme.Tokens, code, name string) {
	bm := flagOf(code)
	if bm == nil {
		return
	}
	ui.Box(c).Size(16, 12).Radius(2).Border(0.5, tk.BorderSecondary).Clip().Shrink(0).Label(name).Children(func() {
		ui.Image(c, bm).Size(16, 12)
	})
}
