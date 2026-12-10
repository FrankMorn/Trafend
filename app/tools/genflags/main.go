// Command genflags renders the country flags of flag-icons (MIT,
// https://github.com/lipis/flag-icons) into small PNGs in flags/, which
// the app embeds: 278 SVGs are 2.6 MB, the PNGs a tenth of it.
//
//	go run ./tools/genflags <flag-icons>/flags/4x3 <flag-icons>/LICENSE
package main

import (
	"bytes"
	"image/color"
	"image/png"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/egoist/mygo/ui"
)

func main() {
	dir, license := os.Args[1], os.Args[2]
	files, err := filepath.Glob(filepath.Join(dir, "*.svg"))
	if err != nil || len(files) == 0 {
		log.Fatalf("no flags in %s", dir)
	}
	n := 0
	for _, f := range files {
		code := strings.TrimSuffix(filepath.Base(f), ".svg")
		if len(code) != 2 { // regions like gb-eng: not countries
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			log.Fatal(err)
		}
		s, err := ui.ParseSVG(b)
		if err != nil {
			log.Printf("%s: %v", code, err)
			continue
		}
		if u := s.Unsupported(); len(u) > 0 {
			log.Printf("%s: draws without %v", code, u)
		}
		var out bytes.Buffer
		if err := png.Encode(&out, s.Image(40, 30, color.Black)); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join("flags", code+".png"), out.Bytes(), 0o644); err != nil {
			log.Fatal(err)
		}
		n++
	}
	lic, err := os.ReadFile(license)
	if err != nil {
		log.Fatal(err)
	}
	os.WriteFile(filepath.Join("flags", "LICENSE"), lic, 0o644)
	log.Printf("%d flags", n)
}
