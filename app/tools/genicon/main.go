// Command genicon draws the app icons from brand/logo-on-dark.svg, the
// light-on-dark logo on a black rounded square:
//
//   - resources/icon.png, which `mygo build` puts in the Windows
//     executable: the square fills the canvas and the logo is big and bold,
//     since the taskbar shows it at 24 px;
//
//   - brand/icon.icns for macOS (mygo.json macos.icon), on Apple's icon
//     grid: an 824 px square with 185 px corners inside 1024 px.
//
//     go run ./tools/genicon
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"log"
	"math"
	"os"
	"strings"

	"github.com/egoist/mygo/ui"
)

// style is how a square and its logo sit on the canvas, as fractions of
// the canvas.
type style struct {
	box, radius, logo float64 // square side, corner radius, logo width
	stroke            string  // the logo's stroke width (of 280 units)
}

var (
	windows = style{box: 0.96, radius: 0.20, logo: 0.70, stroke: "22"}
	macOS   = style{box: 824.0 / 1024, radius: 185.0 / 1024, logo: 0.80 * 824 / 1024, stroke: "18"}
)

func main() {
	logo, err := os.ReadFile("brand/logo-on-dark.svg")
	if err != nil {
		log.Fatal(err)
	}
	write("resources/icon.png", encode(render(1024, windows, logo)))

	// icns: PNG chunks by OSType
	var body bytes.Buffer
	for _, s := range []struct {
		typ  string
		size int
	}{{"ic10", 1024}, {"ic09", 512}, {"ic08", 256}, {"ic07", 128}, {"ic14", 512}, {"ic13", 256}, {"ic12", 64}, {"ic11", 32}} {
		data := encode(render(s.size, macOS, logo))
		body.WriteString(s.typ)
		binary.Write(&body, binary.BigEndian, uint32(8+len(data)))
		body.Write(data)
	}
	var icns bytes.Buffer
	icns.WriteString("icns")
	binary.Write(&icns, binary.BigEndian, uint32(8+body.Len()))
	icns.Write(body.Bytes())
	write("brand/icon.icns", icns.Bytes())
}

func render(size int, s style, logo []byte) *image.RGBA {
	svg := strings.Replace(string(logo), `stroke-width="16"`, `stroke-width="`+s.stroke+`"`, 1)
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	box := s.box * float64(size)
	radius := s.radius * float64(size)
	off := (float64(size) - box) / 2
	bg := color.RGBA{0x14, 0x14, 0x14, 0xff}
	// rounded square, anti-aliased by 4x4 supersampling
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			hit := 0
			for sy := 0; sy < 4; sy++ {
				for sx := 0; sx < 4; sx++ {
					if inRounded(float64(x)+(float64(sx)+0.5)/4-off, float64(y)+(float64(sy)+0.5)/4-off, box, radius) {
						hit++
					}
				}
			}
			if hit > 0 {
				a := uint8(hit * 255 / 16)
				img.SetRGBA(x, y, color.RGBA{uint8(int(bg.R) * int(a) / 255), uint8(int(bg.G) * int(a) / 255), uint8(int(bg.B) * int(a) / 255), a})
			}
		}
	}
	// the logo (280x240 viewBox), centered, a little low: its arches are
	// heavier at the top
	w := int(s.logo * float64(size))
	h := w * 240 / 280
	mark := ui.MustParseSVG([]byte(svg)).Image(w, h, color.White)
	at := image.Pt((size-w)/2, (size-h)/2+size*12/1024)
	draw.Draw(img, mark.Bounds().Add(at), mark, image.Point{}, draw.Over)
	return img
}

func encode(img image.Image) []byte {
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		log.Fatal(err)
	}
	return b.Bytes()
}

func write(path string, data []byte) {
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Fatal(err)
	}
}

func inRounded(x, y, box, r float64) bool {
	if x < 0 || y < 0 || x > box || y > box {
		return false
	}
	cx := math.Min(math.Max(x, r), box-r)
	cy := math.Min(math.Max(y, r), box-r)
	return (x-cx)*(x-cx)+(y-cy)*(y-cy) <= r*r
}
