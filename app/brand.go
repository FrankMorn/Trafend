package main

import (
	_ "embed"

	"github.com/egoist/mygo/ui"
)

// 品牌素材，原件在仓库根目录 assets/brand/。
// 应用名 Trafend 不翻译；文字标志是 Satoshi 字体转成的矢量路径（ITF FFL 允许用字体制作文字标志），
// 程序里不带字体文件。

var (
	//go:embed brand/logo-on-light.svg
	logoOnLightSVG []byte
	//go:embed brand/logo-on-dark.svg
	logoOnDarkSVG []byte
	//go:embed brand/wordmark-bold.svg
	wordmarkBoldSVG []byte
	//go:embed brand/wordmark-black.svg
	wordmarkBlackSVG []byte

	logoOnLight   = ui.MustParseSVG(logoOnLightSVG)
	logoOnDark    = ui.MustParseSVG(logoOnDarkSVG)
	wordmarkBold  = ui.MustParseSVG(wordmarkBoldSVG)
	wordmarkBlack = ui.MustParseSVG(wordmarkBlackSVG)
)

// appName 是应用名，所有语言下都一样。
const appName = "Trafend"

// wordmarkWeight 选文字标志的字重："bold" 或 "black"。
var wordmarkWeight = "bold"

// logo 按背景深浅选 logo，原色显示，高 h。
func logo(c *ui.Context, dark bool, h float32) ui.Element {
	svg := logoOnLight
	if dark {
		svg = logoOnDark
	}
	w, sh := svg.Size()
	return ui.Image(c, svg).Size(h*w/sh, h).Shrink(0).Label(appName)
}

// wordmark 是 “Trafend” 文字标志，跟随文字颜色，高 h。
func wordmark(c *ui.Context, h float32) ui.Element {
	svg := wordmarkBold
	if wordmarkWeight == "black" {
		svg = wordmarkBlack
	}
	return ui.Icon(c, svg).FontSize(h).Shrink(0).Label(appName)
}
