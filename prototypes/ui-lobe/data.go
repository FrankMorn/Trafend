package main

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
)

// 假数据。所有统计都从同一份连接记录（log）算出来，所以各页面之间点来点去数字对得上。

// app 是一个应用。Blocked 和 Conns 由记录统计而来，Bytes 是今日流量。
type app struct {
	ID      int
	Name    string
	Vendor  string
	Allowed bool
	Bytes   int64
	Blocked int // 今日拦截次数
	Conns   int // 今日连接次数
}

// logEntry 是一次联网尝试。Minute 是今天的第几分钟（0–1439），越大越新。
type logEntry struct {
	ID      int
	AppID   int
	App     string
	Domain  string
	Blocked bool
	Reason  string
	Minute  int
}

func (e logEntry) Hour() int { return e.Minute / 60 }

// 拦截原因
const (
	reasonAds     = "广告与追踪列表"
	reasonMalware = "恶意网站列表"
	reasonApp     = "你关闭了它的联网"
)

var reasons = []string{reasonAds, reasonMalware, reasonApp}

// nowMinute 是原型里“现在”的时间：23:59。
const nowMinute = 1439

var (
	baseNames = []string{
		"微信", "QQ", "钉钉", "飞书", "企业微信", "Safari", "Chrome", "Firefox", "Edge", "Zoom",
		"腾讯会议", "网易云音乐", "QQ音乐", "Spotify", "Steam", "Discord", "Slack", "Telegram", "WhatsApp", "Notion",
		"VS Code", "Xcode", "Docker", "GitHub Desktop", "Figma", "Photoshop", "Lightroom", "Final Cut Pro", "百度网盘", "阿里云盘",
		"迅雷", "WPS Office", "Microsoft Word", "Excel", "PowerPoint", "OneDrive", "Dropbox", "iCloud", "邮件", "日历",
	}
	// baseVendors 与 baseNames 一一对应。
	baseVendors = []string{
		"Tencent", "Tencent", "Alibaba", "ByteDance", "Tencent", "Apple", "Google", "Mozilla", "Microsoft", "Zoom",
		"Tencent", "NetEase", "Tencent", "Spotify", "Valve", "Discord", "Salesforce", "Telegram", "Meta", "Notion Labs",
		"Microsoft", "Apple", "Docker", "GitHub", "Figma", "Adobe", "Adobe", "Apple", "Baidu", "Alibaba",
		"Xunlei", "Kingsoft", "Microsoft", "Microsoft", "Microsoft", "Microsoft", "Dropbox", "Apple", "Apple", "Apple",
	}
	// 普通网站和会被列表拦截的网站
	plainDomains   = []string{"weixin.qq.com", "api.github.com", "cdn.jsdelivr.net", "update.microsoft.com", "music.163.com", "zoom.us", "www.apple.com", "slack.com"}
	adDomains      = []string{"ads.doubleclick.net", "pagead2.googlesyndication.com", "tracker.analytics.io", "telemetry.example.com"}
	malwareDomains = []string{"free-gift.example.net", "login-verify.example.org"}
)

// makeApps 生成 n 个假应用，用来压测长列表。
func makeApps(n int) []*app {
	r := rand.New(rand.NewPCG(1, 2))
	apps := make([]*app, n)
	for i := range n {
		name := baseNames[i%len(baseNames)]
		if i >= len(baseNames) {
			name = fmt.Sprintf("%s Helper %d", name, i/len(baseNames))
		}
		apps[i] = &app{
			ID:      i + 1,
			Name:    name,
			Vendor:  baseVendors[i%len(baseVendors)],
			Allowed: r.IntN(10) > 0,
			Bytes:   int64(r.ExpFloat64() * 80 * (1 << 20)),
		}
	}
	return apps
}

// makeLog 生成今天的 n 条记录（从新到旧），并据此填好各应用的 Blocked、Conns。
func makeLog(apps []*app, n int) []logEntry {
	r := rand.New(rand.NewPCG(3, 4))
	out := make([]logEntry, 0, n)
	for i := range n {
		// 八成记录来自前 40 个常用应用
		a := apps[r.IntN(min(len(apps), len(baseNames)))]
		if r.IntN(5) == 0 {
			a = apps[r.IntN(len(apps))]
		}
		// 白天多、夜里少
		minute := r.IntN(nowMinute + 1)
		if minute/60 < 8 && r.IntN(4) > 0 {
			minute = 8*60 + r.IntN(nowMinute+1-8*60)
		}
		e := logEntry{ID: i + 1, AppID: a.ID, App: a.Name, Minute: minute}
		switch k := r.IntN(20); {
		case !a.Allowed:
			e.Domain, e.Blocked, e.Reason = plainDomains[r.IntN(len(plainDomains))], true, reasonApp
		case k < 5:
			e.Domain, e.Blocked, e.Reason = adDomains[r.IntN(len(adDomains))], true, reasonAds
		case k < 6:
			e.Domain, e.Blocked, e.Reason = malwareDomains[r.IntN(len(malwareDomains))], true, reasonMalware
		default:
			e.Domain = plainDomains[r.IntN(len(plainDomains))]
		}
		out = append(out, e)
	}
	slices.SortStableFunc(out, func(a, b logEntry) int { return b.Minute - a.Minute })
	byID := make(map[int]*app, len(apps))
	for _, a := range apps {
		byID[a.ID] = a
	}
	for _, e := range out {
		a := byID[e.AppID]
		a.Conns++
		if e.Blocked {
			a.Blocked++
		}
	}
	return out
}

func humanBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

// clock 把今天的第几分钟写成 “14:05”，最近一小时内写成 “N 分钟前”。
func clock(minute int) string {
	ago := nowMinute - minute
	switch {
	case ago == 0:
		return "刚刚"
	case ago < 60:
		return fmt.Sprintf("%d 分钟前", ago)
	}
	return fmt.Sprintf("%02d:%02d", minute/60, minute%60)
}

func contains(s, q string) bool { return strings.Contains(strings.ToLower(s), q) }
