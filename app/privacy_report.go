package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"trafend.local/core/pkg/apitypes"
)

// 隐私体检的「复制给 AI」：把结果整理成一段可以直接粘贴给 AI 助手的提问，
// 用户名、电脑名、邮箱、IP 和公司域名都先换成占位符。

var (
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	ipv4Re  = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b`)
	ipv6Re  = regexp.MustCompile(`\b[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{0,4}){3,7}\b`)
)

// redactor hides what identifies this person or computer.
type redactor struct {
	pairs []string // old, new, … for strings.Replacer (case-insensitive by trying variants)
}

func newRedactor() *redactor {
	r := &redactor{}
	add := func(s, with string) {
		if len(s) < 2 {
			return
		}
		r.pairs = append(r.pairs, s, with, strings.ToLower(s), with, strings.ToUpper(s), with)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		add(home, "%USERPROFILE%")
		add(filepath.ToSlash(home), "%USERPROFILE%")
	}
	if h, err := os.Hostname(); err == nil {
		add(h, "<电脑名>")
	}
	for _, k := range []string{"USERNAME", "USER"} {
		if u := os.Getenv(k); len(u) >= 3 {
			add(u, "<用户名>")
		}
	}
	for _, k := range []string{"USERDOMAIN", "USERDNSDOMAIN"} {
		if d := os.Getenv(k); d != "" && !strings.EqualFold(d, os.Getenv("COMPUTERNAME")) {
			add(d, "<公司域>")
		}
	}
	return r
}

func (r *redactor) clean(s string) string {
	s = emailRe.ReplaceAllString(s, "<邮箱>")
	s = strings.NewReplacer(r.pairs...).Replace(s)
	s = ipv4Re.ReplaceAllStringFunc(s, func(ip string) string {
		m := ipv4Re.FindStringSubmatch(ip)
		switch m[1] {
		case "10", "127", "192", "172", "100", "169": // private ranges: say so, nothing more
			return "<内网IP>"
		}
		return m[1] + "." + m[2] + ".x.x" // keep the network, hide the host
	})
	s = ipv6Re.ReplaceAllString(s, "<IPv6>")
	return s
}

var levelText = map[string]string{"alert": "需要警惕", "warn": "值得留意", "info": "提示"}

// privacyPrompt is the report as a question for an AI assistant.
func privacyPrompt(r apitypes.PrivacyReport) string {
	rd := newRedactor()
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("我用防火墙软件 Trafend 给自己的电脑做了「隐私体检」，想知道有没有人在我不知情的情况下监视我。")
	w("下面是检测结果（用户名、电脑名、邮箱、IP 等已替换成占位符）。\n\n")
	w("请你：\n")
	w("1. 逐项判断它是什么软件或设置，正常用途是什么，在什么情况下才说明有人在监视我；\n")
	w("2. 结合所有结果给一个总体结论：这台电脑像是被公司 / 学校 / 家人管理，还是有可疑的监控；\n")
	w("3. 按优先级告诉我该怎么做（%s），哪些不用管；\n", osName())
	w("4. 如果需要更多信息才能判断，告诉我该去哪里看、怎么看。\n")
	w("请用通俗的中文回答，不要假设我懂技术。\n\n")
	w("【电脑】%s\n", osName())
	if !r.At.IsZero() {
		w("【检查时间】%s\n", r.At.Format("2006-01-02 15:04"))
	}
	w("\n【发现】\n")
	n := 0
	for _, f := range r.Findings {
		n++
		w("%d. [%s] %s", n, levelText[f.Level], rd.clean(f.Title))
		if f.Kind != "" {
			w("（%s）", f.Kind)
		}
		if f.Running {
			w(" · 正在运行")
		}
		if f.Acked {
			w(" · 我已确认是自己装的 / 知道的")
		}
		w("\n")
		if f.Sees != "" {
			w("   能看到：%s\n", f.Sees)
		}
		for _, e := range f.Evidence {
			w("   - %s\n", rd.clean(e))
		}
		if f.Path != "" {
			w("   - 位置：%s\n", rd.clean(f.Path))
		}
	}
	if n == 0 {
		w("没有发现。\n")
	}
	w("\n【检查过的内容】\n")
	for _, c := range r.Checks {
		w("- %s\n", rd.clean(c.Text))
	}
	w("\n说明：这是本机软件的自动检测，只找线索，可能有误报；内核里隐藏得很深的 rootkit 查不到。")
	return b.String()
}
