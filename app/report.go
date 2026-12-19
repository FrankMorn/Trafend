package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/lobehub/lobe-mygo/pkg/feedback"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 导出报告：把一处或几处发现写成 Markdown，存到「下载」文件夹，可以发给
// IT 或留档。内容有发现本身、证据、最近 7 天相关的连接，以及 Trafend 做了
// 什么；用户名、电脑名、邮箱和本机地址先隐去（同「复制给 AI」）。

// reportItem is one finding in a report, from the behaviour analysis or
// the privacy check.
type reportItem struct {
	source, level, title         string
	appID, appName, domain, path string
	detail, sees, advice         string
	evidence                     []string
	since                        time.Time
	acked                        bool
	conns                        *apitypes.LogPage // related connections, last 7 days
	appState                     apitypes.AppState
}

// reportData is everything a report says.
type reportData struct {
	at          time.Time
	os, version string
	status      apitypes.Status
	items       []reportItem
}

var riskLevelText = map[string]string{"notice": l10n.N("建议看看"), "info": l10n.N("仅供参考")}

func riskItem(f apitypes.RiskFinding) reportItem {
	return reportItem{source: l10n.T("连接风险"), level: l10n.T(riskLevelText[f.Level]), title: f.Title, appID: f.AppID, appName: f.AppName,
		domain: f.Domain, path: f.Path, detail: f.Detail, advice: f.Advice, evidence: f.Evidence, since: f.Since, acked: f.Acked}
}

func privacyItem(f apitypes.PrivacyFinding) reportItem {
	src := l10n.T("隐私体检")
	if f.Kind != "" {
		src += " · " + f.Kind
	}
	return reportItem{source: src, level: l10n.T(levelText[f.Level]), title: f.Title, appID: f.AppID, path: f.Path,
		sees: f.Sees, advice: f.Advice, evidence: f.Evidence, acked: f.Acked}
}

// openFindings is every finding not called fine, for the page's 导出报告.
func (st *state) openFindings() []reportItem {
	var out []reportItem
	for _, f := range st.r.privacy.Findings {
		if !f.Acked {
			out = append(out, privacyItem(f))
		}
	}
	for _, f := range st.riskOpen() {
		out = append(out, riskItem(f))
	}
	return out
}

// downloadsDir is where reports go (tests point it elsewhere).
var downloadsDir = defaultDownloadsDir

// exportReport reads the findings' recent connections, writes the report
// and says where it is.
func (st *state) exportReport(items []reportItem) {
	c := st.r.c
	d := reportData{at: time.Now(), os: osName(), version: mygo.App.Version(), status: st.r.status, items: items}
	for i, it := range d.items {
		if a, ok := st.r.appsByID[it.appID]; ok {
			d.items[i].appState = a.State
			if it.appName == "" {
				d.items[i].appName = a.Name
			}
		}
	}
	run := func() {
		for i, it := range d.items {
			if c == nil || (it.appID == "" && it.domain == "") {
				continue
			}
			var p apitypes.LogPage
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if c.Call(ctx, apitypes.MLog, apitypes.LogQuery{AppID: it.appID, Domain: it.domain, Range: "7d", Limit: 50}, &p) == nil {
				d.items[i].conns = &p
			}
			cancel()
		}
		path, err := writeReport(downloadsDir(), d)
		st.postUI(func() {
			if err != nil {
				st.toast(l10n.T("没能导出报告"), err.Error())
				return
			}
			st.reportSaved(path)
		})
	}
	if st.post == nil {
		run()
		return
	}
	go run()
}

// reportSaved says where the report is, with a button to show it.
func (st *state) reportSaved(path string) {
	if st.ctx == nil {
		st.toast(l10n.T("报告已导出"), filepath.Base(path))
		return
	}
	feedback.ShowToast(st.ctx, feedback.ToastProps{Title: l10n.T("报告已导出到「下载」"), Description: filepath.Base(path),
		Action: l10n.T("打开文件夹"), OnAction: func() { st.reveal(path) }})
}

// writeReport saves the report as Trafend-安全报告-YYYYMMDD-HHMM.md,
// with a number after it when that name is taken.
func writeReport(dir string, d reportData) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	base := "Trafend-" + l10n.T("安全报告") + "-" + d.at.Format("20060102-1504")
	path := filepath.Join(dir, base+".md")
	for n := 2; ; n++ {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			break
		}
		path = filepath.Join(dir, fmt.Sprintf("%s-%d.md", base, n))
	}
	return path, os.WriteFile(path, []byte(reportMarkdown(d, newRedactor())), 0o644)
}

// cell makes text safe in a Markdown table cell.
func cell(s string) string {
	s = strings.NewReplacer("|", `\|`, "\r", " ", "\n", " ").Replace(s)
	if s == "" {
		return "—"
	}
	return s
}

// remoteAddr hides addresses on the local network; a server's address is
// evidence and stays.
func remoteAddr(ip string) string {
	if a, err := netip.ParseAddr(ip); err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()) {
		return l10n.T("<内网IP>")
	}
	return ip
}

var stateText = map[apitypes.AppState]string{apitypes.Allowed: l10n.N("允许联网"), apitypes.Denied: l10n.N("已拒绝联网"), apitypes.Undecided: l10n.N("还没决定")}

// reportMarkdown is the report itself.
func reportMarkdown(d reportData, rd *redactor) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	from := d.at.AddDate(0, 0, -6)
	from = time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location())
	stamp := "2006-01-02 15:04"
	w("# %s\n\n", l10n.T("Trafend 安全报告"))
	w("- %s\n", l10n.Tf("生成时间：%s", d.at.Format(stamp)))
	w("- %s\n", l10n.Tf("时间范围：%s 至 %s（最近 7 天）", from.Format(stamp), d.at.Format(stamp)))
	w("- %s\n", l10n.Tf("系统：%s", d.os))
	w("- %s\n", l10n.Tf("Trafend 版本：%s", cmpOr(d.version, l10n.T("开发版"))))
	if d.status.Text != "" {
		w("- %s\n", l10n.Tf("保护状态：%s", rd.clean(d.status.Text)))
	}
	w("- %s\n\n", l10n.Tn(len(d.items), "发现：%d 处", len(d.items)))
	w("> %s\n", sentences(l10n.T("本报告由 Trafend 在本机生成。用户名、电脑名、邮箱和本机地址已隐去。"),
		l10n.T("Trafend 只检测和提醒，不会因为这些发现自动拦截；它只是线索，可能有误报。")))
	if len(d.items) == 0 {
		w("\n%s\n", l10n.T("没有需要报告的发现。"))
	}
	row := func(k, v string) { w("| %s | %s |\n", k, v) }
	for i, it := range d.items {
		w("\n## %d. %s\n\n", i+1, rd.clean(it.title))
		w("| %s | %s |\n|---|---|\n", l10n.C("table", "项目"), l10n.T("内容"))
		row(l10n.T("类别"), cell(joinDesc(it.source, it.level)))
		if it.appName != "" {
			row(l10n.C("field", "应用"), cell(rd.clean(it.appName)))
		}
		if it.path != "" {
			row(l10n.T("位置"), cell(rd.clean(it.path)))
		}
		if it.domain != "" {
			row(l10n.T("去向"), cell(it.domain))
		}
		if !it.since.IsZero() {
			row(l10n.T("最早发现"), it.since.Local().Format(stamp))
		}
		ack := l10n.T("还没确认")
		if it.acked {
			ack = l10n.T("已确认没问题")
		}
		row(l10n.T("你的确认"), ack)
		w("\n")
		for _, p := range []string{it.detail, it.sees, it.advice} {
			if p == "" {
				continue
			}
			if p == it.sees {
				p = l10n.Tf("能看到：%s", p)
			}
			w("%s\n\n", rd.clean(p))
		}
		if len(it.evidence) > 0 {
			w("### %s\n\n", l10n.T("证据"))
			for _, e := range it.evidence {
				w("- %s\n", rd.clean(e))
			}
			w("\n")
		}
		w("### %s\n\n", l10n.T("Trafend 做了什么"))
		w("- %s\n", l10n.T("发现后提醒了你，没有自动拦截。"))
		if s, ok := stateText[it.appState]; ok && it.appID != "" {
			w("- %s\n", l10n.Tf("这个应用现在：%s。", l10n.T(s)))
		}
		if p := it.conns; p != nil && p.Stats != nil {
			w("- %s\n", l10n.Tn(p.Total, "最近 7 天相关的连接 %d 次：放行 %d 次，拦截 %d 次。", p.Total, p.Stats.Allowed, p.Stats.Blocked))
		}
		w("\n")
		if p := it.conns; p != nil && len(p.Items) > 0 {
			title := l10n.T("相关连接（最近 7 天）")
			if p.Total > len(p.Items) {
				title = l10n.Tn(len(p.Items), "相关连接（最近 7 天，最新 %d 条）", len(p.Items))
			}
			w("### %s\n\n", title)
			heads := []string{l10n.T("时间"), l10n.C("field", "应用"), l10n.T("目标"), l10n.T("方向"), l10n.T("结果"), l10n.T("原因"), l10n.T("上传"), l10n.T("下载")}
			w("| %s |\n|---|---|---|---|---|---|---|---|\n", strings.Join(heads, " | "))
			for _, c := range p.Items {
				target := c.Domain
				if target == "" {
					target = remoteAddr(c.RemoteIP)
				}
				if c.RemotePort > 0 {
					target += fmt.Sprintf(":%d", c.RemotePort)
				}
				dir := map[string]string{"in": l10n.T("传入"), "out": l10n.T("传出")}[c.Direction]
				verdict := l10n.T("放行")
				if c.Verdict == apitypes.Block {
					verdict = l10n.C("chart", "拦截")
				}
				w("| %s | %s | %s | %s | %s | %s | %s | %s |\n", c.Start.Local().Format("01-02 15:04:05"), cell(rd.clean(c.AppName)),
					cell(target), cell(dir), verdict, cell(rd.clean(c.Reason.Text)), humanBytes(c.BytesOut), humanBytes(c.BytesIn))
			}
			w("\n")
		}
	}
	return b.String()
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
