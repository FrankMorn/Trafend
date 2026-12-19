// Package status turns the modules' health into one traffic light and a
// sentence (design §4.10), and runs the end-to-end self-check.
package status

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Inputs is what the status is computed from.
type Inputs struct {
	Paused       bool
	PausedUntil  time.Time
	Captive      bool
	ListsReady   bool
	UpstreamOK   bool
	UpstreamName string
	SelfCheck    string // ok, failed, pending
	Platform     string
	Intercepting bool // a platform interceptor is running
	AskNewApps   bool
	Pending      int
	// DNSFallback: the network's own DNS stands in for unreachable
	// encrypted resolvers.
	DNSFallback   bool
	LearningUntil time.Time
	Stopped       bool
	StoppedUntil  time.Time
	// Problem is what the interception layer reports as wrong (watchdog).
	Problem string
	// ListsProblem: the lists are stale or an update was refused
	// (lists.Problem).
	ListsProblem string
	// FailOpens is how often in the past day the watchdog switched
	// interception off (everything let through until the restart).
	FailOpens int
}

// Compute makes the status. The worst problem decides the light; the
// sentence names it in plain words.
func Compute(in Inputs) apitypes.Status {
	s := apitypes.Status{Paused: in.Paused, PausedUntil: in.PausedUntil, Captive: in.Captive,
		SelfCheck: in.SelfCheck, ListsReady: in.ListsReady, Upstream: in.UpstreamName,
		Platform: in.Platform, Pending: in.Pending, DNSFallback: in.DNSFallback, LearningUntil: in.LearningUntil,
		Stopped: in.Stopped, StoppedUntil: in.StoppedUntil}
	mod := func(name string, l apitypes.Level, text string) {
		s.Modules = append(s.Modules, apitypes.ModuleStatus{Name: name, Level: l, Text: text})
	}
	if in.ListsReady && in.ListsProblem != "" {
		mod("lists", apitypes.Yellow, l10n.T(in.ListsProblem))
	} else if in.ListsReady {
		mod("lists", apitypes.Green, l10n.T("拦截列表已加载"))
	} else {
		mod("lists", apitypes.Yellow, l10n.T("正在下载拦截列表"))
	}
	if in.UpstreamOK {
		mod("dns", apitypes.Green, l10n.Tf("DNS 服务商：%s", in.UpstreamName))
	} else if in.DNSFallback {
		mod("dns", apitypes.Yellow, l10n.Tf("无法连接 %s，暂用网络默认 DNS", in.UpstreamName))
	} else {
		mod("dns", apitypes.Red, l10n.Tf("无法连接 DNS 服务商 %s", in.UpstreamName))
	}
	if in.Problem != "" {
		mod("firewall", apitypes.Red, l10n.T(in.Problem))
	} else if in.Stopped {
		mod("firewall", apitypes.Yellow, l10n.T("网络保护已关闭（游戏模式）"))
	} else if in.Intercepting && in.FailOpens > 0 {
		mod("firewall", apitypes.Yellow, failOpenText(in.FailOpens))
	} else if in.Intercepting {
		mod("firewall", apitypes.Green, l10n.T("应用防火墙运行中"))
	} else {
		mod("firewall", apitypes.Yellow, l10n.T("应用防火墙未运行（仅过滤 DNS）"))
	}
	switch in.SelfCheck {
	case "ok":
		mod("selfcheck", apitypes.Green, l10n.T("自检通过"))
	case "failed":
		mod("selfcheck", apitypes.Yellow, l10n.T("自检未通过：系统 DNS 未经过 Trafend"))
	default:
		mod("selfcheck", apitypes.Yellow, l10n.T("正在自检"))
	}

	s.Level, s.Protecting = apitypes.Green, true
	switch {
	case in.Problem != "":
		s.Level, s.Protecting = apitypes.Red, false
		s.Text = l10n.Tf("%s。重新打开 Trafend 即可恢复。", l10n.T(in.Problem))
	case in.Stopped:
		s.Level, s.Protecting = apitypes.Yellow, false
		if in.StoppedUntil.IsZero() {
			s.Text = l10n.T("网络保护已关闭（游戏模式），需手动恢复。")
		} else {
			s.Text = l10n.Tf("网络保护已关闭（游戏模式），%s 自动恢复。", in.StoppedUntil.Local().Format("15:04"))
		}
	case in.Paused:
		s.Level, s.Protecting = apitypes.Yellow, false
		if in.PausedUntil.IsZero() {
			s.Text = l10n.T("保护已暂停，需手动恢复。")
		} else {
			s.Text = l10n.Tf("保护已暂停，%s 自动恢复。", in.PausedUntil.Local().Format("15:04"))
		}
	case !in.UpstreamOK && in.DNSFallback:
		s.Level = apitypes.Yellow
		s.Text = l10n.T("加密 DNS 不可用（可能是 Wi‑Fi 尚未登录），暂用网络默认 DNS，拦截不受影响。")
	case !in.UpstreamOK:
		s.Level = apitypes.Red
		s.Text = l10n.T("无法连接 DNS 服务商，网页可能无法打开。可在设置中更换服务商。")
	case in.Captive:
		s.Level = apitypes.Yellow
		s.Text = l10n.T("请在弹出的页面中登录 Wi‑Fi，登录页已临时放行。")
	case !in.ListsReady:
		s.Level = apitypes.Yellow
		s.Text = l10n.T("保护尚未就绪：正在下载拦截列表。")
	case in.ListsProblem != "":
		s.Level = apitypes.Yellow
		s.Text = l10n.Tf("%s。其他保护不受影响。", l10n.T(in.ListsProblem))
	case in.Intercepting && in.FailOpens > 0:
		s.Level = apitypes.Yellow
		s.Text = l10n.Tf("%s，现已恢复。", failOpenText(in.FailOpens))
	case in.SelfCheck == "failed":
		s.Level = apitypes.Yellow
		s.Text = l10n.T("其他程序（如 VPN）正在接管网络，保护可能不完整。")
	case !in.Intercepting:
		s.Level = apitypes.Yellow
		s.Text = l10n.T("正在过滤广告和恶意网站，但应用防火墙未运行。")
	case !in.LearningUntil.IsZero():
		s.Text = l10n.Tf("熟悉期：%s 前新应用直接允许联网，之后询问。", in.LearningUntil.Local().Format("15:04"))
	default:
		if in.AskNewApps {
			s.Text = l10n.T("一切正常。新应用首次联网时询问。")
		} else {
			s.Text = l10n.T("一切正常。新应用直接允许联网。")
		}
	}
	return s
}

// SelfChecker proves that DNS queries really pass through Trafend: it
// resolves a random name under the self-check zone and waits for the
// resolver to see it.
type SelfChecker struct {
	mu   sync.Mutex
	seen map[string]chan struct{}
	// Via, when set, sends the query to this address (development mode);
	// otherwise the system resolver is used.
	Via string
	// Lookup, when set, makes the query instead (macOS: the core runs in
	// the system extension, whose own lookups never pass its DNS proxy, so
	// another process has to ask).
	Lookup func(ctx context.Context, name string)
}

// Seen is called by the resolver for every self-check name.
func (c *SelfChecker) Seen(token string) {
	c.mu.Lock()
	ch, ok := c.seen[token]
	if ok {
		delete(c.seen, token)
	}
	c.mu.Unlock()
	if ok {
		close(ch)
	}
}

// Run performs one check.
func (c *SelfChecker) Run(ctx context.Context, zone string) bool {
	var b [6]byte
	rand.Read(b[:])
	token := hex.EncodeToString(b[:])
	ch := make(chan struct{})
	c.mu.Lock()
	if c.seen == nil {
		c.seen = map[string]chan struct{}{}
	}
	c.seen[token] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.seen, token)
		c.mu.Unlock()
	}()
	name := token + "." + zone
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	go func() {
		if c.Lookup != nil {
			c.Lookup(ctx, name)
			return
		}
		if c.Via != "" {
			m := new(mdns.Msg)
			m.SetQuestion(name, mdns.TypeTXT)
			(&mdns.Client{Timeout: 3 * time.Second}).ExchangeContext(ctx, m, c.Via)
			return
		}
		net.DefaultResolver.LookupTXT(ctx, name)
	}()
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	}
}

func failOpenText(n int) string {
	return l10n.Tn(n, "过去 24 小时 Trafend 无响应 %d 次，自动重启前的短暂期间内所有连接均被放行", n)
}
