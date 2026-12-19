package netenv

import (
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strings"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Proxy is a user's system proxy as set: the proxy server (Windows'
// ProxyServer, "127.0.0.1:7890" or "http=…;https=…") and the automatic
// configuration script (PAC). Empty: not used.
type Proxy struct {
	Server string
	PAC    string
}

// ProxyTarget is one place a proxy setting sends traffic, with what the
// engine found there.
type ProxyTarget struct {
	PAC     bool   // the PAC script's address, not a proxy server
	Addr    string // host:port as set
	Host    string
	Port    uint16
	Local   bool   // this computer
	Private bool   // a LAN or company address
	App     string // the app listening there (Local), "" unknown
	Dead    bool   // Local and nobody listens (seen twice in a row)
}

// Targets are where p sends traffic: its first proxy server and its PAC
// script's address.
func (p Proxy) Targets() []ProxyTarget {
	var out []ProxyTarget
	if p.Server != "" {
		s := strings.Split(p.Server, ";")[0]
		if i := strings.Index(s, "="); i >= 0 {
			s = s[i+1:]
		}
		s = strings.TrimPrefix(strings.TrimPrefix(s, "http://"), "socks=")
		if t, ok := target(s, "80"); ok {
			out = append(out, t)
		}
	}
	if u, err := url.Parse(p.PAC); err == nil && u.Host != "" {
		def := "80"
		if u.Scheme == "https" {
			def = "443"
		}
		if t, ok := target(u.Host, def); ok {
			t.PAC, t.Addr = true, p.PAC
			out = append(out, t)
		}
	}
	return out
}

func target(hostport, defPort string) (ProxyTarget, bool) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, defPort
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return ProxyTarget{}, false
	}
	n := 0
	for _, r := range port {
		if r < '0' || r > '9' {
			return ProxyTarget{}, false
		}
		n = n*10 + int(r-'0')
	}
	t := ProxyTarget{Addr: net.JoinHostPort(host, port), Host: host, Port: uint16(n)}
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		t.Local = a.IsLoopback() || a.IsUnspecified()
		t.Private = a.IsPrivate() || a.IsLinkLocalUnicast()
	} else {
		h := strings.ToLower(host)
		t.Local = h == "localhost"
		t.Private = !strings.Contains(h, ".") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") ||
			strings.HasSuffix(h, ".corp") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".intranet")
	}
	return t, true
}

// ProxyFinding tells one proxy target: a proxy app on this computer
// (for reference), one that is gone (connections fail), a company's, or
// a server out on the internet (worth a look). Only informs: nothing is
// changed.
func ProxyFinding(t ProxyTarget) apitypes.RiskFinding {
	what := l10n.T("系统代理")
	if t.PAC {
		what = l10n.T("自动代理脚本（PAC）")
	}
	f := apitypes.RiskFinding{Kind: "proxy", Domain: t.Host,
		Evidence: []string{l10n.Tf("%s：%s", what, t.Addr)}}
	mac := runtime.GOOS == "darwin"
	switch {
	case t.Local && t.Dead:
		f.ID, f.Level = "proxy:dead:"+t.Addr, "notice"
		f.Title = l10n.Tf("%s指向的程序没有运行", what)
		f.Detail = l10n.Tf("%s 上没有程序在接收连接", t.Addr)
		f.Advice = l10n.T("多数应用会因此连不上网，常见于代理或 VPN 软件退出后没有还原设置。重新打开那个软件，或在「设置 → 网络和 Internet → 代理」中关闭代理。")
		if mac {
			f.Advice = l10n.T("多数应用会因此连不上网，常见于代理或 VPN 软件退出后没有还原设置。重新打开那个软件，或在「系统设置 → 网络」中当前网络的「详细信息 → 代理」里关闭代理。")
		}
	case t.Local:
		app := t.App
		f.ID, f.Level = "proxy:"+t.Addr+":"+app, "info"
		if app == "" {
			app, f.Level = l10n.T("未知程序"), "notice"
		}
		f.AppName = t.App
		f.Title = l10n.Tf("%s由「%s」处理", what, app)
		f.Detail = l10n.Tf("多数应用的联网经 %s 转发", t.Addr)
		f.Evidence = append(f.Evidence, l10n.Tf("接收程序：%s", app))
		f.Advice = l10n.T("常见于代理和 VPN 软件。是你在用的软件可确认；否则检查这个程序的来源，并在「设置 → 网络和 Internet → 代理」中关闭代理。")
		if mac {
			f.Advice = l10n.T("常见于代理和 VPN 软件。是你在用的软件可确认；否则检查这个程序的来源，并在「系统设置 → 网络」中当前网络的「详细信息 → 代理」里关闭代理。")
		}
	case t.Private:
		f.ID, f.Level = "proxy:"+t.Addr, "info"
		f.Title = l10n.Tf("%s：%s", what, t.Addr)
		f.Detail = l10n.T("多数应用的联网经局域网内的这台服务器转发")
		f.Advice = l10n.T("通常是公司或学校网络设置的代理。")
	default:
		f.ID, f.Level = "proxy:"+t.Addr, "notice"
		f.Title = l10n.Tf("%s指向外部服务器", what)
		f.Detail = l10n.Tf("多数应用的联网经 %s 转发，它能看到你访问了哪些网站", t.Addr)
		f.Advice = l10n.T("如果不是你或公司设置的，请在「设置 → 网络和 Internet → 代理」中关闭，并检查最近安装的软件。")
		if mac {
			f.Advice = l10n.T("如果不是你或公司设置的，请在「系统设置 → 网络」中当前网络的「详细信息 → 代理」里关闭，并检查最近安装的软件。")
		}
	}
	return f
}
