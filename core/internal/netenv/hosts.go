package netenv

import (
	"bufio"
	"bytes"
	"fmt"
	"hash/fnv"
	"net/netip"
	"runtime"
	"slices"
	"strings"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// HostsEntry is one name the hosts file gives an address.
type HostsEntry struct {
	IP, Name string
}

// ParseHosts reads a hosts file: the names it sets, localhost's and
// those apps keep there for themselves (Tailscale's MagicDNS section,
// Docker's names) left out.
func ParseHosts(data []byte) []HostsEntry {
	var out []HostsEntry
	managed := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.Contains(line, "TailscaleHostsSectionStart"):
			managed = true
		case strings.Contains(line, "TailscaleHostsSectionEnd"):
			managed = false
		}
		if managed {
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fs := strings.Fields(line)
		if len(fs) < 2 {
			continue
		}
		if _, err := netip.ParseAddr(fs[0]); err != nil {
			continue
		}
		for _, n := range fs[1:] {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			switch n {
			case "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback":
				continue
			}
			if strings.HasSuffix(n, ".ts.net") || strings.HasSuffix(n, ".docker.internal") {
				continue
			}
			out = append(out, HostsEntry{IP: fs[0], Name: n})
		}
	}
	return out
}

// blocked: the entry sends its name nowhere (an ad list, a block).
func (e HostsEntry) blocked() bool {
	a, err := netip.ParseAddr(e.IP)
	return err == nil && (a.Unmap().IsLoopback() || a.Unmap().IsUnspecified())
}

// sensitiveSites are sites a changed address there would matter for:
// sign-in, payment, mail, updates.
var sensitiveSites = []string{
	"microsoft.com", "windowsupdate.com", "windows.com", "live.com", "office.com", "microsoftonline.com",
	"apple.com", "icloud.com", "google.com", "gmail.com", "googleapis.com", "github.com",
	"baidu.com", "qq.com", "wechat.com", "weixin.qq.com", "alipay.com", "taobao.com", "tmall.com", "jd.com",
	"paypal.com", "amazon.com", "facebook.com", "x.com", "twitter.com", "bilibili.com", "163.com", "126.com",
	"icbc.com.cn", "ccb.com", "boc.cn", "abchina.com", "bankcomm.com", "cmbchina.com", "psbc.com",
	"steampowered.com", "steamcommunity.com", "outlook.com",
}

// securitySites are update and security services: blocking them keeps
// the computer from updates or its antivirus from working.
var securitySites = []string{
	"windowsupdate.com", "update.microsoft.com", "wdcp.microsoft.com", "wd.microsoft.com", "smartscreen.microsoft.com",
	"kaspersky.com", "kaspersky-labs.com", "eset.com", "avast.com", "avg.com", "mcafee.com", "norton.com",
	"symantec.com", "bitdefender.com", "malwarebytes.com", "huorong.cn", "360.cn", "360safe.com", "qihoo.net",
}

func under(name string, sites []string) bool {
	for _, s := range sites {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

// HostsFindings tell what the hosts file changes: sites sent to another
// address (worth a look when they are sign-in, payment or update sites)
// and security or update services blocked. Ad lists and a developer's
// own names on this computer are left alone.
func HostsFindings(es []HostsEntry) []apitypes.RiskFinding {
	var moved, sensitive, blocked []HostsEntry
	for _, e := range es {
		switch {
		case e.blocked():
			if under(e.Name, securitySites) {
				blocked = append(blocked, e)
			}
		case under(e.Name, sensitiveSites) || strings.Contains(e.Name, "bank"):
			sensitive = append(sensitive, e)
		default:
			moved = append(moved, e)
		}
	}
	var out []apitypes.RiskFinding
	if len(sensitive) > 0 {
		advice := l10n.T("可能是为了加速或调试，也可能是恶意软件把你引到假网站。不是你修改的，请用记事本（以管理员身份）打开 hosts 文件删除这些行，并查杀病毒。")
		if runtime.GOOS == "darwin" {
			advice = l10n.T("可能是为了加速或调试，也可能是恶意软件把你引到假网站。不是你修改的，请在「终端」中运行 sudo nano /etc/hosts 删除这些行，并检查最近安装的软件。")
		}
		out = append(out, hostsFinding("hosts:sites:", sensitive, "notice",
			l10n.Tf("hosts 文件改写了 %s 的地址", names(sensitive)),
			l10n.T("访问这些网站时不经过 DNS，直接连到文件中写的地址。"),
			advice))
	}
	if len(moved) > 0 {
		out = append(out, hostsFinding("hosts:other:", moved, "info",
			l10n.Tf("hosts 文件为 %s 指定了地址", names(moved)),
			l10n.T("访问时不经过 DNS，直接连到文件中写的地址。"),
			l10n.T("常见于开发调试、内网服务或加速工具。不认识的条目可以删除。")))
	}
	if len(blocked) > 0 {
		out = append(out, hostsFinding("hosts:blocked:", blocked, "info",
			l10n.Tf("hosts 文件屏蔽了 %s", names(blocked)),
			l10n.T("这些更新或安全服务无法连接。"),
			l10n.T("常见于关闭自动更新的工具和破解软件，也可能是恶意软件阻止杀毒软件更新。不是你修改的，请删除这些行。")))
	}
	return out
}

func hostsFinding(prefix string, es []HostsEntry, level, title, detail, advice string) apitypes.RiskFinding {
	h := fnv.New64a()
	var ev []string
	for _, e := range es {
		fmt.Fprintf(h, "%s %s\n", e.IP, e.Name)
		if len(ev) < 12 {
			ev = append(ev, e.IP+"  "+e.Name)
		}
	}
	if len(es) > len(ev) {
		ev = append(ev, l10n.Tn(len(es)-len(ev), "另有 %d 条", len(es)-len(ev)))
	}
	return apitypes.RiskFinding{ID: fmt.Sprintf("%s%x", prefix, h.Sum64()), Kind: "hosts", Level: level, Domain: es[0].Name,
		Title: title, Detail: detail, Evidence: ev, Advice: advice}
}

// names: the first two names, then how many more.
func names(es []HostsEntry) string {
	var ns []string
	for _, e := range es {
		if !slices.Contains(ns, e.Name) {
			ns = append(ns, e.Name)
		}
	}
	if len(ns) <= 2 {
		return strings.Join(ns, l10n.T("、"))
	}
	return l10n.Tn(len(ns), "%s 等 %d 个域名", strings.Join(ns[:2], l10n.T("、")), len(ns))
}
