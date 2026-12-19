package netenv

import (
	"fmt"
	"hash/fnv"
	"slices"
	"strings"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Signal is one sign that traffic may be taken on its way: the gateway
// impersonated, the DNS servers replaced, a proxy or a hosts entry
// sending sites elsewhere, a certificate not the site's.
type Signal struct {
	ID, Kind, Text string
}

// signalKinds: what counts, open and worth a look (notice).
var signalKinds = map[string]bool{"arp": true, "dnschange": true, "proxy": true, "hosts": true}

// Signals are the open findings that point at traffic being taken.
func Signals(fs []apitypes.RiskFinding, acked func(id string) bool) []Signal {
	var out []Signal
	for _, f := range fs {
		if signalKinds[f.Kind] && f.Level == "notice" && !acked(f.ID) {
			out = append(out, Signal{ID: f.ID, Kind: f.Kind, Text: f.Title})
		}
	}
	return out
}

// Correlate raises the alarm when signs of two kinds or more stand at
// once: each alone has plain causes (a new router, a proxy app), together
// they are what taking someone's traffic looks like.
func Correlate(signals []Signal) (apitypes.RiskFinding, bool) {
	kinds := map[string]bool{}
	for _, s := range signals {
		kinds[s.Kind] = true
	}
	if len(kinds) < 2 {
		return apitypes.RiskFinding{}, false
	}
	ids := make([]string, 0, len(signals))
	var ev []string
	for _, s := range signals {
		ids = append(ids, s.ID)
		ev = append(ev, s.Text)
	}
	slices.Sort(ids)
	h := fnv.New64a()
	h.Write([]byte(strings.Join(ids, "\n")))
	return apitypes.RiskFinding{ID: fmt.Sprintf("hijack:%x", h.Sum64()), Kind: "hijack", Level: "notice",
		Title:    l10n.T("当前网络存在流量劫持风险"),
		Detail:   l10n.Tn(len(signals), "同时发现 %d 项异常", len(signals)),
		Evidence: ev,
		Advice:   l10n.T("暂停登录、支付等敏感操作，断开这个网络，改用手机热点后重新体检。各项异常的详情见下方。")}, true
}
