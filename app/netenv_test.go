package main

import (
	"fmt"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// sampleNetEnv is a café's Wi-Fi, public and tightened, with ten devices.
func sampleNetEnv() apitypes.NetEnv {
	now := time.Now()
	env := apitypes.NetEnv{Tightened: true, Network: &apitypes.NetProfile{ID: "a0:11:22:33:44:55|Starbucks-WiFi",
		Name: "Starbucks-WiFi", SSID: "Starbucks-WiFi", Wireless: true, Interface: "WLAN", Local: "10.20.0.117/22",
		Gateway: "10.20.0.1", GatewayMAC: "a0:11:22:33:44:55", DNS: []string{"10.20.0.1", "114.114.114.114"},
		Category: "public", Type: apitypes.NetPublic, First: now.Add(-50 * 24 * time.Hour)}}
	env.Devices = append(env.Devices, apitypes.LANDevice{IP: "10.20.0.1", MAC: "a0:11:22:33:44:55", Gateway: true, Online: true,
		First: now.Add(-50 * 24 * time.Hour), Last: now})
	for i := range 9 {
		mac := fmt.Sprintf("b4:2e:99:10:00:%02x", i)
		if i%3 == 1 {
			mac = fmt.Sprintf("da:%02x:4f:91:aa:%02x", i, i) // random
		}
		env.Devices = append(env.Devices, apitypes.LANDevice{IP: fmt.Sprintf("10.20.0.%d", 20+i*7), MAC: mac, Random: i%3 == 1,
			Online: i%2 == 0, New: i == 4, First: now.Add(-time.Duration(i*13) * time.Hour), Last: now.Add(-time.Duration(i*25) * time.Minute)})
	}
	return env
}

// sampleHomeEnv is a home Wi-Fi the user called 家庭.
func sampleHomeEnv() apitypes.NetEnv {
	env := sampleNetEnv()
	n := *env.Network
	n.ID, n.Name, n.SSID, n.Type, n.TypeSet, n.Category = "a0:11:22:33:44:55|Home-5G", "Home-5G", "Home-5G", apitypes.NetHome, true, "public"
	env.Network, env.Tightened = &n, false
	return env
}

// sampleNetRisk is the network watch's findings.
func sampleNetRisk() apitypes.RiskReport {
	r := sampleRisk()
	r.Findings = append([]apitypes.RiskFinding{
		{ID: "arp:k:00:0c:29:aa:bb:cc", Kind: "arp", Level: "notice", Domain: "10.20.0.1",
			Title:    "网关的硬件地址发生变化",
			Detail:   "Home-5G · 网关 10.20.0.1 由 a0:11:22:33:44:55 变为 00:0c:29:aa:bb:cc",
			Evidence: []string{"网络：Home-5G", "时间：12-18 14:02", "新地址同时属于局域网设备 10.20.0.66，它可能在冒充网关"},
			Advice:   "网络未变而网关的硬件地址改变，可能有人冒充网关截取流量（ARP 欺骗），公共 Wi‑Fi 上较常见；更换或重启路由器也会如此。如无此类操作，请暂停登录、支付等敏感操作，改用手机热点或开启 VPN。"},
		{ID: "landevice:k:b4:2e:99:10:00:04", Kind: "landevice", Level: "info", Domain: "10.20.0.48",
			Title: "局域网新设备：10.20.0.48 b4:2e:99:10:00:04", Detail: "Home-5G · 首次出现于 13:40",
			Advice: "如不认识这台设备，可在路由器管理页面查看已连接的设备，必要时修改 Wi‑Fi 密码。"},
	}, r.Findings...)
	return r
}

// sampleHijack: the gateway impersonated and a proxy out on the
// internet at once.
func sampleHijack() apitypes.RiskReport {
	r := sampleNetRisk()
	proxy := apitypes.RiskFinding{ID: "proxy:203.0.113.9:3128", Kind: "proxy", Level: "notice", Domain: "203.0.113.9",
		Title: "系统代理指向外部服务器", Detail: "多数应用的联网经 203.0.113.9:3128 转发，它能看到你访问了哪些网站",
		Evidence: []string{"系统代理：203.0.113.9:3128"},
		Advice:   "如果不是你或公司设置的，请在「设置 → 网络和 Internet → 代理」中关闭，并检查最近安装的软件。"}
	hijack := apitypes.RiskFinding{ID: "hijack:1", Kind: "hijack", Level: "notice", Title: "当前网络存在流量劫持风险",
		Detail: "同时发现 2 项异常", Evidence: []string{"网关的硬件地址发生变化", "系统代理指向外部服务器"},
		Advice: "暂停登录、支付等敏感操作，断开这个网络，改用手机热点后重新体检。各项异常的详情见下方。"}
	r.Findings = append([]apitypes.RiskFinding{hijack, proxy}, r.Findings...)
	return r
}

// TestNetenvViews: the overview names the network and its type; the
// security check shows the network, the devices (folded beyond eight) and
// the network's findings apart from the apps' behaviour.
func TestNetenvViews(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	st.goTo(route{page: "home"})
	h.settle()
	st.r.netenv = sampleNetEnv()
	h.settle()
	h.must("Starbucks-WiFi · 已阻止其他设备主动连入")
	h.must("公共网络")

	st.goTo(route{page: "privacy"})
	h.settle()
	st.r.netenv, st.r.risk = sampleHomeEnv(), sampleNetRisk()
	h.tt.SetSize(1120, 2600)
	h.settle()
	// nothing to handle: the devices fold into a line under 了解这台电脑
	h.must("了解这台电脑")
	h.must("10 台")
	if h.has("随机地址（手机隐私功能）") {
		t.Fatal("devices should be folded into their line")
	}
	h.click("局域网设备")
	h.tt.SetSize(1120, 3400)
	h.settle()
	for _, s := range []string{"网络环境", "网关的硬件地址发生变化", "10.20.0.1 · a0:11:22:33:44:55", "局域网设备",
		"随机地址（手机隐私功能）", "显示全部 10 台", "认识此设备", "知道了"} {
		h.must(s)
	}
	if h.has("10.20.0.76") {
		t.Fatal("devices beyond eight should be folded")
	}
	h.click("显示全部 10 台")
	h.must("10.20.0.76")
	h.must("收起")
	if ackText(sampleNetRisk().Findings[0]) != "知道了" || !netFinding(sampleNetRisk().Findings[1]) || netFinding(sampleRisk().Findings[0]) {
		t.Fatal("network findings")
	}
}
