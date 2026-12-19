// Package metered tells whether the network is paid by the amount used (a
// phone's hotspot, mobile data, a connection the user set as metered),
// which apps to pause on it, and which use a lot of it (计费网络省流).
//
// Detection only reads system state. What happens on a metered network is
// the user's choice: the pausing is a setting they turn on.
package metered

import (
	"net/netip"
	"path/filepath"
	"strings"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Why the network counts as metered.
const (
	WhyWindows = "windows" // the system's own cost for the connection
	WhyHotspot = "hotspot" // a phone's hotspot, by its addresses
	WhyMobile  = "mobile"  // a mobile data adapter is the way out
)

// State is whether the network is metered now, and why.
type State struct {
	Metered bool
	Why     string
}

// Text says why in words.
func Text(why string) string {
	switch why {
	case WhyWindows:
		return l10n.T("按流量计费的网络（系统设置）")
	case WhyHotspot:
		return l10n.T("手机热点")
	case WhyMobile:
		return l10n.T("移动数据网络")
	}
	return ""
}

// Adapter is a network adapter that is up, as the detection sees it.
type Adapter struct {
	Wireless bool         // Wi‑Fi
	Mobile   bool         // mobile broadband (WWAN)
	Gateways []netip.Addr // its default gateways
}

// Connection costs as Windows reports them (NLM_CONNECTION_COST).
const (
	CostUnrestricted  = 0x1
	CostFixed         = 0x2 // a data plan with a cap
	CostVariable      = 0x4 // paid by the byte
	CostOverDataLimit = 0x10000
	CostRoaming       = 0x40000
)

// Combine decides from the system's cost (when it could be read) and the
// adapters: metered when the system says so, or when the way out looks
// like a phone's hotspot or is mobile data. The system's word comes
// first; the addresses catch the hotspots Windows does not mark.
func Combine(cost uint32, costOK bool, adapters []Adapter) State {
	if costOK && cost&(CostFixed|CostVariable|CostOverDataLimit|CostRoaming) != 0 {
		return State{true, WhyWindows}
	}
	for _, a := range adapters {
		if len(a.Gateways) == 0 {
			continue // not a way out
		}
		if a.Mobile {
			return State{true, WhyMobile}
		}
		if !a.Wireless {
			continue
		}
		for _, gw := range a.Gateways {
			if Hotspot(gw) {
				return State{true, WhyHotspot}
			}
		}
	}
	return State{}
}

var (
	iosGateway     = netip.MustParseAddr("172.20.10.1")       // iPhone 个人热点
	androidHotspot = netip.MustParsePrefix("192.168.43.0/24") // Android 便携式热点（多数机型）
)

// Hotspot reports whether a Wi‑Fi gateway has a phone hotspot's address:
// an iPhone is 172.20.10.1 (it hands out 172.20.10.0/28), most Android
// phones 192.168.43.1. Newer Android versions pick random subnets;
// they announce the cost in DHCP (ANDROID_METERED), which Windows reads
// and reports as the system's cost.
func Hotspot(gw netip.Addr) bool {
	gw = gw.Unmap()
	return gw == iosGateway || androidHotspot.Contains(gw) && gw.As4()[3] == 1
}

// bulky are programs that move a lot in the background: cloud sync,
// game stores and launchers, updaters. They are suggested for pausing on a
// metered network; the user decides. Lower case, without .exe.
var bulky = map[string]bool{
	// cloud sync and backup
	"onedrive": true, "dropbox": true, "baidunetdisk": true, "baidunetdiskhost": true, "googledrivefs": true,
	"icloud": true, "icloudservices": true, "icloudphotos": true, "icloudckks": true, "icloudhome": true, "icloud drive": true,
	"nutstore": true, "aliyundrive": true, "synologydrive": true, "boxsync": true, "box": true, "megasync": true,
	"pcloud": true, "backblaze": true, "bztransmit": true, "bzbui": true, "quarkcloud": true, "xunlei": true,
	"thunder": true, "123pan": true, "weiyun": true, "tencentdocs": true,
	// game stores and launchers
	"steam": true, "steamservice": true, "epicgameslauncher": true, "epicwebhelper": true, "battle.net": true,
	"eadesktop": true, "origin": true, "upc": true, "ubisoftconnect": true, "galaxyclient": true, "wegame": true,
	"riotclientservices": true, "mihoyolauncher": true, "hyp": true,
	// updaters
	"googleupdate": true, "msedgeupdate": true, "microsoftedgeupdate": true, "updater": true, "update": true,
	"squirrel": true, "adobearm": true, "officeclicktorun": true,
}

// Suggested reports whether an app is the kind that moves a lot in the
// background. System components are never suggested: they share one
// svchost process per group of services, so pausing one would pause them
// all (Windows Update's delivery shares a process with DNS).
func Suggested(a apitypes.App) bool {
	if a.System || a.Path == "" {
		return false
	}
	exe := strings.ToLower(filepath.Base(strings.ReplaceAll(a.Path, `\`, "/")))
	exe = strings.TrimSuffix(exe, ".exe")
	return bulky[exe] || bulky[strings.ToLower(a.Name)]
}
