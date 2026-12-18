// Package exposure tells what this computer lets other devices reach:
// the ports programs wait on, and the ones the router forwards to it from
// the internet (read over UPnP). It only reads and tells; it never opens,
// closes or forwards anything.
package exposure

import "trafend.local/core/internal/risk"

// services name what usually waits on a port, beyond the login services
// the behaviour analysis knows (risk.LoginService).
var services = map[string]map[int]string{
	"tcp": {
		53: "DNS", 80: "网页服务", 135: "远程过程调用（RPC）", 443: "网页服务（HTTPS）", 554: "流媒体（RTSP）",
		2869: "设备发现（UPnP）", 3000: "开发服务", 5040: "连接设备平台", 5357: "网络发现（WSD）", 5000: "开发服务",
		7680: "传递优化", 8000: "网页服务", 8080: "网页服务", 8443: "网页服务（HTTPS）", 8888: "网页服务",
		27036: "Steam 局域网传输",
	},
	"udp": {
		53: "DNS", 67: "DHCP", 68: "DHCP", 123: "时间同步（NTP）", 137: "NetBIOS 名称", 138: "NetBIOS 数据报",
		500: "IPsec", 1900: "设备发现（SSDP）", 3389: "远程桌面", 3702: "网络发现（WS-Discovery）", 4500: "IPsec",
		5353: "设备发现（mDNS）", 5355: "名称解析（LLMNR）", 7680: "传递优化", 27036: "Steam 局域网传输",
	},
}

// quiet are the UDP ports system components keep open to announce and
// find devices, sync the time and the like: there on every computer,
// listed last. discovery are those of them browsers and other apps open
// too, for casting and finding printers.
var (
	quiet     = map[int]bool{68: true, 123: true, 137: true, 138: true, 500: true, 546: true, 1900: true, 3702: true, 4500: true, 5050: true, 5353: true, 5355: true}
	discovery = map[int]bool{137: true, 138: true, 1900: true, 3702: true, 5353: true, 5355: true}
)

// Quiet reports a UDP port that is always there: devices announcing and
// finding each other (any app), or a system component's housekeeping.
func Quiet(port int, proto string, system bool) bool {
	return proto == "udp" && (discovery[port] || system && quiet[port])
}

// Service names what usually waits on a port ("" when nothing common).
func Service(port int, proto string) string {
	if s := services[proto][port]; s != "" {
		return s
	}
	if proto == "tcp" {
		return risk.LoginService(port)
	}
	return ""
}

// Login reports a port where people log in from elsewhere (remote
// desktop, SSH, file sharing, databases): the kind password guessing
// goes after.
func Login(port int, proto string) bool { return proto == "tcp" && risk.LoginService(port) != "" }
