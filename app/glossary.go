package main

import (
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"
)

// glossary explains the terms used as titles and labels, one sentence
// each, shown on a small question mark beside them.
var glossary = map[string]string{
	"遥测":        "应用自动发给厂商的使用统计、诊断数据和崩溃报告。拦截后通常不影响使用。",
	"HTTPS 解密":  "有人在你和网站之间解开加密连接，能看到网页、搜索和表单内容。公司网络和部分安全软件会这样做。",
	"外部探测":      "其他设备扫描本机开放了哪些端口，或反复尝试登录本机的服务。",
	"开放的网络服务":   "本机上等待其他设备连入的程序和端口，以及路由器转发到互联网的端口。",
	"局域网设备":     "和本机连在同一个路由器下的手机、电脑、电视等设备。",
	"网络环境":      "当前网络的网关和 DNS。网关被冒充或 DNS 被篡改时，流量可能被截取。",
	"远程控制和设备管理": "远程控制：他人能连入并操作这台电脑。设备管理：组织统一管理电脑，能安装软件、更改设置。",
	"监控和管控软件":   "公司或家长安装的软件，能记录屏幕、网页或限制使用。",
	"开机启动与后台":   "开机后自动运行的程序。木马常把自己加在这里。",
	"网关":        "本机上网经过的设备，家里通常是路由器。",
	"DNS":       "把网址翻译成服务器地址的服务。被篡改时，可能把你带到假网站。",
	"代理":        "替应用转发联网的程序或服务器。它能看到经过的网站；代理和 VPN 软件会设置它。",
	"hosts":     "系统里的一份网址对照表，写在里面的网站不经过 DNS，直接连到指定地址。",
	"带宽占用":      "各应用此刻每秒收发的数据量。",
}

// helpMark is the question mark beside a term the glossary explains;
// nothing for other words.
func helpMark(c *ui.Context, tk *theme.Tokens, term string) {
	if tip, ok := glossary[term]; ok {
		ui.Icon(c.Key("help:"+term), lucide.CircleHelp()).FontSize(12).TextColor(tk.TextQuaternary).Shrink(0).
			Cursor(ui.CursorPointer).Tooltip(tip)
	}
}
