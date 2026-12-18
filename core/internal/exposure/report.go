package exposure

import (
	"cmp"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// Socket is one open socket and the app it belongs to.
type Socket struct {
	App      apitypes.App
	Protocol string // tcp, udp
	Local    netip.AddrPort
	Blocked  bool // Trafend stops connections coming in to it
}

// dynamicPorts is where Windows (and macOS) pick ports for a program's
// own outgoing traffic: a UDP socket there is an app talking (a browser's
// QUIC), not a service waiting.
const dynamicPorts = 49152

// Build makes the report: one entry per app, protocol and port (its IPv4
// and IPv6 sockets are one), the router's mappings to this computer
// matched to who listens, and what is worth telling.
func Build(now time.Time, socks []Socket, router apitypes.RouterInfo, supported bool) apitypes.ExposureReport {
	rep := apitypes.ExposureReport{At: now, Router: router, Supported: supported}
	rep.Router.Mappings = slices.Clone(router.Mappings)
	byKey := map[string]int{}
	for _, s := range socks {
		port := int(s.Local.Port())
		if port == 0 || s.Protocol == "udp" && port >= dynamicPorts {
			continue
		}
		k := fmt.Sprintf("%s|%s|%d", s.App.ID, s.Protocol, port)
		addr := ""
		if a := s.Local.Addr(); !a.IsUnspecified() {
			addr = a.String()
		}
		if i, ok := byKey[k]; ok {
			p := &rep.Ports[i]
			switch {
			case addr == "" || p.Addr == "":
				p.Addr = ""
			case !slices.Contains(strings.Split(p.Addr, "、"), addr):
				p.Addr += "、" + addr
			}
			p.Blocked = p.Blocked && s.Blocked
			continue
		}
		byKey[k] = len(rep.Ports)
		rep.Ports = append(rep.Ports, apitypes.OpenPort{AppID: s.App.ID, AppName: portName(s.App), Path: s.App.Path, Port: port,
			Protocol: s.Protocol, Addr: addr, Service: Service(port, s.Protocol), Blocked: s.Blocked, System: s.App.System,
			// a Windows service's endpoint on a dynamic port (RPC) is plumbing
			Quiet: Quiet(port, s.Protocol, s.App.System) || s.App.System && port >= dynamicPorts})
	}

	// the router's mappings: who gets them
	for i, m := range rep.Router.Mappings {
		rep.Router.Mappings[i].Service = Service(m.InternalPort, m.Protocol)
		if !m.Enabled {
			continue
		}
		for j, p := range rep.Ports {
			if p.Port == m.InternalPort && p.Protocol == m.Protocol {
				rep.Ports[j].Forwarded = true
				if rep.Router.Mappings[i].AppID == "" {
					rep.Router.Mappings[i].AppID, rep.Router.Mappings[i].AppName = p.AppID, p.AppName
				}
			}
		}
	}
	slices.SortStableFunc(rep.Ports, func(a, b apitypes.OpenPort) int {
		return cmp.Or(
			cmpTrue(a.Forwarded, b.Forwarded),
			cmpTrue(!a.Quiet, !b.Quiet),
			cmpTrue(!a.Blocked, !b.Blocked),
			cmpTrue(Login(a.Port, a.Protocol), Login(b.Port, b.Protocol)),
			cmpTrue(!a.System, !b.System),
			cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Protocol, b.Protocol),
			cmp.Compare(a.AppName, b.AppName))
	})
	rep.Findings = findings(rep)
	return rep
}

// cmpTrue sorts true first.
func cmpTrue(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// findings: a port the router forwards from the internet is worth a
// look; a login service open to every device on the network, for
// reference. Only telling: nothing is closed.
func findings(rep apitypes.ExposureReport) []apitypes.ExposureFinding {
	var out []apitypes.ExposureFinding
	forwarded := map[string]bool{}
	for _, m := range rep.Router.Mappings {
		if !m.Enabled {
			continue
		}
		forwarded[fmt.Sprintf("%s|%d", m.Protocol, m.InternalPort)] = true
		what := fmt.Sprintf("端口 %d ", m.InternalPort)
		if m.Service != "" {
			what = fmt.Sprintf(" %d（%s）", m.InternalPort, m.Service)
		}
		detail := []string{fmt.Sprintf("互联网上的 %s %d 端口转到本机 %s:%d", strings.ToUpper(m.Protocol), m.ExternalPort, m.Client, m.InternalPort)}
		if rep.Router.ExternalIP != "" {
			detail[0] = fmt.Sprintf("%s:%d（%s）转到本机 %s:%d", rep.Router.ExternalIP, m.ExternalPort, strings.ToUpper(m.Protocol), m.Client, m.InternalPort)
		}
		if m.RemoteHost != "" {
			detail = append(detail, "仅限来自 "+m.RemoteHost)
		}
		if m.AppName != "" {
			detail = append(detail, "使用者："+m.AppName)
		} else {
			detail = append(detail, "本机当前无程序使用此端口")
		}
		if d := strings.TrimSpace(m.Description); d != "" {
			detail = append(detail, "映射说明："+d)
		}
		out = append(out, apitypes.ExposureFinding{
			ID:    fmt.Sprintf("upnp:%s:%d:%d", m.Protocol, m.ExternalPort, m.InternalPort),
			Level: "notice", AppID: m.AppID, AppName: m.AppName, Port: m.InternalPort,
			Title:  "路由器把本机的" + what + "开放到了互联网",
			Detail: strings.Join(detail, " · "),
			Advice: "互联网上的任何人都能连接这个端口。如不需要，请在路由器管理页面删除这条端口映射，或关闭路由器的 UPnP；添加它的应用再次运行时可能重新添加。",
		})
	}
	told := map[string]bool{}
	for _, p := range rep.Ports {
		if !Login(p.Port, p.Protocol) || p.Addr != "" || p.Blocked || forwarded[fmt.Sprintf("%s|%d", p.Protocol, p.Port)] {
			continue
		}
		id := fmt.Sprintf("login:%s:%d", p.AppID, p.Port)
		if told[id] {
			continue
		}
		told[id] = true
		advice := "如不需要其他设备连入，可在「设置 → 保护」中开启「阻止入站连接」，或关闭这项服务。"
		if p.System {
			advice = "这是系统服务，「阻止入站连接」不作用于它。如不需要，可在 Windows 设置中关闭对应功能（如文件共享、远程桌面）。"
		}
		out = append(out, apitypes.ExposureFinding{
			ID: id, Level: "info", AppID: p.AppID, AppName: p.AppName, Port: p.Port,
			Title:  fmt.Sprintf("端口 %d 的%s对局域网开放", p.Port, p.Service),
			Detail: "同一网络中的其他设备可以连接并尝试登录",
			Advice: advice,
		})
	}
	return out
}

// portName is who listens, as the list shows it: a Windows component by
// its file (its own description is in the system's language and says
// little: "Microsoft® Windows® Operating System").
func portName(a apitypes.App) string {
	if strings.HasPrefix(a.ID, "platform:") && a.Path != "" {
		return "系统组件 · " + filepath.Base(strings.ReplaceAll(a.Path, `\`, "/"))
	}
	return a.Name
}
