//go:build windows

package diagnose

import (
	"net"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Links lists the adapters that are up, with their default gateways
// (GetAdaptersAddresses: no administrator rights needed). Adapters with a
// gateway come first: they carry the traffic.
func Links() ([]Link, bool) {
	size := uint32(15000)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, false
		}
	}
	out := outboundAddr()
	var with, without []Link
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		name, desc := windows.UTF16PtrToString(a.FriendlyName), windows.UTF16PtrToString(a.Description)
		if systemTunnel(desc) {
			continue
		}
		l := Link{Name: name, Kind: "other"}
		switch {
		case vpnAdapter(a.IfType, name, desc):
			l.Kind = "vpn"
		case a.IfType == windows.IF_TYPE_IEEE80211:
			l.Kind = "wifi"
		case a.IfType == windows.IF_TYPE_ETHERNET_CSMACD:
			l.Kind = "ethernet"
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip := g.Address.IP(); ip != nil && !ip.IsUnspecified() {
				if l.Gateway == "" || (ip.To4() != nil && l.Gateway != "" && !isV4(l.Gateway)) {
					l.Gateway = ip.String()
				}
			}
		}
		for u := a.FirstUnicastAddress; u != nil && out.IsValid(); u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok && ip.Unmap() == out {
				l.Default = true
			}
		}
		if l.Gateway != "" || l.Default {
			with = append(with, l)
		} else {
			without = append(without, l)
		}
	}
	return append(with, without...), true
}

// outboundAddr is this computer's address toward the internet: the one
// the system picks for a UDP socket aimed at a public address (no packet
// is sent).
func outboundAddr() netip.Addr {
	c, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// systemTunnel is one of Windows' own IPv6 transition adapters, up on most
// computers and no VPN.
func systemTunnel(desc string) bool {
	d := strings.ToLower(desc)
	for _, w := range []string{"teredo", "6to4", "isatap", "ip-https", "kernel debug"} {
		if strings.Contains(d, w) {
			return true
		}
	}
	return false
}

// vpnWords name VPN clients' adapters and drivers.
var vpnWords = []string{"vpn", "tap-windows", "wintun", "wireguard", "tailscale", "openvpn", "zerotier",
	"anyconnect", "fortinet", "fortissl", "globalprotect", "pangp", "sangfor", "easyconnect", "clash", "mihomo",
	"sing-box", "v2ray", "nekoray", "juniper", "pulse secure", "softether", "hamachi", "nordlynx", "expressvpn",
	"proton", "astrill", "wan miniport (ikev2)", "wan miniport (l2tp)", "wan miniport (pptp)", "wan miniport (sstp)"}

// vpnAdapter: a point-to-point or tunnel adapter, or one a VPN client
// installed (most use an Ethernet-like TAP or Wintun adapter).
func vpnAdapter(ifType uint32, name, desc string) bool {
	if ifType == windows.IF_TYPE_PPP || ifType == windows.IF_TYPE_TUNNEL {
		return true
	}
	return vpnName(name + " " + desc)
}

func vpnName(s string) bool {
	s = strings.ToLower(s)
	for _, w := range vpnWords {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// GUID_DEVCLASS_NET: Device Manager's 网络适配器.
var netClass = windows.GUID{Data1: 0x4d36e972, Data2: 0xe325, Data3: 0x11ce, Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}

// Adapters lists the network adapters Device Manager reports a problem
// with: disabled, or a driver that did not start. Only hardware (PCI,
// USB, SD) and VPN adapters: Windows' own virtual ones are not the
// user's concern.
func Adapters() []Adapter {
	set, err := windows.SetupDiGetClassDevsEx(&netClass, "", 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return nil
	}
	defer set.Close()
	var out []Adapter
	for i := 0; ; i++ {
		d, err := set.EnumDeviceInfo(i)
		if err != nil {
			break
		}
		var status, problem uint32
		if windows.CM_Get_DevNode_Status(&status, &problem, d.DevInst, 0) != nil || status&windows.DN_HAS_PROBLEM == 0 || problem == 0 {
			continue
		}
		id, _ := set.DeviceInstanceID(d)
		name := property(set, d, windows.SPDRP_FRIENDLYNAME)
		if name == "" {
			name = property(set, d, windows.SPDRP_DEVICEDESC)
		}
		a := Adapter{Name: name, Problem: int(problem), VPN: vpnName(name)}
		if !a.VPN && !hardware(id) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func hardware(instanceID string) bool {
	id := strings.ToUpper(instanceID)
	for _, p := range []string{`PCI\`, `USB\`, `SD\`, `PCMCIA\`} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

func property(set windows.DevInfo, d *windows.DevInfoData, p windows.SPDRP) string {
	v, err := set.DeviceRegistryProperty(d, p)
	if err != nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func isV4(s string) bool {
	for _, r := range s {
		if r == ':' {
			return false
		}
	}
	return true
}
