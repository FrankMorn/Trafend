package netenv

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Read reads the network behind the IPv4 default route: its adapter,
// gateway and DNS servers (GetAdaptersAddresses, GetIpForwardTable2),
// the neighbour table (GetIpNetTable2), the Wi-Fi name (WLAN API) and
// Windows' category for it (the NetworkList registry, read only). A part
// that cannot be read is left empty.
func Read() (Snapshot, error) {
	idx, gw, err := defaultRoute()
	if err != nil || idx == 0 {
		return Snapshot{}, err
	}
	var s Snapshot
	ad, err := adapter(idx)
	if err != nil {
		return Snapshot{}, err
	}
	s.Interface = windows.UTF16PtrToString(ad.FriendlyName)
	s.Wireless = ad.IfType == windows.IF_TYPE_IEEE80211
	s.Gateway = gw
	for u := ad.FirstUnicastAddress; u != nil; u = u.Next {
		if a, ok := sockAddr(&u.Address); ok && a.Is4() {
			s.Local = netip.PrefixFrom(a, int(u.OnLinkPrefixLength))
			break
		}
	}
	for d := ad.FirstDnsServerAddress; d != nil; d = d.Next {
		if a, ok := sockAddr(&d.Address); ok {
			s.DNS = append(s.DNS, a)
		}
	}
	s.Neighbors = neighbors(idx)
	for _, n := range s.Neighbors {
		if n.IP == gw {
			s.GatewayMAC = n.MAC
		}
	}
	if s.Wireless {
		s.SSID = ssid(windows.BytePtrToString(ad.AdapterName))
	}
	s.Category, s.Name = category(s.GatewayMAC, s.SSID)
	if s.SSID == "" && s.Wireless {
		s.SSID = s.Name // Windows names a Wi-Fi network after its SSID
	}
	return s, nil
}

// defaultRoute is the interface and gateway of the IPv4 default route
// with the lowest metric, leaving out VPNs and tunnels: the network is
// the one this computer is physically on.
func defaultRoute() (uint32, netip.Addr, error) {
	var t *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_INET, &t); err != nil {
		return 0, netip.Addr{}, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(t))
	metrics := ifMetrics()
	var best uint32
	var bestGW netip.Addr
	bestMetric := ^uint32(0)
	for _, r := range t.Rows() {
		if r.DestinationPrefix.PrefixLength != 0 || r.NextHop.Family != windows.AF_INET {
			continue
		}
		gw := netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&r.NextHop)).Addr)
		m, ok := metrics[r.InterfaceIndex]
		if !ok || gw.IsUnspecified() {
			continue // down, or a tunnel
		}
		if r.Metric+m < bestMetric {
			best, bestGW, bestMetric = r.InterfaceIndex, gw, r.Metric+m
		}
	}
	return best, bestGW, nil
}

// ifMetrics are the IPv4 interface metrics of the adapters that are up
// and are not tunnels or VPNs.
func ifMetrics() map[uint32]uint32 {
	out := map[uint32]uint32{}
	ads, err := adapters()
	if err != nil {
		return out
	}
	for a := ads; a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		switch a.IfType {
		case windows.IF_TYPE_PPP, windows.IF_TYPE_TUNNEL, windows.IF_TYPE_SOFTWARE_LOOPBACK, 53: // 53: virtual (TAP, WireGuard)
			continue
		}
		out[a.IfIndex] = a.Ipv4Metric
	}
	return out
}

func adapters() (*windows.IpAdapterAddresses, error) {
	size := uint32(16 << 10)
	for range 4 {
		buf := make([]byte, size)
		a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|
			windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, a, &size)
		if err == nil {
			return a, nil
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return nil, err
		}
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}

func adapter(idx uint32) (*windows.IpAdapterAddresses, error) {
	ads, err := adapters()
	if err != nil {
		return nil, err
	}
	for a := ads; a != nil; a = a.Next {
		if a.IfIndex == idx {
			return a, nil
		}
	}
	return nil, errors.New("default route's adapter not found")
}

func sockAddr(s *windows.SocketAddress) (netip.Addr, bool) {
	if s.Sockaddr == nil {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(s.IP())
	return a.Unmap(), ok
}

// MIB_IPNET_ROW2 (netioapi.h).
type ipNetRow2 struct {
	Address        windows.RawSockaddrInet
	InterfaceIndex uint32
	InterfaceLuid  uint64
	PhysAddr       [32]byte
	PhysAddrLen    uint32
	State          uint32 // NL_NEIGHBOR_STATE
	Flags          uint8
	_              [3]byte
	Reachability   uint32
}

type ipNetTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]ipNetRow2
}

var (
	iphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpNetTable = iphlpapi.NewProc("GetIpNetTable2")
)

// NL_NEIGHBOR_STATE values.
const (
	nlnsIncomplete = 1
	nlnsReachable  = 5
)

// neighbors is the neighbour table of one interface (ARP and IPv6 ND):
// devices this computer talked to, or that announced themselves, lately.
func neighbors(idx uint32) []Neighbor {
	var t *ipNetTable2
	if r, _, _ := procGetIpNetTable.Call(uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&t))); r != 0 || t == nil {
		return nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(t))
	rows := unsafe.Slice(&t.Table[0], t.NumEntries)
	var out []Neighbor
	for _, r := range rows {
		if r.InterfaceIndex != idx || r.State <= nlnsIncomplete || r.PhysAddrLen != 6 {
			continue
		}
		mac := FormatMAC(r.PhysAddr[:6])
		if mac == "" {
			continue
		}
		var ip netip.Addr
		switch r.Address.Family {
		case windows.AF_INET:
			ip = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&r.Address)).Addr)
		case windows.AF_INET6:
			ip = netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&r.Address)).Addr)
		default:
			continue
		}
		if ip.IsMulticast() || ip.Is4() && ip.As4()[3] == 255 {
			continue
		}
		out = append(out, Neighbor{IP: ip, MAC: mac, Reachable: r.State == nlnsReachable})
	}
	return out
}

var (
	wlanapi               = windows.NewLazySystemDLL("wlanapi.dll")
	procWlanOpenHandle    = wlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle   = wlanapi.NewProc("WlanCloseHandle")
	procWlanQueryIface    = wlanapi.NewProc("WlanQueryInterface")
	procWlanFreeMemory    = wlanapi.NewProc("WlanFreeMemory")
	wlanCurrentConnection = uintptr(7) // wlan_intf_opcode_current_connection
)

// ssid is the Wi-Fi name the adapter is connected to, "" when the WLAN
// API does not tell (no WLAN service, or Windows withholds it without
// location permission).
func ssid(adapterName string) string {
	guid, err := windows.GUIDFromString(adapterName)
	if err != nil || wlanapi.Load() != nil {
		return ""
	}
	var ver uint32
	var h windows.Handle
	if r, _, _ := procWlanOpenHandle.Call(2, 0, uintptr(unsafe.Pointer(&ver)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return ""
	}
	defer procWlanCloseHandle.Call(uintptr(h), 0)
	var size uint32
	var data *byte
	if r, _, _ := procWlanQueryIface.Call(uintptr(h), uintptr(unsafe.Pointer(&guid)), wlanCurrentConnection, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0); r != 0 || data == nil {
		return ""
	}
	defer procWlanFreeMemory.Call(uintptr(unsafe.Pointer(data)))
	// WLAN_CONNECTION_ATTRIBUTES: state, mode, profile name (256 WCHAR),
	// then the association: DOT11_SSID {length, 32 bytes}
	const ssidAt = 4 + 4 + 512
	if size < ssidAt+36 {
		return ""
	}
	b := unsafe.Slice(data, size)
	n := int(*(*uint32)(unsafe.Pointer(&b[ssidAt])))
	if n <= 0 || n > 32 {
		return ""
	}
	return string(bytes.ToValidUTF8(b[ssidAt+4:ssidAt+4+n], []byte("?")))
}

// category is Windows' category for the network (public, private,
// domain) and its name for it, found by the gateway's MAC in the
// NetworkList signatures (and the Wi-Fi name, when known).
func category(gwMAC, ssid string) (string, string) {
	if gwMAC == "" {
		return "", ""
	}
	const base = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList`
	guid := ""
	for _, kind := range []string{"Managed", "Unmanaged"} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, base+`\Signatures\`+kind, registry.ENUMERATE_SUB_KEYS|registry.READ)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, base+`\Signatures\`+kind+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			mac, _, _ := sk.GetBinaryValue("DefaultGatewayMac")
			first, _, _ := sk.GetStringValue("FirstNetwork")
			pg, _, _ := sk.GetStringValue("ProfileGuid")
			sk.Close()
			if len(mac) < 6 || FormatMAC(mac[:6]) != gwMAC || pg == "" {
				continue
			}
			guid = pg
			if ssid == "" || first == ssid {
				break
			}
		}
		if guid != "" {
			break
		}
	}
	if guid == "" {
		return "", ""
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, base+`\Profiles\`+guid, registry.QUERY_VALUE)
	if err != nil {
		return "", ""
	}
	defer k.Close()
	name, _, _ := k.GetStringValue("ProfileName")
	cat, _, err := k.GetIntegerValue("Category")
	if err != nil {
		return "", strings.TrimSpace(name)
	}
	return map[uint64]string{0: "public", 1: "private", 2: "domain"}[cat], strings.TrimSpace(name)
}
