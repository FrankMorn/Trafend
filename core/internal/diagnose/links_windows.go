//go:build windows

package diagnose

import (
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
	var with, without []Link
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		l := Link{Name: windows.UTF16PtrToString(a.FriendlyName), Kind: "other"}
		switch a.IfType {
		case windows.IF_TYPE_IEEE80211:
			l.Kind = "wifi"
		case windows.IF_TYPE_ETHERNET_CSMACD:
			l.Kind = "ethernet"
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip := g.Address.IP(); ip != nil && !ip.IsUnspecified() {
				if l.Gateway == "" || (ip.To4() != nil && l.Gateway != "" && !isV4(l.Gateway)) {
					l.Gateway = ip.String()
				}
			}
		}
		if l.Gateway != "" {
			with = append(with, l)
		} else {
			without = append(without, l)
		}
	}
	return append(with, without...), true
}

func isV4(s string) bool {
	for _, r := range s {
		if r == ':' {
			return false
		}
	}
	return true
}
