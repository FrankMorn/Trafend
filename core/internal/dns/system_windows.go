//go:build windows

package dns

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// windowsDNS reads the DNS servers and suffixes of the adapters that are up.
func windowsDNS() (servers, search []string) {
	size := uint32(15000)
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, nil
		}
	}
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := d.Address.IP(); ip != nil {
				servers = append(servers, ip.String())
			}
		}
		if s := windows.UTF16PtrToString(a.DnsSuffix); s != "" {
			search = append(search, strings.ToLower(s)+".")
		}
	}
	return servers, search
}
