//go:build windows

package metered

import (
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Detect reads whether the network is metered: the cost Windows gives
// the machine's connections (Network List Manager, the same cost the
// Settings app's "按流量计费的连接" switch and DHCP's ANDROID_METERED
// set), and the adapters' gateways for phone hotspots Windows does not
// mark. Only reads; nothing is changed.
func Detect() State {
	cost, ok := systemCost()
	return Combine(cost, ok, adapters())
}

var (
	ole32            = windows.NewLazySystemDLL("ole32.dll")
	coCreateInstance = ole32.NewProc("CoCreateInstance")

	clsidNetworkListManager = windows.GUID{Data1: 0xDCB00C01, Data2: 0x570F, Data3: 0x4A9B, Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}}
	iidINetworkCostManager  = windows.GUID{Data1: 0xDCB00008, Data2: 0x570F, Data3: 0x4A9B, Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B}}
)

const clsctxAll = 0x17 // INPROC_SERVER | INPROC_HANDLER | LOCAL_SERVER | REMOTE_SERVER

// systemCost asks INetworkCostManager::GetCost for the machine-wide cost
// (NLM_CONNECTION_COST flags).
func systemCost() (uint32, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	switch err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err {
	case nil, syscall.Errno(1): // S_OK, S_FALSE: initialised (again) on this thread
		defer windows.CoUninitialize()
	case syscall.Errno(0x80010106): // RPC_E_CHANGED_MODE: usable as it is
	default:
		return 0, false
	}
	var mgr *struct{ vtbl *[4]uintptr }
	if hr, _, _ := coCreateInstance.Call(uintptr(unsafe.Pointer(&clsidNetworkListManager)), 0, clsctxAll,
		uintptr(unsafe.Pointer(&iidINetworkCostManager)), uintptr(unsafe.Pointer(&mgr))); hr != 0 || mgr == nil {
		return 0, false
	}
	defer syscall.SyscallN(mgr.vtbl[2], uintptr(unsafe.Pointer(mgr))) // Release
	var cost uint32
	if hr, _, _ := syscall.SyscallN(mgr.vtbl[3], uintptr(unsafe.Pointer(mgr)), uintptr(unsafe.Pointer(&cost)), 0); hr != 0 {
		return 0, false
	}
	return cost, true
}

const (
	ifTypeWWANPP  = 243 // mobile broadband, GSM
	ifTypeWWANPP2 = 244 // mobile broadband, CDMA
)

// adapters lists the adapters that are up with their default gateways.
func adapters() []Adapter {
	size := uint32(15000)
	var buf []byte
	for range 3 {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|
			windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil
		}
	}
	var out []Adapter
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		ad := Adapter{Wireless: a.IfType == windows.IF_TYPE_IEEE80211, Mobile: a.IfType == ifTypeWWANPP || a.IfType == ifTypeWWANPP2}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok && !ip.IsUnspecified() {
				ad.Gateways = append(ad.Gateways, ip.Unmap())
			}
		}
		out = append(out, ad)
	}
	return out
}
