package privacy

import (
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// readKernel lists what watches from inside the kernel: file-system
// minifilters, WFP callouts (network inspection) and NDIS network filters.
// Commercial EDR and monitoring register these like any driver, so they
// show here; only a rootkit hides from it.
func readKernel() []Hook {
	var out []Hook
	out = append(out, minifilters()...)
	out = append(out, ndisFilters()...)
	out = append(out, wfpCallouts()...)
	return out
}

func minifilters() []Hook {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	var out []Hook
	for _, n := range names {
		ik, err := registry.OpenKey(k, n+`\Instances`, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		alt := 0
		insts, _ := ik.ReadSubKeyNames(-1)
		for _, in := range insts {
			if a, err := registry.OpenKey(ik, in, registry.QUERY_VALUE); err == nil {
				s, _, _ := a.GetStringValue("Altitude")
				a.Close()
				if v, err := strconv.Atoi(strings.SplitN(s, ".", 2)[0]); err == nil && v > alt {
					alt = v
				}
			}
		}
		ik.Close()
		if alt == 0 {
			continue
		}
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		img, _, _ := sk.GetStringValue("ImagePath")
		disp, _, _ := sk.GetStringValue("DisplayName")
		start, _, _ := sk.GetIntegerValue("Start")
		sk.Close()
		if start == 4 {
			continue
		}
		path := img
		if path == "" {
			path = `C:\Windows\System32\drivers\` + n + ".sys"
		}
		out = append(out, Hook{Kind: "file", Name: n, Display: disp, Path: exeOf(path), Altitude: alt})
	}
	return out
}

// ndisFilters are drivers that sit between network cards and the system
// and see every packet.
func ndisFilters() []Hook {
	const class = `SYSTEM\CurrentControlSet\Control\Network\{4d36e974-e325-11ce-bfc1-08002be10318}`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, class, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	ids, _ := k.ReadSubKeyNames(-1)
	var out []Hook
	for _, id := range ids {
		sk, err := registry.OpenKey(k, id, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		comp, _, _ := sk.GetStringValue("ComponentId")
		desc, _, _ := sk.GetStringValue("Description")
		sk.Close()
		if comp == "" || strings.HasPrefix(strings.ToLower(comp), "ms_") {
			continue
		}
		out = append(out, Hook{Kind: "net", Name: comp, Display: desc})
	}
	return out
}

var (
	fwpu                 = windows.NewLazySystemDLL("fwpuclnt.dll")
	pEngineOpen          = fwpu.NewProc("FwpmEngineOpen0")
	pEngineClose         = fwpu.NewProc("FwpmEngineClose0")
	pFree                = fwpu.NewProc("FwpmFreeMemory0")
	pProviderEnumCreate  = fwpu.NewProc("FwpmProviderCreateEnumHandle0")
	pProviderEnum        = fwpu.NewProc("FwpmProviderEnum0")
	pProviderEnumDestroy = fwpu.NewProc("FwpmProviderDestroyEnumHandle0")
	pCalloutEnumCreate   = fwpu.NewProc("FwpmCalloutCreateEnumHandle0")
	pCalloutEnum         = fwpu.NewProc("FwpmCalloutEnum0")
	pCalloutEnumDestroy  = fwpu.NewProc("FwpmCalloutDestroyEnumHandle0")
)

type fwpDisplay struct{ name, desc *uint16 }
type fwpBlob struct {
	size uint32
	data *byte
}

type fwpProvider struct {
	key         windows.GUID
	display     fwpDisplay
	flags       uint32
	data        fwpBlob
	serviceName *uint16
}

type fwpCallout struct {
	key      windows.GUID
	display  fwpDisplay
	flags    uint32
	provider *windows.GUID
	data     fwpBlob
	layer    windows.GUID
	id       uint32
}

// wfpCallouts lists the Windows Filtering Platform callouts: kernel code
// that is handed network traffic to inspect, grouped by who registered it.
func wfpCallouts() []Hook {
	var engine windows.Handle
	if r, _, _ := pEngineOpen.Call(0, 10 /* RPC_C_AUTHN_WINNT */, 0, 0, uintptr(unsafe.Pointer(&engine))); r != 0 {
		return nil
	}
	defer pEngineClose.Call(uintptr(engine))
	providers := map[windows.GUID]string{}
	services := map[windows.GUID]string{}
	enum(pProviderEnumCreate, pProviderEnum, pProviderEnumDestroy, engine, func(p unsafe.Pointer) {
		x := (*fwpProvider)(p)
		providers[x.key] = str(x.display.name)
		services[x.key] = str(x.serviceName)
	})
	byOwner := map[string]*Hook{}
	var out []Hook
	enum(pCalloutEnumCreate, pCalloutEnum, pCalloutEnumDestroy, engine, func(p unsafe.Pointer) {
		x := (*fwpCallout)(p)
		owner, svc := "", ""
		if x.provider != nil {
			owner, svc = providers[*x.provider], services[*x.provider]
		}
		name := str(x.display.name)
		if owner == "" {
			if builtinCallout(name) {
				return
			}
			owner = name
		}
		h := byOwner[owner]
		if h == nil {
			h = &Hook{Kind: "wfp", Name: owner, Display: name, Service: svc}
			byOwner[owner] = h
		}
		h.Count++
	})
	for _, h := range byOwner {
		out = append(out, *h)
	}
	return out
}

func enum(create, next, destroy *windows.LazyProc, engine windows.Handle, each func(unsafe.Pointer)) {
	var h windows.Handle
	if r, _, _ := create.Call(uintptr(engine), 0, uintptr(unsafe.Pointer(&h))); r != 0 {
		return
	}
	defer destroy.Call(uintptr(engine), uintptr(h))
	for {
		var entries *unsafe.Pointer
		var n uint32
		if r, _, _ := next.Call(uintptr(engine), uintptr(h), 256, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&n))); r != 0 || n == 0 {
			return
		}
		for _, e := range unsafe.Slice(entries, n) {
			each(e)
		}
		pFree.Call(uintptr(unsafe.Pointer(&entries)))
		if n < 256 {
			return
		}
	}
}

func str(p *uint16) string {
	if p == nil {
		return ""
	}
	return windows.UTF16PtrToString(p)
}

// builtinCallout: Windows registers its own callouts without a provider,
// named in the display language ("WFP Built-in …", "WFP 組み込み …").
func builtinCallout(name string) bool {
	if strings.HasPrefix(name, "WFP ") || strings.HasPrefix(name, "{") {
		return true
	}
	l := strings.ToLower(name)
	for _, p := range []string{"windefend_", "nsstream", "nsale", "ipxlat", "tcpip", "ms_", "wfp", "ipsec", "edge traversal", "mpssvc", "bfe", "wcn", "netio", "vmswitch", "hns", "wfplwf", "rdbss", "pacer"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}
