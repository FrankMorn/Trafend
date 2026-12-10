package privacy

import (
	"crypto/x509"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// ReadSystem lists services, running programs, trusted roots, and domain
// or device management.
func ReadSystem() System {
	var s System
	running := map[string]bool{}
	for _, p := range processes() {
		running[strings.ToLower(p.Path)] = true
		s.Items = append(s.Items, p)
	}
	s.Items = append(s.Items, services(running)...)
	s.Roots = roots()
	s.Managed = managed()
	s.Kernel = readKernel()
	return s
}

func processes() []Item {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []Item
	seen := map[string]bool{}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		name := windows.UTF16ToString(e.ExeFile[:])
		path := imagePath(e.ProcessID)
		key := strings.ToLower(path + "|" + name)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Item{Name: name, Path: path, Running: true})
	}
	return out
}

func imagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// services reads the service registry: drivers and services, running or
// not (a monitor may only start at logon).
func services(running map[string]bool) []Item {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	var out []Item
	for _, n := range names {
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		img, _, _ := sk.GetStringValue("ImagePath")
		disp, _, _ := sk.GetStringValue("DisplayName")
		start, _, _ := sk.GetIntegerValue("Start")
		sk.Close()
		if img == "" || start == 4 { // disabled
			continue
		}
		path := exeOf(img)
		out = append(out, Item{Name: n, Display: disp, Path: path, Service: true, Running: running[strings.ToLower(path)]})
	}
	return out
}

// exeOf takes the executable out of an ImagePath ("C:\x\a.exe" -k y).
func exeOf(img string) string {
	img = strings.TrimSpace(img)
	if strings.HasPrefix(img, `"`) {
		if i := strings.Index(img[1:], `"`); i >= 0 {
			return img[1 : i+1]
		}
	}
	if i := strings.Index(strings.ToLower(img), ".exe"); i >= 0 {
		img = img[:i+4]
	} else if i := strings.Index(strings.ToLower(img), ".sys"); i >= 0 {
		img = img[:i+4]
	}
	img = strings.TrimPrefix(img, `\??\`)
	l := strings.ToLower(img)
	switch {
	case strings.HasPrefix(l, `\systemroot\`):
		img = filepath.Join(windir(), img[len(`\systemroot\`):])
	case strings.HasPrefix(l, `system32\`):
		img = filepath.Join(windir(), img)
	}
	return img
}

func roots() []*x509.Certificate {
	var out []*x509.Certificate
	for _, store := range []uint32{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE_GROUP_POLICY, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE_ENTERPRISE} {
		name, _ := windows.UTF16PtrFromString("ROOT")
		h, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, store|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(name)))
		if err != nil {
			continue
		}
		var c *windows.CertContext
		for {
			c, err = windows.CertEnumCertificatesInStore(h, c)
			if err != nil || c == nil {
				break
			}
			der := unsafe.Slice(c.EncodedCert, c.Length)
			if cert, err := x509.ParseCertificate(append([]byte(nil), der...)); err == nil {
				out = append(out, cert)
			}
		}
		windows.CertCloseStore(h, 0)
	}
	return out
}

func managed() Managed {
	var m Managed
	var name *uint16
	var typ uint32
	if windows.NetGetJoinInformation(nil, &name, &typ) == nil {
		if typ == windows.NetSetupDomainName {
			m.Domain = windows.UTF16PtrToString(name)
		}
		windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Enrollments`, registry.ENUMERATE_SUB_KEYS)
	if err == nil {
		defer k.Close()
		ids, _ := k.ReadSubKeyNames(-1)
		for _, id := range ids {
			sk, err := registry.OpenKey(k, id, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			prov, _, _ := sk.GetStringValue("ProviderID")
			upn, _, _ := sk.GetStringValue("UPN")
			state, _, _ := sk.GetIntegerValue("EnrollmentState")
			sk.Close()
			// Windows enrolls itself in a few internal ones (Deploy
			// Authority, WMI bridge): only a real MDM, or one with an account
			if prov == "" || state != 1 || (prov != "MS DM Server" && upn == "") {
				continue
			}
			{
				m.MDM = prov
				if prov == "MS DM Server" {
					m.MDM = "Microsoft Intune"
				}
				if upn != "" {
					m.MDM += "（" + upn + "）"
				}
				break
			}
		}
	}
	return m
}

func windir() string {
	if d, err := windows.GetWindowsDirectory(); err == nil {
		return d
	}
	return `C:\Windows`
}
