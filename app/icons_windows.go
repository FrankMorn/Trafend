//go:build windows

package main

import (
	"sync"

	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procExtractIconEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ExtractIconExW")

// hasIcon reports whether an executable carries an icon of its own.
func hasIcon(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	n, _, _ := procExtractIconEx.Call(uintptr(unsafe.Pointer(p)), ^uintptr(0), 0, 0, 0) // index -1: count
	return n > 0 && n != ^uintptr(0)
}

// iconSource is the file whose icon stands for path. Helper executables
// often have no icon (Chrome Remote Desktop's remoting_network.exe); then
// an executable of the same product, in the same folder or the one above,
// lends its icon.
func iconSource(path string) string {
	if !strings.EqualFold(filepath.Ext(path), ".exe") || hasIcon(path) {
		return path
	}
	product := productName(path)
	dir := filepath.Dir(path)
	var fallback string
	for _, d := range []string{dir, filepath.Dir(dir)} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".exe") {
				continue
			}
			p := filepath.Join(d, e.Name())
			if strings.EqualFold(p, path) || !hasIcon(p) {
				continue
			}
			if product != "" && productName(p) == product {
				return p
			}
			if fallback == "" && d == dir && !isUninstaller(e.Name()) {
				fallback = p
			}
		}
	}
	if product == "" && fallback != "" {
		return fallback
	}
	if icon := registeredIcon(path); icon != "" {
		return icon
	}
	return path
}

// registered is an installed product as Windows lists it, with its icon.
type registered struct {
	name, location, icon string
}

var (
	regOnce sync.Once
	regList []registered
)

// installedProducts reads the uninstall entries (DisplayIcon,
// InstallLocation) and the Windows Installer products (ProductIcon).
func installedProducts() []registered {
	regOnce.Do(func() {
		for _, root := range []struct {
			k    registry.Key
			path string
		}{
			{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
			{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
			{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
			{registry.LOCAL_MACHINE, `SOFTWARE\Classes\Installer\Products`},
		} {
			k, err := registry.OpenKey(root.k, root.path, registry.ENUMERATE_SUB_KEYS)
			if err != nil {
				continue
			}
			names, _ := k.ReadSubKeyNames(-1)
			k.Close()
			for _, n := range names {
				sk, err := registry.OpenKey(root.k, root.path+`\`+n, registry.QUERY_VALUE)
				if err != nil {
					continue
				}
				get := func(v string) string { s, _, _ := sk.GetStringValue(v); return s }
				r := registered{name: get("DisplayName"), location: get("InstallLocation"), icon: get("DisplayIcon")}
				if r.name == "" {
					r.name, r.icon = get("ProductName"), get("ProductIcon")
				}
				sk.Close()
				r.icon = iconFile(r.icon)
				if r.name != "" && r.icon != "" {
					regList = append(regList, r)
				}
			}
		}
	})
	return regList
}

// iconFile turns a registry icon value ("C:\x\app.exe",0) into a file
// that exists.
func iconFile(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, ","); i > 0 && !strings.Contains(v[i:], `\`) {
		v = v[:i]
	}
	v = strings.Trim(v, `" `)
	if v == "" {
		return ""
	}
	if _, err := os.Stat(v); err != nil {
		return ""
	}
	return v
}

// registeredIcon finds the installed product an executable belongs to: by
// install location, else by a folder on its path named like the product
// ("Chrome Remote Desktop" → "Chrome Remote Desktop Host").
func registeredIcon(path string) string {
	lp := strings.ToLower(path)
	for _, r := range installedProducts() {
		if loc := strings.ToLower(strings.TrimRight(r.location, `\`)); len(loc) > 3 && strings.HasPrefix(lp, loc+`\`) {
			return r.icon
		}
	}
	dir := filepath.Dir(path)
	for range 3 {
		folder := normName(filepath.Base(dir))
		if len([]rune(folder)) >= 4 {
			for _, r := range installedProducts() {
				if n := normName(r.name); n == folder || strings.HasPrefix(n, folder) {
					return r.icon
				}
			}
		}
		dir = filepath.Dir(dir)
	}
	return ""
}

func isUninstaller(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "uninst") || strings.Contains(n, "setup") || strings.Contains(n, "update")
}

// productName reads ProductName from the version resource.
func productName(path string) string {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return ""
	}
	data := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&data[0])) != nil {
		return ""
	}
	var tp unsafe.Pointer
	var tl uint32
	langs := []string{"040904b0", "040904e4", "080404b0"}
	if windows.VerQueryValue(unsafe.Pointer(&data[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tp), &tl) == nil && tl >= 4 {
		t := unsafe.Slice((*uint16)(tp), tl/2)
		langs = append([]string{hex4(t[0]) + hex4(t[1])}, langs...)
	}
	for _, l := range langs {
		var p unsafe.Pointer
		var n uint32
		if windows.VerQueryValue(unsafe.Pointer(&data[0]), `\StringFileInfo\`+l+`\ProductName`, unsafe.Pointer(&p), &n) == nil && n > 0 {
			return strings.TrimSpace(windows.UTF16ToString(unsafe.Slice((*uint16)(p), n)))
		}
	}
	return ""
}

func hex4(v uint16) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[v>>12], digits[v>>8&15], digits[v>>4&15], digits[v&15]})
}
