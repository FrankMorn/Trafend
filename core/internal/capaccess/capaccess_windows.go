package capaccess

import (
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

const consentStore = `Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\`

// Supported: Windows keeps the record.
const Supported = true

// Watched: macOS only; Windows' record is read (Read).
const Watched = false

// BootTime is only needed on macOS.
func BootTime() time.Time { return time.Time{} }

// Read reads every loaded user's records. The core runs as SYSTEM, whose
// own HKEY_CURRENT_USER says nothing about the people using the computer:
// each signed-in user's hive is under HKEY_USERS. A hive that cannot be
// read (another user's, when not SYSTEM) is skipped; the current user's
// own is read as a fallback.
func Read() []Entry {
	var out []Entry
	read := 0
	if k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, sid := range sids {
			if strings.HasSuffix(sid, "_Classes") || sid == ".DEFAULT" {
				continue
			}
			es, ok := readUser(registry.USERS, sid+`\`)
			if ok {
				read++
			}
			out = append(out, es...)
		}
	}
	if read == 0 {
		out, _ = readUser(registry.CURRENT_USER, "")
	}
	return out
}

// readUser reads one hive's records; ok: the hive has the store.
func readUser(root registry.Key, prefix string) (out []Entry, ok bool) {
	for _, c := range Caps {
		base := prefix + consentStore + c
		k, err := registry.OpenKey(root, base, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		ok = true
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			if n == "NonPackaged" {
				continue
			}
			if e, ok := entry(root, base+`\`+n, c, n, true); ok {
				out = append(out, e)
			}
		}
		np, err := registry.OpenKey(root, base+`\NonPackaged`, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, _ = np.ReadSubKeyNames(-1)
		np.Close()
		for _, n := range names {
			if e, ok := entry(root, base+`\NonPackaged\`+n, c, n, false); ok {
				out = append(out, e)
			}
		}
	}
	return out, ok
}

func entry(root registry.Key, path, cap, name string, packaged bool) (Entry, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return Entry{}, false
	}
	defer k.Close()
	start, _, err := k.GetIntegerValue("LastUsedTimeStart")
	if err != nil || start == 0 {
		return Entry{}, false // allowed or denied, never used
	}
	stop, _, _ := k.GetIntegerValue("LastUsedTimeStop")
	return Entry{Cap: cap, Key: name, Packaged: packaged, Start: start, Stop: stop}, true
}
