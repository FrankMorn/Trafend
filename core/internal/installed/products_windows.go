package installed

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Products lists every installed app Windows records: the machine's
// (64- and 32-bit) and each signed-in user's own, with the hives that
// could be read ("HKLM" and SIDs). A user's apps are only known while
// their hive is loaded; an absent hive says nothing about them.
func Products() (ps []Product, hives map[string]bool) {
	hives = map[string]bool{}
	const uninstall = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	add := func(root registry.Key, path, hive string) {
		k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			return
		}
		hives[hive] = true
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(root, path+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			var dirs []string
			for _, v := range []string{"InstallLocation", "DisplayIcon", "UninstallString"} {
				s, _, _ := sk.GetStringValue(v)
				if d := dirOf(s, v == "InstallLocation"); d != "" && !contains(dirs, d) {
					dirs = append(dirs, d)
				}
			}
			sk.Close()
			if name != "" && len(dirs) > 0 {
				ps = append(ps, Product{Name: name, Hive: hive, Dirs: dirs})
			}
		}
	}
	add(registry.LOCAL_MACHINE, uninstall, "HKLM")
	add(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "HKLM")
	if k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, sid := range sids {
			if strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasSuffix(sid, "_Classes") {
				add(registry.USERS, sid+`\`+uninstall, sid)
			}
		}
	}
	return ps, hives
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
