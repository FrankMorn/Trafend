package known

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"

	"trafend.local/core/internal/catalog"
)

// appCatalog is apps.json in the catalog bundle: the lists that sort
// programs by their executable name (lower case, no .exe).
type appCatalog struct {
	Toolchains []struct {
		Key  string   `json:"key"` // go, python, …: the app is "dev:" + Key
		Name string   `json:"name"`
		Exes []string `json:"exes"`
	} `json:"toolchains"`
	Registries     []string `json:"registries"` // package registries and mirrors, by domain suffix
	VPN            []string `json:"vpn"`
	Browsers       []string `json:"browsers"`
	Ordinary       []string `json:"ordinary"`      // upload a lot or connect anywhere as a matter of course
	OrdinaryNames  []string `json:"ordinaryNames"` // the same, by words in the display name
	Desktop        []string `json:"desktop"`       // a life of their own once started; browsers too
	SystemServices []string `json:"systemServices"`

	toolExes                                 map[string]Tool
	vpn, browsers, ordinary, desktop, system map[string]bool
}

var appCat atomic.Pointer[appCatalog]

func init() {
	if err := LoadApps(catalog.Builtin().Files["apps.json"]); err != nil {
		panic("known: apps.json: " + err.Error())
	}
}

func ac() *appCatalog { return appCat.Load() }

func setOf(lists ...[]string) map[string]bool {
	m := map[string]bool{}
	for _, l := range lists {
		for _, n := range l {
			m[n] = true
		}
	}
	return m
}

// LoadApps checks the program lists of a catalog and, when they are
// sound, puts them in use.
func LoadApps(data []byte) error {
	var c appCatalog
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	if len(c.Toolchains) == 0 || len(c.Registries) == 0 || len(c.Browsers) == 0 || len(c.SystemServices) == 0 {
		return errors.New("missing toolchains, registries, browsers or system services")
	}
	c.toolExes = map[string]Tool{}
	for _, t := range c.Toolchains {
		if t.Key == "" || t.Name == "" || len(t.Exes) == 0 {
			return fmt.Errorf("toolchain %q: no key, name or programs", t.Key)
		}
		for _, e := range t.Exes {
			c.toolExes[e] = Tool{t.Key, t.Name}
		}
	}
	if _, ok := c.toolExes["py"]; !ok {
		return errors.New("no toolchain has py") // python3.12 and the like are counted as py
	}
	for _, l := range [][]string{c.Registries, c.VPN, c.Browsers, c.Ordinary, c.Desktop} {
		for _, n := range l {
			if !lowerName(n) {
				return fmt.Errorf("%q is not a lower-case name", n)
			}
		}
	}
	c.vpn = setOf(c.VPN)
	c.browsers = setOf(c.Browsers)
	c.ordinary = setOf(c.Browsers, c.Ordinary)
	c.desktop = setOf(c.Browsers, c.Desktop)
	c.system = setOf(c.SystemServices)
	appCat.Store(&c)
	return nil
}

func lowerName(n string) bool {
	if n == "" {
		return false
	}
	for _, r := range n {
		if r >= 'A' && r <= 'Z' || r == '/' || r == '\\' || r == '*' {
			return false
		}
	}
	return true
}

// SystemService reports a system service that connects for other apps
// (DNS, background downloads), by its executable file name.
func SystemService(exe string) bool { return ac().system[exe] }
