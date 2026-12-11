package privacy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"trafend.local/core/internal/catalog"
)

// vendor is monitoring or management software, recognized by lower-case
// marks found in a program's path, its service's name or display name,
// or its signer.
type vendor struct {
	name, maker string
	kind        string // shown: 员工监控, 终端管控, …
	group       string // monitor or remote
	level       string // alert, warn, info
	marks       []string
}

// privacyCatalog is privacy.json in the catalog bundle: what each kind
// of software can see in plain words, the software by its marks (first
// match wins), and the names in root certificates of products that
// decrypt HTTPS.
type privacyCatalog struct {
	Kinds map[string]struct {
		Sees      string `json:"sees"`                // what this kind of software can see, in plain words
		Advice    string `json:"advice"`              // what the user can do about it
		AdviceMac string `json:"adviceMac,omitempty"` // the same on macOS, where it differs
	} `json:"kinds"`
	Vendors []struct {
		Name  string   `json:"name"`
		Maker string   `json:"maker"`
		Kind  string   `json:"kind"`
		Group string   `json:"group"`
		Level string   `json:"level"`
		Marks []string `json:"marks"`
		// for whoever edits the catalog: where the marks come from, and
		// what the software records
		Evidence []string `json:"evidence,omitempty"`
		Note     string   `json:"note,omitempty"`
	} `json:"vendors"`
	Interceptors   []string `json:"interceptors"`
	AVInterceptors []string `json:"avInterceptors"` // check HTTPS for viruses: common and usually harmless
	// roots that website plugins (Korean banking) install to talk to web
	// pages on this computer: they do not decrypt traffic
	PluginRoots []string `json:"pluginRoots"`
	vendors     []vendor
}

var privCat atomic.Pointer[privacyCatalog]

func init() {
	if err := LoadCatalog(catalog.Builtin().Files["privacy.json"]); err != nil {
		panic("privacy: privacy.json: " + err.Error())
	}
}

// LoadCatalog checks the software the privacy check looks for and, when
// it is sound, puts it in use.
func LoadCatalog(data []byte) error {
	var c privacyCatalog
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	if len(c.Vendors) == 0 || len(c.Interceptors) == 0 {
		return errors.New("no software or interceptors")
	}
	for k, kd := range c.Kinds {
		if kd.Sees == "" || kd.Advice == "" {
			return fmt.Errorf("kind %q: says nothing about what it sees or what to do", k)
		}
	}
	names := map[string]bool{}
	for _, v := range c.Vendors {
		if names[v.Name] {
			return fmt.Errorf("software %q is listed twice", v.Name)
		}
		names[v.Name] = true
		if v.Name == "" || c.Kinds[v.Kind].Sees == "" || len(v.Marks) == 0 ||
			(v.Group != "monitor" && v.Group != "remote") || (v.Level != "alert" && v.Level != "warn" && v.Level != "info") {
			return fmt.Errorf("software %q: no name, marks, known kind, group or level", v.Name)
		}
		for _, m := range v.Marks {
			if m != strings.ToLower(m) || !distinctive(m) {
				return fmt.Errorf("software %q: mark %q is not lower case or too short to tell it apart", v.Name, m)
			}
		}
		c.vendors = append(c.vendors, vendor{v.Name, v.Maker, v.Kind, v.Group, v.Level, v.Marks})
	}
	privCat.Store(&c)
	return nil
}

func pc() *privacyCatalog { return privCat.Load() }

// distinctive: marks are matched as substrings, so a short one would hit
// other software. At least 4 letters, or 2 Chinese, Japanese or Korean
// characters.
func distinctive(m string) bool {
	n, wide := 0, false
	for _, r := range m {
		n++
		wide = wide || r >= 0x2E80
	}
	return n >= 4 || (wide && n >= 2)
}

// match finds the vendor whose marks appear in any of texts.
func match(texts ...string) (vendor, bool) {
	var all []string
	for _, t := range texts {
		if t != "" {
			all = append(all, strings.ToLower(strings.ReplaceAll(t, "/", "\\")))
		}
	}
	for _, v := range pc().vendors {
		for _, m := range v.marks {
			m = strings.ReplaceAll(m, "/", "\\")
			for _, t := range all {
				if strings.Contains(t, m) {
					return v, true
				}
			}
		}
	}
	return vendor{}, false
}
