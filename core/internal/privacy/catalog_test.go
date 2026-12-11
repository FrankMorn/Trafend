package privacy

import (
	"testing"

	"trafend.local/core/internal/catalog"
)

// TestLoadCatalog: the software list from the catalog is checked before
// use; order is kept (the first match wins).
func TestLoadCatalog(t *testing.T) {
	defer LoadCatalog(catalog.Builtin().Files["privacy.json"])
	for _, bad := range []string{
		`{}`,
		`{"sees":{"远程控制":"x"},"vendors":[{"name":"A","kind":"远程控制","group":"remote","level":"alert","marks":["A"]}],"interceptors":["x"]}`,
		`{"sees":{},"vendors":[{"name":"A","kind":"远程控制","group":"remote","level":"alert","marks":["a"]}],"interceptors":["x"]}`,
		`{"sees":{"远程控制":"x"},"vendors":[{"name":"A","kind":"远程控制","group":"other","level":"alert","marks":["a"]}],"interceptors":["x"]}`,
	} {
		if LoadCatalog([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if len(pc().vendors) < 50 || pc().vendors[0].name == "" {
		t.Fatalf("built-in software list replaced: %d", len(pc().vendors))
	}
}
