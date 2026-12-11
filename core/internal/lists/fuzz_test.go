package lists

import (
	"strings"
	"testing"
)

// FuzzParse: downloaded lists are third-party text. Parsing never panics,
// and what it adds is a plain name: not empty, no spaces, lowercase.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"0.0.0.0 ads.example.com\n127.0.0.1 tracker.net # x\n",
		"||adblock.io^\n||withpath.io/x\n||opt.io^$third-party\n",
		"\ufeffbom.example\r\nCRLF.Example.\r\n",
		"! comment\n[Adblock Plus]\n:: v6.example\n0.0.0.0\n\xff\xfe\n",
		strings.Repeat("a", 70000) + ".example\nafter.example\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		Parse(strings.NewReader(s), func(d string) {
			if d == "" || strings.ContainsAny(d, " \t\r\n") || d != strings.ToLower(d) {
				t.Fatalf("added %q", d)
			}
		})
	})
}
