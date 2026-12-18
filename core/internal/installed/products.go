package installed

import "strings"

// Product is one entry of Windows' installed apps, with where it lives.
type Product struct {
	Name string
	Hive string   // "HKLM", or the user's SID for a per-user install
	Dirs []string // lower case, with a trailing separator
}

// Covering is the product whose folder holds path (nil: none).
func Covering(ps []Product, path string) *Product {
	p := strings.ToLower(path)
	for i := range ps {
		for _, d := range ps[i].Dirs {
			if strings.HasPrefix(p, d) {
				return &ps[i]
			}
		}
	}
	return nil
}
