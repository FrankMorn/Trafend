//go:build !windows

package installed

// Products is only known on Windows.
func Products() ([]Product, map[string]bool) { return nil, nil }
