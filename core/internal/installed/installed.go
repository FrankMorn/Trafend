// Package installed knows the programs installed on this computer the
// regular way: what Windows lists under "installed apps", with who
// published each and where it lives. A signed program in such a folder,
// signed by the publisher its installer named, was installed by its maker.
package installed

import (
	"strings"

	"trafend.local/core/internal/known"
)

// Entry is one installed product.
type Entry struct {
	Publisher string
	Dirs      []string // lower case, with a trailing separator
}

// matches: the signer is the publisher (or one names the other and more:
// "PURSLANE" and "Purslane Tech Pte. Ltd.").
func samePublisher(signer, publisher string) bool {
	a, b := known.NormPublisher(signer), known.NormPublisher(publisher)
	if len([]rune(a)) < 3 || len([]rune(b)) < 3 {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	return strings.HasPrefix(b, a) && (a == b || len(a) >= 4)
}

// match reports whether path lies in an entry's folder and signer is its
// publisher.
func match(entries []Entry, signer, path string) bool {
	p := strings.ToLower(path)
	for _, e := range entries {
		for _, d := range e.Dirs {
			if strings.HasPrefix(p, d) && samePublisher(signer, e.Publisher) {
				return true
			}
		}
	}
	return false
}

// Store reports a program of a Microsoft Store app: Windows keeps them in
// a protected folder only the Store installs into.
func Store(path string) bool {
	return strings.Contains(strings.ToLower(path), `\program files\windowsapps\`)
}
