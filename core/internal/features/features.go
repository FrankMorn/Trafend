// Package features gates features by ID (design §4.11). In v1 everything is
// enabled; a signed offline licence can later decide here, in the core.
package features

// Feature IDs.
const (
	History   = "history"
	Stats     = "stats"
	Advanced  = "advanced"
	Allowlist = "allowlist"
)

// Gate answers whether a feature may be used.
type Gate interface{ Enabled(id string) bool }

// All enables every feature.
type All struct{}

func (All) Enabled(string) bool { return true }
