//go:build !windows

package metered

// Detect reads whether the network is metered. Not done on this platform
// yet (macOS would ask NWPath for isExpensive / isConstrained).
func Detect() State { return State{} }
