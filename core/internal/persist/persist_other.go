//go:build !windows

package persist

// Supported reports that this platform is looked at. macOS would read
// LaunchAgents, LaunchDaemons and login items; not yet.
const Supported = false

// Collect looks at nothing yet on this platform.
func Collect() Snapshot { return Snapshot{} }
