//go:build !windows

package diagnose

// Links is not known here yet (macOS would read the routing table:
// route -n get default, or sysctl NET_RT_FLAGS); the internet decides.
func Links() ([]Link, bool) { return nil, false }

func Adapters() []Adapter { return nil }
