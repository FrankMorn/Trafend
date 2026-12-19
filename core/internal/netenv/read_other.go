//go:build !windows && !darwin

package netenv

// Read is not implemented here yet: no network is reported, so nothing
// is learnt or found (macOS would read the route and neighbour tables
// via sysctl and the Wi-Fi name from CoreWLAN).
func Read() (Snapshot, error) { return Snapshot{}, nil }

// ReadProxy is not read here yet (macOS: scutil --proxy).
func ReadProxy() []Proxy { return nil }

// HostsPath is the hosts file.
func HostsPath() string { return "/etc/hosts" }
