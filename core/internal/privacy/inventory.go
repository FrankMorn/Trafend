package privacy

import "crypto/x509"

// Item is a program or service on this computer.
type Item struct {
	Name    string // service name or executable file name
	Display string // service display name
	Path    string // executable
	Running bool
	Service bool
}

// Managed says who manages this computer, if anyone.
type Managed struct {
	Domain string // the Windows domain it joined
	MDM    string // the device-management service it enrolled in
}

// Hook is something that watches from inside the kernel.
type Hook struct {
	// Windows: file (minifilter), wfp (network callouts), net (NDIS
	// filter); macOS: es (endpoint security), ne (network extension), kext
	Kind     string
	Name     string
	Display  string
	Path     string // the driver file, when known
	Service  string // the service behind it, when known
	Altitude int    // minifilters: where in the stack (says what it is for)
	Count    int    // wfp: how many callouts
	Team     string // macOS: the developer's team ID
}

// System is what the check reads from the operating system; inventory_*.go
// fill it per platform.
type System struct {
	Items   []Item
	Roots   []*x509.Certificate // trusted root certificates
	Managed Managed
	Kernel  []Hook
}
