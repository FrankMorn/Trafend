package platform

// PortLister is an Interceptor that lists every socket other devices can
// reach on this computer: TCP sockets waiting for connections and bound
// UDP sockets, system components' included, loopback-only ones left out.
// For the exposure check; ListenerLister stays the behaviour analysis's.
type PortLister interface {
	OpenPorts() []Listening
}
