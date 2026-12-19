package platform

// PortLister is an Interceptor that lists every socket other devices can
// reach on this computer: TCP sockets waiting for connections and bound
// UDP sockets, system components' included, loopback-only ones left out.
// For the exposure check; ListenerLister stays the behaviour analysis's.
type PortLister interface {
	OpenPorts() []Listening
}

// PortOwner is an Interceptor that tells which process waits for TCP
// connections on a port, on any address, loopback included (a proxy app
// on 127.0.0.1:7890). nil: nobody listens there.
type PortOwner interface {
	ListenerOn(port uint16) *Process
}
