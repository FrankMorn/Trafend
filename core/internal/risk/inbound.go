package risk

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// Attack is someone probing this computer from outside: one address
// trying many ports (a scan), or trying one login service again and again
// (guessing passwords). Seen as it happens, kept for a day.
type Attack struct {
	Kind    string // "scan" or "brute"
	Remote  string // the address it came from
	Port    int    // brute: the port tried
	Ports   []int  // scan: some of the ports tried, lowest first
	NPorts  int    // scan: how many ports
	Tries   int    // connection attempts in its worst ten minutes
	Blocked int    // of those, stopped by a firewall
	First   time.Time
	Last    time.Time
	LAN     bool
}

// Inbound thresholds within ten minutes from one address. The setting
// scales them as it scales the other findings.
const (
	ScanPorts  = 12 // different ports
	BruteTries = 20 // attempts on one login port
	inWindow   = 10 * time.Minute
	// Devices answer a discovery broadcast (UPnP, Bonjour…) this long
	// after it, each from a port of its own, to the port it came from.
	discoveryWindow = 2 * time.Minute
)

type inKey struct {
	remote netip.Addr
}

type seenAttack struct {
	Attack
	told int // tries when last told
}

type inCount struct {
	ports   map[int]int
	stopped map[int]int // of those, stopped by a firewall
	blocked int
	first   time.Time
}

// InboundWatch counts connections coming in, ten minutes at a time, and
// remembers the attacks it saw for a day.
type InboundWatch struct {
	mu      sync.Mutex
	start   time.Time
	cur     map[inKey]*inCount
	attacks map[string]*seenAttack // by kind:remote[:port]
	asked   map[string]time.Time   // app → when it last sent a discovery broadcast
	now     func() time.Time
	scale   func() float64
	// OnAttack is told about a new attack, or one that grew, at once.
	OnAttack func(Attack)
}

// NewInboundWatch makes an empty watch; scale gives the thresholds'
// factor (2 = fewer alerts).
func NewInboundWatch(scale func() float64) *InboundWatch {
	if scale == nil {
		scale = func() float64 { return 1 }
	}
	return &InboundWatch{cur: map[inKey]*inCount{}, attacks: map[string]*seenAttack{}, asked: map[string]time.Time{}, now: time.Now, scale: scale}
}

// noise is what devices on a network send to everyone: discovery, name
// lookups, time. Not an attempt on this computer.
func noise(proto string, port int) bool {
	if proto != "udp" {
		return false
	}
	switch port {
	case 67, 68, 123, 137, 138, 1900, 3702, 5353, 5355:
		return true
	}
	return false
}

// reply reports a packet that is a server answering late, to a port this
// computer had already closed: it comes from a service's port (HTTPS,
// DNS over TLS…), where a scanner sends from a port of its own. The
// router answers port mapping (NAT-PMP/PCP 5351) and UPnP discovery
// (1900) the same way: VPNs such as Tailscale ask it every few seconds,
// each time from a new port.
func reply(remotePort int) bool {
	switch remotePort {
	case 1900, 1935, 3478, 3702, 5223, 5228, 5351, 5353, 8080, 8443, 19302:
		return true
	}
	return remotePort <= 1023
}

// Discovery notes app sending UDP to a multicast or broadcast address:
// looking for devices nearby (UPnP, Bonjour, WS-Discovery). VPNs such as
// Tailscale look for the router's UPnP every few seconds, each time from
// a new port, and every UPnP device (a NAS, a TV) answers each time.
func (w *InboundWatch) Discovery(app string) {
	if app == "" {
		return
	}
	w.mu.Lock()
	if len(w.asked) < 1000 {
		w.asked[app] = w.now()
	} else if _, ok := w.asked[app]; ok {
		w.asked[app] = w.now()
	}
	w.mu.Unlock()
}

// Observe notes a connection that came in from remote to local; app is
// the program it came to ("" when none or not known).
func (w *InboundWatch) Observe(from, to netip.AddrPort, proto, app string, blocked bool) {
	remote, dst, local := from.Addr().Unmap(), to.Addr().Unmap(), int(to.Port())
	if !remote.IsValid() || remote.IsLoopback() || remote.IsMulticast() || remote.IsUnspecified() || local == 0 ||
		dst.IsMulticast() || dst.Is4() && dst.As4()[3] == 255 || noise(proto, local) || reply(int(from.Port())) {
		return
	}
	if appleLink(remote, app) {
		return
	}
	w.mu.Lock()
	now := w.now()
	if at, ok := w.asked[app]; ok && proto == "udp" && lan(remote) && now.Sub(at) <= discoveryWindow {
		// a device nearby answering what this program asked everyone: a
		// scanner's packets to ports no program uses reach none
		w.mu.Unlock()
		return
	}
	if now.Sub(w.start) >= inWindow {
		w.start, w.cur = now, map[inKey]*inCount{}
	}
	k := inKey{remote}
	c := w.cur[k]
	if c == nil {
		if len(w.cur) > 20000 { // bounded: a flood of sources is counted no further
			w.mu.Unlock()
			return
		}
		c = &inCount{ports: map[int]int{}, stopped: map[int]int{}, first: now}
		w.cur[k] = c
	}
	if len(c.ports) < 4096 {
		c.ports[local]++
	}
	if blocked {
		c.blocked++
		if len(c.stopped) < 4096 {
			c.stopped[local]++
		}
	}
	var told []Attack
	m := w.scale()
	tries := 0
	for _, n := range c.ports {
		tries += n
	}
	if float64(len(c.ports)) >= ScanPorts*m {
		var ports []int
		for p := range c.ports {
			ports = append(ports, p)
		}
		slices.Sort(ports)
		if a, grew := w.note("scan:"+remote.String(), Attack{Kind: "scan", Remote: remote.String(), Ports: ports[:min(len(ports), 12)],
			NPorts: len(ports), Tries: tries, Blocked: c.blocked, First: c.first, Last: now, LAN: lan(remote)}); grew {
			told = append(told, a)
		}
	}
	if svc := LoginService(local); svc != "" && float64(c.ports[local]) >= BruteTries*m {
		if a, grew := w.note("brute:"+remote.String()+":"+itoa(local), Attack{Kind: "brute", Remote: remote.String(), Port: local,
			Tries: c.ports[local], Blocked: c.stopped[local], First: c.first, Last: now, LAN: lan(remote)}); grew {
			told = append(told, a)
		}
	}
	w.forget(now)
	cb := w.OnAttack
	w.mu.Unlock()
	if cb != nil {
		for _, a := range told {
			cb(a)
		}
	}
}

// note keeps the larger of what was seen and a, saying whether it is new
// or has doubled since it was last told.
func (w *InboundWatch) note(id string, a Attack) (Attack, bool) {
	old, ok := w.attacks[id]
	if !ok {
		w.attacks[id] = &seenAttack{Attack: a, told: a.Tries}
		return a, true
	}
	first := old.First
	if a.Tries > old.Tries || a.NPorts > old.NPorts {
		old.Attack = a
	}
	old.First, old.Last = first, a.Last
	if old.Tries >= 2*old.told {
		old.told = old.Tries
		return old.Attack, true
	}
	return old.Attack, false
}

func (w *InboundWatch) forget(now time.Time) {
	for id, a := range w.attacks {
		if now.Sub(a.Last) > 24*time.Hour {
			delete(w.attacks, id)
		}
	}
}

// Attacks are the attacks of the last day, latest first.
func (w *InboundWatch) Attacks() []Attack {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.forget(w.now())
	var out []Attack
	for _, a := range w.attacks {
		x := a.Attack
		x.Ports = slices.Clone(a.Ports)
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b Attack) int { return b.Last.Compare(a.Last) })
	return out
}

// lan reports an address on a local network.
// appleLink: a nearby Apple device talking to one of macOS's own services
// over the Apple-only peer-to-peer Wi-Fi (AWDL: AirDrop, Universal
// Control, Sidecar, Handoff). Universal Control opens a new port for each
// channel, so a session looks like a scan; those services accept only the
// user's own devices. Third-party apps on that link are still counted.
func appleLink(remote netip.Addr, app string) bool {
	z := remote.Zone()
	return strings.HasPrefix(app, "platform:") && (strings.HasPrefix(z, "awdl") || strings.HasPrefix(z, "llw"))
}

func lan(a netip.Addr) bool { return a.IsPrivate() || a.IsLinkLocalUnicast() }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 && i > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
