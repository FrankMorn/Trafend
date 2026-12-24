package netenv

import (
	"encoding/json"
	"errors"
	"net/netip"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// What the user calls a network.
const (
	Home   = apitypes.NetHome
	Work   = apitypes.NetWork
	Public = apitypes.NetPublic
)

const (
	// A network's devices are its usual set until this computer has
	// watched it for learnSeen in all, over at least learnDays: the
	// neighbour table fills slowly, as devices happen to talk.
	learnSeen = 6 * time.Hour
	learnDays = 24 * time.Hour
	// A finding about something that happened is kept this long.
	keep = 24 * time.Hour
	// The gateway's address must read the same this many times in a row
	// before a change counts: one odd read is not an attack.
	confirmReads = 2

	// Many devices turning up at once on a network already learnt is the
	// network changing (an office filling in the morning, a wider
	// subnet), not someone breaking in: it is learnt afresh, quietly.
	burstDevices = 10
	burstWindow  = time.Hour
	// More new devices than this on a network share one finding.
	batchDevices = 3

	maxProfiles  = 64
	maxDevices   = 512
	forgetDevice = 90 * 24 * time.Hour
	maxGap       = 2 * time.Minute // longer between reads: asleep, not watching
)

// Book is every network this computer has been on, what is usual on each,
// and what changed. Its exported part is saved; the rest is this run's.
type Book struct {
	Profiles map[string]*Profile `json:"profiles"`

	cur     string // key of the current network's profile; "" offline
	ident   string // what the current network looks like, without the gateway's MAC
	gwMAC   string // the gateway's MAC as read in this session
	pendMAC string // a different MAC read, not yet confirmed
	pendN   int
	last    Snapshot
}

// Profile is one network, keyed by its gateway's MAC and its SSID.
type Profile struct {
	Key        string               `json:"key"`
	Name       string               `json:"name"`
	SSID       string               `json:"ssid,omitempty"`
	Wireless   bool                 `json:"wireless,omitempty"`
	Gateway    string               `json:"gateway"`
	GatewayMAC string               `json:"gatewayMac"`
	DNS        []string             `json:"dns,omitempty"`    // DNS servers seen as usual here
	OddDNS     map[string]time.Time `json:"oddDns,omitempty"` // unusual ones in use, since when
	Category   string               `json:"category,omitempty"`
	Type       string               `json:"type,omitempty"` // the user's choice; "" follows Category
	First      time.Time            `json:"first"`
	Last       time.Time            `json:"last"`
	Seen       int64                `json:"seen"`             // seconds this computer has watched it
	Relearn    time.Time            `json:"relearn,omitzero"` // learning started again here (many devices at once)
	Devices    map[string]*Device   `json:"devices,omitempty"`
	ARP        []ARPChange          `json:"arp,omitempty"`
}

// Device is a device seen on a network, by its MAC.
type Device struct {
	IP    string    `json:"ip"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`          // last confirmed reachable
	New   bool      `json:"new,omitempty"` // first seen after the network's usual set was learnt
}

// ARPChange is the gateway's MAC changing while the network did not.
type ARPChange struct {
	Gateway string    `json:"gateway"`
	From    string    `json:"from"`
	To      string    `json:"to"`
	Also    string    `json:"also,omitempty"` // another device on the network that has the new MAC
	At      time.Time `json:"at"`
}

// NewBook is an empty book.
func NewBook() *Book { return &Book{Profiles: map[string]*Profile{}} }

// LoadBook reads a saved book; anything unreadable starts empty.
func LoadBook(data []byte) *Book {
	b := NewBook()
	if len(data) > 0 && json.Unmarshal(data, b) != nil {
		b = NewBook()
	}
	if b.Profiles == nil {
		b.Profiles = map[string]*Profile{}
	}
	for _, p := range b.Profiles {
		if p.Devices == nil {
			p.Devices = map[string]*Device{}
		}
	}
	return b
}

// Save is the book as JSON.
func (b *Book) Save() []byte {
	data, _ := json.Marshal(b)
	return data
}

// Current is the current network's profile, nil offline.
func (b *Book) Current() *Profile { return b.Profiles[b.cur] }

// Last is the latest snapshot.
func (b *Book) Last() Snapshot { return b.last }

// EffectiveType is what the network counts as: the user's choice, else
// Windows' category (public, or one not known, as 公共). macOS has no
// category: a network counts as 家庭 until the user says it is public, so
// nothing nearby is shut out on a guess.
func (p *Profile) EffectiveType() string {
	if p.Type != "" {
		return p.Type
	}
	switch p.Category {
	case "private":
		return Home
	case "domain":
		return Work
	case "public":
		return Public
	}
	return UnknownType
}

// UnknownType is what a network with no category counts as: 公共 where the
// system names categories (Windows); macOS names none, so there it is 家庭
// until the user says otherwise, and nothing nearby is shut out on a guess.
var UnknownType = func() string {
	if goruntime.GOOS == "darwin" {
		return Home
	}
	return Public
}()

func (p *Profile) learned(now time.Time) bool {
	since := p.First
	if p.Relearn.After(since) {
		since = p.Relearn
	}
	return time.Duration(p.Seen)*time.Second >= learnSeen && now.Sub(since) >= learnDays
}

// muted: new devices are not told on this network. Strangers are normal
// on a public network, and an office's devices come and go all day.
func (p *Profile) muted() bool { return p.EffectiveType() != Home }

// SetType records what the user calls a network ("" follows Windows).
func (b *Book) SetType(key, typ string) error {
	p := b.Profiles[key]
	if p == nil {
		return errors.New("no such network")
	}
	switch typ {
	case "", Home, Work, Public:
	default:
		return errors.New("bad network type")
	}
	p.Type = typ
	return nil
}

// Observe takes a new read of the network. save: something worth keeping
// changed (not only times); alert: something new to tell.
func (b *Book) Observe(s Snapshot, now time.Time) (save, alert bool) {
	b.last = s
	if !s.Online() {
		b.cur, b.ident = "", ""
		return false, false
	}
	ident := strings.Join([]string{s.Interface, s.SSID, s.Gateway.String(), s.Local.Masked().String()}, "|")
	if ident != b.ident {
		if s.GatewayMAC == "" {
			b.cur = "" // the neighbour table has no entry for the gateway yet: next time
			return false, false
		}
		// a network joined: its profile, by the gateway's MAC as it is now
		b.ident, b.gwMAC, b.pendMAC, b.pendN = ident, s.GatewayMAC, "", 0
		key := s.GatewayMAC + "|" + s.SSID
		p := b.Profiles[key]
		if p == nil {
			p = &Profile{Key: key, SSID: s.SSID, Wireless: s.Wireless, GatewayMAC: s.GatewayMAC, First: now,
				Devices: map[string]*Device{}}
			for _, d := range s.DNS {
				if usableDNS(d) {
					p.DNS = append(p.DNS, d.String())
				}
			}
			b.Profiles[key] = p
			b.prune()
			save = true
		}
		b.cur = key
		p.Last = now // a new session: the time away is not watching
	}
	p := b.Profiles[b.cur]
	if gap := now.Sub(p.Last); gap > 0 && gap <= maxGap {
		p.Seen += int64(gap / time.Second)
	}
	p.Last = now
	name := first(s.SSID, s.Name, s.Interface)
	if s.SSID == "" && s.Name == "" && s.Gateway.IsValid() {
		// macOS hides the Wi-Fi name from the system extension: the router's
		// address tells home from office
		name = l10n.Tf("%s（%s）", name, s.Gateway)
	}
	if p.Name != name || p.Category != s.Category || p.Gateway != s.Gateway.String() {
		p.Name, p.Category, p.Gateway = name, s.Category, s.Gateway.String()
		save = true
	}
	sv, al := b.gateway(p, s, now)
	save, alert = save || sv, alert || al
	sv, al = p.dns(s, now)
	save, alert = save || sv, alert || al
	sv, al = p.devices(s, now)
	return save || sv, alert || al
}

// gateway notes the gateway's MAC changing within one session on the
// network: the network is the same (interface, SSID, gateway address,
// subnet), only the device answering for the gateway is not.
func (b *Book) gateway(p *Profile, s Snapshot, now time.Time) (save, alert bool) {
	m := s.GatewayMAC
	if m == "" || m == b.gwMAC {
		b.pendMAC, b.pendN = "", 0
		return false, false
	}
	if m == b.pendMAC {
		b.pendN++
	} else {
		b.pendMAC, b.pendN = m, 1
	}
	if b.pendN < confirmReads {
		return false, false
	}
	from := b.gwMAC
	b.gwMAC, b.pendMAC, b.pendN = m, "", 0
	if m == p.GatewayMAC {
		return false, false // back to the usual one
	}
	c := ARPChange{Gateway: s.Gateway.String(), From: from, To: m, At: now}
	for _, n := range s.Neighbors {
		if n.MAC == m && n.IP != s.Gateway && n.IP.Is4() {
			c.Also = n.IP.String()
			break
		}
	}
	p.ARP = append(p.ARP, c)
	p.ARP = slices.DeleteFunc(p.ARP, func(c ARPChange) bool { return now.Sub(c.At) > 7*keep })
	if len(p.ARP) > 10 {
		p.ARP = p.ARP[len(p.ARP)-10:]
	}
	return true, true
}

// dns learns the DNS servers usual on a network and notes an unusual one
// it hands out later.
func (p *Profile) dns(s Snapshot, now time.Time) (save, alert bool) {
	cur := map[string]bool{}
	for _, d := range s.DNS {
		if !usableDNS(d) {
			continue
		}
		ds := d.String()
		cur[ds] = true
		if slices.Contains(p.DNS, ds) {
			continue
		}
		if _, ok := p.OddDNS[ds]; ok {
			continue
		}
		if len(p.DNS) == 0 || usualDNS(d, s.Gateway, p.DNS) {
			p.DNS = append(p.DNS, ds)
			save = true
			continue
		}
		if p.OddDNS == nil {
			p.OddDNS = map[string]time.Time{}
		}
		p.OddDNS[ds] = now
		save, alert = true, true
	}
	for ds := range p.OddDNS {
		if !cur[ds] { // no longer handed out
			delete(p.OddDNS, ds)
			save = true
		}
	}
	return save, alert
}

// devices keeps the set of devices seen on a network.
func (p *Profile) devices(s Snapshot, now time.Time) (save, alert bool) {
	learned := p.learned(now)
	for _, n := range s.Neighbors {
		if n.MAC == "" || !n.IP.IsValid() || n.IP.IsMulticast() || !s.Local.Contains(n.IP) && n.IP.Is4() {
			continue
		}
		d := p.Devices[n.MAC]
		if d == nil {
			if len(p.Devices) >= maxDevices {
				continue
			}
			d = &Device{First: now, Last: now, New: learned}
			p.Devices[n.MAC] = d
			save = true
			if learned && !p.muted() {
				alert = true
			}
		}
		if n.IP.Is4() || d.IP == "" {
			d.IP = n.IP.String()
		}
		if n.Reachable {
			d.Last = now
		}
	}
	for mac, d := range p.Devices {
		if now.Sub(d.Last) > forgetDevice {
			delete(p.Devices, mac)
			save = true
		}
	}
	if learned && p.burst(now) {
		p.Relearn = now
		for _, d := range p.Devices {
			d.New = false
		}
		return true, false
	}
	return save, alert
}

// Known takes the answer to a device finding (its ID): the devices it
// speaks of are usual from now on. ok: the finding was one of this book's.
func (b *Book) Known(id string) bool {
	rest, ok := strings.CutPrefix(id, "landevice:")
	if !ok {
		return false
	}
	for key, p := range b.Profiles {
		which, ok := strings.CutPrefix(rest, key+":")
		if !ok {
			continue
		}
		var upTo time.Time
		if ts, ok := strings.CutPrefix(which, "batch:"); ok {
			n, err := strconv.ParseInt(ts, 10, 64)
			if err != nil {
				return false
			}
			upTo = time.Unix(n, 0)
		}
		found := false
		for mac, d := range p.Devices {
			switch {
			case !d.New:
				continue
			case which == "random" && !RandomMAC(mac),
				which != "random" && upTo.IsZero() && which != mac,
				!upTo.IsZero() && d.First.Truncate(time.Second).After(upTo):
				continue
			}
			d.New, found = false, true
		}
		return found
	}
	return false
}

// burst: many devices new in the last hour.
func (p *Profile) burst(now time.Time) bool {
	n := 0
	for _, d := range p.Devices {
		if d.New && now.Sub(d.First) <= burstWindow {
			n++
		}
	}
	return n >= burstDevices
}

// prune keeps the networks used most recently.
func (b *Book) prune() {
	if len(b.Profiles) <= maxProfiles {
		return
	}
	ps := make([]*Profile, 0, len(b.Profiles))
	for _, p := range b.Profiles {
		ps = append(ps, p)
	}
	slices.SortFunc(ps, func(x, y *Profile) int { return y.Last.Compare(x.Last) })
	for _, p := range ps[maxProfiles:] {
		if p.Key != b.cur {
			delete(b.Profiles, p.Key)
		}
	}
}

// usableDNS is a DNS server worth comparing: not this computer itself
// (Trafend, or another local resolver).
func usableDNS(d netip.Addr) bool {
	d = d.Unmap()
	return d.IsValid() && !d.IsLoopback() && !d.IsUnspecified()
}

// usualDNS reports a DNS server that a network handing it out raises no
// question about: the router, a well-known public resolver, or one next
// to those already usual (a provider's other server).
func usualDNS(d, gateway netip.Addr, usual []string) bool {
	d = d.Unmap()
	if d == gateway.Unmap() || d.Is6() && d.IsLinkLocalUnicast() || KnownResolver(d) {
		return true
	}
	if d.Is6() && d.IsPrivate() {
		return true // the router's IPv6 address on the network (ULA), handed out with its adverts
	}
	if d.IsPrivate() || d.IsLinkLocalUnicast() {
		return false // a device on the network that is not the router
	}
	bits := 16
	if d.Is6() {
		bits = 48
	}
	for _, u := range usual {
		a, err := netip.ParseAddr(u)
		if err != nil || a.Is4() != d.Is4() {
			continue
		}
		if pa, err := a.Prefix(bits); err == nil && pa.Contains(d) {
			return true
		}
	}
	return false
}

// knownResolvers are public DNS services anyone may choose on purpose.
var knownResolvers = map[netip.Addr]bool{}

func init() {
	for _, s := range []string{
		"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", // Cloudflare
		"8.8.8.8", "8.8.4.4", // Google
		"9.9.9.9", "149.112.112.112", "9.9.9.10", "9.9.9.11", // Quad9
		"208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123", // OpenDNS
		"94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16", // AdGuard
		"223.5.5.5", "223.6.6.6", // 阿里
		"119.29.29.29", "182.254.116.116", // 腾讯 DNSPod
		"180.76.76.76",                                                             // 百度
		"114.114.114.114", "114.114.115.115", "114.114.114.119", "114.114.115.119", // 114DNS
		"101.226.4.6", "218.30.118.6", // 360
		"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
		"2620:fe::fe", "2620:fe::9", "2400:3200::1", "2400:3200:baba::1", "2402:4e00::",
	} {
		knownResolvers[netip.MustParseAddr(s)] = true
	}
}

// KnownResolver reports a well-known public DNS service.
func KnownResolver(a netip.Addr) bool { return knownResolvers[a.Unmap()] }

func first(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
