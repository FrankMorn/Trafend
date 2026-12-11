package platform

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"
)

// SimApp is a fake process of the simulator.
type SimApp struct {
	Path      string
	SigningID string
	TeamID    string
	Platform  bool
	Domains   []string
	Weight    int // relative activity
}

// DefaultSimApps look like a typical Mac.
var DefaultSimApps = []SimApp{
	{"/Applications/Safari.app/Contents/MacOS/Safari", "com.apple.Safari", "", true,
		[]string{"www.apple.com", "www.google.com", "www.youtube.com", "i.ytimg.com", "doubleclick.net", "googleads.g.doubleclick.net", "www.google-analytics.com"}, 8},
	{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "com.google.Chrome", "EQHXZ8M8AV", false,
		[]string{"www.google.com", "github.com", "api.github.com", "stackoverflow.com", "pagead2.googlesyndication.com", "www.googletagmanager.com", "connect.facebook.net"}, 10},
	{"/Applications/WeChat.app/Contents/MacOS/WeChat", "com.tencent.xinWeChat", "5A4RE8SF68", false,
		[]string{"weixin.qq.com", "long.weixin.qq.com", "res.wx.qq.com", "mp.weixin.qq.com"}, 6},
	{"/Applications/zoom.us.app/Contents/MacOS/zoom.us", "us.zoom.xos", "BJ4HAAB9B3", false,
		[]string{"zoom.us", "us04web.zoom.us", "log.zoom.us"}, 3},
	{"/Applications/Spotify.app/Contents/MacOS/Spotify", "com.spotify.client", "2FNC3A47ZF", false,
		[]string{"api.spotify.com", "audio-ak-spotify-com.akamaized.net", "spclient.wg.spotify.com", "adeventtracker.spotify.com"}, 4},
	{"/Applications/Microsoft Word.app/Contents/MacOS/Microsoft Word", "com.microsoft.Word", "UBF8T346G9", false,
		[]string{"officeclient.microsoft.com", "self.events.data.microsoft.com", "login.microsoftonline.com"}, 2},
	{"/Applications/Dropbox.app/Contents/MacOS/Dropbox", "com.getdropbox.dropbox", "G7HH3F8CAK", false,
		[]string{"api.dropboxapi.com", "client.dropbox.com", "bolt.dropbox.com"}, 2},
	{"/usr/local/bin/curl", "", "", false, []string{"example.com", "httpbin.org"}, 1},
	{"/System/Library/CoreServices/Software Update.app/Contents/MacOS/softwareupdated", "com.apple.softwareupdated", "", true,
		[]string{"swscan.apple.com", "swcdn.apple.com"}, 1},
	{"/Users/me/Downloads/FreeVPNHelper", "", "", false, []string{"malware.wicar.org", "8.8.8.8"}, 1},
}

type simFlow struct {
	app    int
	in     int64
	out    int64
	ends   time.Time
	paused bool
	drop   bool
}

// Simulator is a fake interception layer: it makes processes resolve
// domains and connect, sends byte counts and closes flows. It can hold
// flows (pause) and cut live ones, like the macOS filter.
type Simulator struct {
	Apps  []SimApp
	Rate  time.Duration // between new flows
	Max   int           // stop making flows after this many (0: never)
	Rand  *rand.Rand
	h     Handler
	next  atomic.Uint64
	mu    sync.Mutex
	flows map[uint64]*simFlow
	start map[int]int64
	stop  context.CancelFunc
	done  chan struct{}

	inject chan injection

	// agents makes programs part of an AI coding agent's session: path →
	// agent kind. All of them share one session per kind.
	agents map[string]string
}

// SetAgent makes the program at path part of an agent's session.
func (s *Simulator) SetAgent(path, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agents == nil {
		s.agents = map[string]string{}
	}
	s.agents[path] = kind
}

type injection struct {
	app    int
	domain string
}

// NewSimulator makes a simulator with the default apps.
func NewSimulator(rate time.Duration) *Simulator {
	return &Simulator{Apps: DefaultSimApps, Rate: rate, Rand: rand.New(rand.NewPCG(1, 2)),
		flows: map[uint64]*simFlow{}, start: map[int]int64{}, inject: make(chan injection, 64)}
}

func (s *Simulator) Capabilities() Capabilities {
	return Capabilities{Name: "simulator", CanPause: true, CanRetroDrop: true, PeriodicStat: true, DNS: true}
}

func (s *Simulator) Start(ctx context.Context, h Handler) error {
	s.h = h
	ctx, s.stop = context.WithCancel(context.Background())
	s.done = make(chan struct{})
	go s.loop(ctx)
	return nil
}

func (s *Simulator) Stop() error {
	if s.stop != nil {
		s.stop()
		<-s.done
	}
	return nil
}

func (s *Simulator) Resume(id uint64, d Decision) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.flows[id]; ok {
		f.paused = false
		f.drop = d == Drop
	}
}

func (s *Simulator) Update(id uint64, d Decision) {
	if d != Drop {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.flows[id]; ok {
		f.drop = true
	}
}

func (s *Simulator) proc(i int) *Process {
	s.mu.Lock()
	a := s.Apps[i]
	st, ok := s.start[i]
	if !ok {
		st = time.Now().UnixNano()
		s.start[i] = st
	}
	s.mu.Unlock()
	p := &Process{PID: 1000 + i, StartTime: st, Path: a.Path, SigningID: a.SigningID, TeamID: a.TeamID, Platform: a.Platform}
	s.mu.Lock()
	if kind, ok := s.agents[a.Path]; ok {
		key := -1 - len(kind) // a start time per agent kind
		ast, ok := s.start[key]
		if !ok {
			ast = time.Now().UnixNano()
			s.start[key] = ast
		}
		p.Agent = &AgentRef{Kind: kind, PID: 900, StartTime: ast, Dir: "/Users/me/code/shop", Via: "Terminal"}
	}
	s.mu.Unlock()
	return p
}

func weight(a SimApp) int {
	if a.Weight < 0 {
		return 0
	}
	return max(1, a.Weight)
}

// pick chooses an app for random traffic; s.mu is held.
func (s *Simulator) pick() int {
	total := 0
	for _, a := range s.Apps {
		total += weight(a)
	}
	n := s.Rand.IntN(total)
	for i, a := range s.Apps {
		n -= weight(a)
		if n < 0 {
			return i
		}
	}
	return 0
}

func (s *Simulator) loop(ctx context.Context) {
	defer close(s.done)
	// Rate 0: no random traffic, only what Inject asks for.
	var newC <-chan time.Time
	if s.Rate > 0 {
		newT := time.NewTicker(s.Rate)
		defer newT.Stop()
		newC = newT.C
	}
	statT := time.NewTicker(time.Second)
	defer statT.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-newC:
			if s.Max == 0 || int(s.next.Load()) < s.Max {
				s.connect()
			}
		case in := <-s.inject:
			s.connectTo(in.app, in.domain)
		case <-statT.C:
			s.tick()
		}
	}
}

func (s *Simulator) connect() {
	s.mu.Lock()
	i := s.pick()
	a := s.Apps[i]
	domain := a.Domains[s.Rand.IntN(len(a.Domains))]
	s.mu.Unlock()
	s.connectTo(i, domain)
}

// Inject makes app (added if new, matched by path) connect to domain now.
// It does not join the random traffic. For trying things out by hand.
func (s *Simulator) Inject(app SimApp, domain string) {
	s.mu.Lock()
	i := slices.IndexFunc(s.Apps, func(a SimApp) bool { return a.Path == app.Path })
	if i < 0 {
		app.Weight = -1 // not picked by the random traffic
		s.Apps = append(s.Apps, app)
		i = len(s.Apps) - 1
	}
	s.mu.Unlock()
	select {
	case s.inject <- injection{i, domain}:
	default: // too many at once: drop
	}
}

func (s *Simulator) connectTo(i int, domain string) {
	proc := s.proc(i)
	var remote netip.Addr
	host := ""
	if ip, err := netip.ParseAddr(domain); err == nil {
		remote = ip // a hard-coded IP
	} else {
		q := new(mdns.Msg)
		q.SetQuestion(mdns.Fqdn(domain), mdns.TypeA)
		raw, _ := q.Pack()
		ans := new(mdns.Msg)
		if out := s.h.DNSQuery(raw, proc); out != nil && ans.Unpack(out) == nil && ans.Rcode == mdns.RcodeSuccess {
			for _, rr := range ans.Answer {
				if v, ok := rr.(*mdns.A); ok {
					remote, _ = netip.AddrFromSlice(v.A)
				}
			}
			if remote.IsValid() && remote.IsUnspecified() {
				return // blocked by DNS: the app cannot connect
			}
		} else if ans.Rcode == mdns.RcodeNameError {
			return
		}
		if !remote.IsValid() {
			// offline: pretend the platform knows the host name
			remote = netip.AddrFrom4([4]byte{203, 0, 113, byte(1 + s.Rand.IntN(250))})
			host = domain
		}
	}
	port := uint16(443)
	if s.Rand.IntN(20) == 0 {
		port = 80
	}
	id := s.next.Add(1)
	f := Flow{ID: id, Protocol: "tcp", Local: netip.AddrPortFrom(netip.MustParseAddr("192.168.1.20"), uint16(50000+s.Rand.IntN(10000))),
		Remote: netip.AddrPortFrom(remote, port), RemoteHost: host, Proc: proc}
	sf := &simFlow{app: i, ends: time.Now().Add(time.Duration(2+s.Rand.IntN(60)) * time.Second)}
	s.mu.Lock()
	s.flows[id] = sf
	s.mu.Unlock()
	switch s.h.NewFlow(f) {
	case Drop:
		s.mu.Lock()
		delete(s.flows, id)
		s.mu.Unlock()
		s.h.FlowClosed(id)
	case Pause:
		s.mu.Lock()
		if sf.ends.After(time.Now()) && !sf.drop {
			sf.paused = true
		}
		s.mu.Unlock()
	}
}

func (s *Simulator) tick() {
	now := time.Now()
	type stat struct {
		id      uint64
		in, out int64
		closed  bool
	}
	var out []stat
	s.mu.Lock()
	for id, f := range s.flows {
		if f.drop || now.After(f.ends) {
			delete(s.flows, id)
			out = append(out, stat{id: id, closed: true})
			continue
		}
		if f.paused {
			continue
		}
		f.in += int64(s.Rand.IntN(200_000)) * int64(1+s.Apps[f.app].Weight/3)
		f.out += int64(s.Rand.IntN(20_000))
		out = append(out, stat{id, f.in, f.out, false})
	}
	s.mu.Unlock()
	for _, st := range out {
		if st.closed {
			s.h.FlowClosed(st.id)
		} else {
			s.h.FlowStats(st.id, st.in, st.out)
		}
	}
}
