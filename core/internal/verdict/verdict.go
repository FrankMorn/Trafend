// Package verdict is the decision pipeline: an ordered list of deciders,
// the first conclusion wins (design §4.6). DNS queries and connections are
// both judged as a Subject.
package verdict

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/catalog"
	"trafend.local/core/internal/config"
	"trafend.local/core/internal/known"
	"trafend.local/core/internal/lists"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Subject is what is judged.
type Subject struct {
	App      apitypes.App
	Kind     string // "dns" or "flow"
	Inbound  bool
	Protocol string
	Domain   string
	CNAMEs   []string
	IP       netip.Addr
	Port     int
	Self     bool // Trafend's own traffic
}

// Result is a verdict with its reason.
type Result struct {
	Verdict apitypes.Verdict
	Reason  apitypes.Reason
}

// Decider looks at a subject and either concludes or passes (ok=false).
type Decider struct {
	ID     string
	Decide func(p *Pipeline, s *Subject) (Result, bool)
}

// Pipeline holds the deciders and what they read.
type Pipeline struct {
	Config   *config.Config
	Lists    *lists.Lists
	Deciders []Decider
	Kill     atomic.Bool // the emergency "cut all" switch
	// Schedule says whether an app's schedule forbids it now, and why;
	// Metered whether it is paused on a metered network now. Set by the
	// engine; nil: no such rules (timed.go).
	Schedule func(apitypes.App) (string, bool)
	Metered  func(apitypes.App) bool

	mu       sync.RWMutex
	portalOK map[string]bool // captive portal domains allowed for now
}

// verdictCatalog is the part of dns.json the verdict uses.
type verdictCatalog struct {
	BypassDoH struct {
		Domains []string `json:"domains"`
		IPs     []string `json:"ips"`
	} `json:"bypassDoH"`
	Connectivity []string `json:"connectivity"`
}

// dnsFacts are connectivity check domains (always allowed and never
// filtered) and the encrypted-DNS servers apps use to bypass the system
// DNS, by name and address.
type dnsFacts struct {
	connectivity map[string]bool
	doh          map[string]bool
	dohIPs       map[netip.Addr]bool
}

var facts atomic.Pointer[dnsFacts]

func init() {
	if err := LoadCatalog(catalog.Builtin().Files["dns.json"]); err != nil {
		panic("verdict: dns.json: " + err.Error())
	}
}

// LoadCatalog checks the connectivity checks and bypass resolvers of a
// catalog's dns.json and, when they are sound, puts them in use.
func LoadCatalog(data []byte) error {
	var c verdictCatalog
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	f := &dnsFacts{connectivity: map[string]bool{}, doh: map[string]bool{}, dohIPs: map[netip.Addr]bool{}}
	for _, d := range c.Connectivity {
		f.connectivity[lists.Normalize(d)] = true
	}
	for _, d := range c.BypassDoH.Domains {
		f.doh[lists.Normalize(d)] = true
	}
	for _, s := range c.BypassDoH.IPs {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return fmt.Errorf("bypass resolver: %w", err)
		}
		f.dohIPs[ip] = true
	}
	if len(f.connectivity) == 0 || len(f.doh) == 0 {
		return errors.New("no connectivity checks or bypass resolvers")
	}
	facts.Store(f)
	return nil
}

// IsConnectivityCheck reports whether domain is a system connectivity check.
func IsConnectivityCheck(domain string) bool {
	return facts.Load().connectivity[lists.Normalize(domain)]
}

// ListText is the plain-words name of each list category.
var ListText = map[string]string{
	apitypes.ListAds:     l10n.N("广告与追踪列表"),
	apitypes.ListMalware: l10n.N("恶意网站列表"),
	apitypes.ListAdult:   l10n.N("成人内容列表"),
}

// New builds the standard pipeline (design §4.6 table).
func New(cfg *config.Config, l *lists.Lists) *Pipeline {
	p := &Pipeline{Config: cfg, Lists: l, portalOK: map[string]bool{}}
	p.Deciders = []Decider{
		{apitypes.DeciderInternal, decideInternal},
		{apitypes.DeciderKill, decideKill},
		{apitypes.DeciderAppOff, decideAppOff},
		{apitypes.DeciderSchedule, decideSchedule},
		{apitypes.DeciderMetered, decideMetered},
		{apitypes.DeciderRules, decideRules},
		{apitypes.DeciderScope, decideScope},
		{apitypes.DeciderBypass, decideBypass},
		{apitypes.DeciderList, decideLists},
		{apitypes.DeciderList, decideTelemetry},
		{apitypes.DeciderUnknown, decideUnknown},
		{apitypes.DeciderDev, decideDev},
		{apitypes.DeciderPrompt, decideUndecided},
	}
	return p
}

// AllowPortal lets captive portal domains through until cleared.
func (p *Pipeline) AllowPortal(domains []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.portalOK = map[string]bool{}
	for _, d := range domains {
		p.portalOK[lists.Normalize(d)] = true
	}
}

// Decide runs the deciders in order; the fallback is allow.
func (p *Pipeline) Decide(s *Subject) Result {
	s.Domain = lists.Normalize(s.Domain)
	for _, d := range p.Deciders {
		if r, ok := d.Decide(p, s); ok {
			if r.Reason.Decider == "" {
				r.Reason.Decider = d.ID
			}
			return r
		}
	}
	return Result{apitypes.Allow, apitypes.Reason{Decider: apitypes.DeciderDefault, Text: l10n.T("已放行")}}
}

func allow(id, text string) (Result, bool) {
	return Result{apitypes.Allow, apitypes.Reason{Decider: id, Text: text}}, true
}

func block(id, text string) (Result, bool) {
	return Result{apitypes.Block, apitypes.Reason{Decider: id, Text: text}}, true
}

// 1. Trafend itself, loopback, DHCP, connectivity checks, captive portals.
func decideInternal(p *Pipeline, s *Subject) (Result, bool) {
	switch {
	case s.Self || s.App.ID == apps.SelfID:
		return allow(apitypes.DeciderInternal, l10n.T("Trafend 自身连接"))
	case s.IP.IsValid() && s.IP.IsLoopback():
		return allow(apitypes.DeciderInternal, l10n.T("本机内部连接"))
	case s.Protocol == "udp" && (s.Port == 67 || s.Port == 68 || s.Port == 546 || s.Port == 547):
		return allow(apitypes.DeciderInternal, l10n.T("获取网络地址（DHCP）"))
	case s.Domain != "" && facts.Load().connectivity[s.Domain]:
		return allow(apitypes.DeciderInternal, l10n.T("系统联网检测"))
	}
	if s.Domain != "" {
		p.mu.RLock()
		ok := p.portalOK[s.Domain]
		p.mu.RUnlock()
		if ok {
			return allow(apitypes.DeciderInternal, l10n.T("Wi‑Fi 登录页"))
		}
	}
	return Result{}, false
}

// 2. Emergency cut.
func decideKill(p *Pipeline, s *Subject) (Result, bool) {
	if p.Kill.Load() {
		return block(apitypes.DeciderKill, l10n.T("已断开全部网络"))
	}
	return Result{}, false
}

// 3. The app's "may connect" switch is off.
func decideAppOff(p *Pipeline, s *Subject) (Result, bool) {
	if s.App.State == apitypes.Denied {
		return block(apitypes.DeciderAppOff, l10n.T("已拒绝联网"))
	}
	return Result{}, false
}

// 4. Explicit rules: reserved for the advanced mode, empty in v1.
// 4a. Sites the user blocked for this app (one site in a browser).
func decideRules(p *Pipeline, s *Subject) (Result, bool) {
	if len(s.App.BlockedSites) == 0 {
		return Result{}, false
	}
	names := append([]string{s.Domain}, s.CNAMEs...)
	for _, n := range names {
		if n == "" {
			continue
		}
		for _, site := range s.App.BlockedSites {
			if n == site || strings.HasSuffix(n, "."+site) {
				return block(apitypes.DeciderRules, l10n.T("手动拦截的网站"))
			}
		}
	}
	return Result{}, false
}

// 4b. Where the app may connect: inbound, LAN, internet, IPs it did not
// look up. System components are exempt, so AirDrop, printing and updates
// keep working.
func decideScope(p *Pipeline, s *Subject) (Result, bool) {
	if s.App.System {
		return Result{}, false
	}
	on := func(key string) bool { return p.Config.Bool(key, s.App.Overrides) }
	if s.Kind == "flow" && s.Inbound {
		if on(config.BlockInbound) {
			return block(apitypes.DeciderScope, l10n.T("入站连接"))
		}
		return Result{}, false
	}
	local := false
	switch {
	case s.IP.IsValid():
		local = IsLocal(s.IP)
	case s.Domain != "":
		local = strings.HasSuffix(s.Domain, ".local") || strings.HasSuffix(s.Domain, ".lan") || strings.HasSuffix(s.Domain, ".home.arpa")
	default:
		return Result{}, false
	}
	if s.Kind == "dns" && !local {
		return Result{}, false // the connection that follows is judged
	}
	if local && on(config.BlockLAN) {
		return block(apitypes.DeciderScope, l10n.T("已禁止访问局域网"))
	}
	if !local && on(config.BlockInternet) {
		return block(apitypes.DeciderScope, l10n.T("已禁止访问互联网"))
	}
	if !local && s.Kind == "flow" && s.Domain == "" && s.IP.IsValid() && on(config.BlockDirectIP) {
		return block(apitypes.DeciderScope, l10n.T("未经 DNS 直连 IP"))
	}
	return Result{}, false
}

// IsLocal reports whether ip is on a local network: private (including
// IPv6 unique local), link-local or multicast.
func IsLocal(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}

// 5. Apps bypassing the system DNS.
func decideBypass(p *Pipeline, s *Subject) (Result, bool) {
	if s.Kind != "flow" || s.Inbound || !p.Config.Bool(config.BlockBypass, s.App.Overrides) || s.App.System || s.App.Kind == "vpn" {
		return Result{}, false // VPN and proxy clients resolve their servers themselves
	}
	if s.Port == 53 || s.Port == 853 {
		if s.IP.IsValid() && (s.IP.IsPrivate() || s.IP.IsLinkLocalUnicast() || known.Overlay(s.IP)) {
			return Result{}, false // the router's DNS, e.g. for a captive portal
		}
		return block(apitypes.DeciderBypass, l10n.T("绕过 Trafend 自行解析域名"))
	}
	if s.Port == 443 && (facts.Load().doh[s.Domain] || (s.Domain == "" && facts.Load().dohIPs[s.IP])) {
		return block(apitypes.DeciderBypass, l10n.T("用自带加密 DNS 绕过 Trafend"))
	}
	return Result{}, false
}

// 6. Block lists, for the domain and every CNAME.
func decideLists(p *Pipeline, s *Subject) (Result, bool) {
	if s.Domain == "" || !p.Lists.Ready() {
		return Result{}, false
	}
	enabled := func(cat string) bool {
		switch cat {
		case apitypes.ListMalware:
			return p.Config.Bool(config.ListMalware, s.App.Overrides)
		case apitypes.ListAds:
			return p.Config.Bool(config.ListAds, s.App.Overrides)
		case apitypes.ListAdult:
			return p.Config.Bool(config.ListAdult, s.App.Overrides)
		}
		return false
	}
	for _, d := range append([]string{s.Domain}, s.CNAMEs...) {
		if cat, m, srcs, ok := p.Lists.MatchSources(d, enabled); ok {
			return Result{apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderList, Text: listReason(cat, m, srcs), List: cat, Domain: m}}, true
		}
	}
	return Result{}, false
}

// listReason says which list blocked a domain and on which entry:
// "恶意网站列表 URLhaus 收录了 bad.example". A whole popular site on a
// list is most likely a mistake (malware once hosted there), so it says
// so.
func listReason(cat, matched string, sources []string) string {
	name := l10n.T(ListText[cat])
	if len(sources) > 0 {
		name += " " + strings.Join(sources, l10n.T("、"))
	}
	text := l10n.Tf("%s 收录了 %s", name, matched)
	if lists.Popular(matched) {
		text = l10n.Tf("%s。这是常用网站，整站收录很可能是误拦", text)
	}
	return text
}

// 7a. Unrecognised processes in the strict preset.
// Unknown processes share one profile, so asking about them would decide
// for every unknown program at once: the setting decides, never a prompt.
func decideUnknown(p *Pipeline, s *Subject) (Result, bool) {
	if s.App.ID != apps.UnknownID || s.Kind != "flow" {
		return Result{}, false
	}
	if p.Config.String(config.UnknownProcess, nil) == "deny" {
		return block(apitypes.DeciderUnknown, l10n.T("无法识别的程序"))
	}
	return allow(apitypes.DeciderUnknown, l10n.T("无法识别的程序，按设置放行"))
}

// 7a. Developer mode: a toolchain the user has not decided about may
// fetch packages and toolchains from the registries without asking.
// Everything else it reaches is asked about as usual; lists still apply.
func decideDev(p *Pipeline, s *Subject) (Result, bool) {
	if s.App.State != apitypes.Undecided || !strings.HasPrefix(s.App.ID, apps.DevPrefix) || s.Inbound ||
		!p.Config.Bool(config.DevMode, nil) {
		return Result{}, false
	}
	// the name asked for, not its CNAMEs: anyone can point a name at github.com
	if known.Registry(s.Domain) {
		return allow(apitypes.DeciderDev, l10n.T("开发者模式：下载依赖"))
	}
	return Result{}, false
}

// 7b. Undecided apps: ask, or allow, by preset. DNS queries are never held:
// the connection that follows is asked about.
func decideUndecided(p *Pipeline, s *Subject) (Result, bool) {
	if s.App.State != apitypes.Undecided || s.App.System || s.Kind != "flow" || s.Inbound {
		return Result{}, false
	}
	if m := p.Config.String(config.NewApps, nil); m == "ask" || m == "verified" { // verified: the core allows those on its own
		return Result{apitypes.Ask, apitypes.Reason{Decider: apitypes.DeciderPrompt, Text: l10n.T("待决定")}}, true
	}
	return Result{}, false
}

// Describe renders a subject for logs.
func Describe(s *Subject) string {
	var b strings.Builder
	b.WriteString(s.App.Name)
	b.WriteString(" → ")
	if s.Domain != "" {
		b.WriteString(s.Domain)
	} else if s.IP.IsValid() {
		b.WriteString(s.IP.String())
	}
	return b.String()
}
