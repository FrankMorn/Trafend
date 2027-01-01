// Package engine wires the core modules together: it is the Handler the
// platform calls, and it answers the local API's methods. The command-line
// core, the macOS bridge and the app's embedded development mode all run it.
package engine

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/capaccess"
	"trafend.local/core/internal/catalog"
	"trafend.local/core/internal/config"
	"trafend.local/core/internal/dns"
	"trafend.local/core/internal/features"
	"trafend.local/core/internal/geo"
	"trafend.local/core/internal/known"
	"trafend.local/core/internal/lists"
	"trafend.local/core/internal/netenv"
	"trafend.local/core/internal/netlog"
	"trafend.local/core/internal/platform"
	"trafend.local/core/internal/privacy"
	"trafend.local/core/internal/prompt"
	"trafend.local/core/internal/risk"
	"trafend.local/core/internal/runtime"
	"trafend.local/core/internal/status"
	"trafend.local/core/internal/store"
	"trafend.local/core/internal/telemetry"
	"trafend.local/core/internal/verdict"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Version of the core.
const Version = "0.1.1"

// Options configure an engine.
type Options struct {
	DataDir string // settings.json, trafend.db, history.db, lists/
	// ShareEndpoint lets the app read api.json where the rest of DataDir
	// is closed to it (the Windows service); nil: as the folder has it.
	ShareEndpoint func(path string) error
	DNSAddr       string               // local DNS server (development mode); "" for none
	Interceptor   platform.Interceptor // nil: none
	Sources       []lists.Source       // nil: lists.DefaultSources()
	NoDownload    bool                 // never download lists (tests, offline)
	NoNetwork     bool                 // no network watcher, portal check or upstream probes (tests)
	Upstreams     []dns.Upstream       // override the configured resolvers (tests)
	NoUpstream    bool                 // no resolvers at all: every lookup fails at once (offline tests)
	Logger        *slog.Logger
	// LearnFirstRun: on the very first start, new apps are allowed on
	// their own for this long instead of being asked about (the burst of
	// apps already installed). 0: never.
	LearnFirstRun time.Duration
	// SelfCheckByClients: the self-check name is looked up by the apps
	// subscribed to apitypes.TSelfCheck, not by the core (macOS: the system
	// extension's own lookups never pass its DNS proxy). With no app
	// connected the check is not run.
	SelfCheckByClients bool
	// OnFailOpen is called if the interceptor's watchdog switched
	// interception off because the core stopped answering (the service
	// exits so Windows restarts it).
	OnFailOpen func()
	// Self recognizes Trafend's own programs other than the core's
	// process: its window, when the core runs apart from it (the Windows
	// service, the macOS system extension). They count as Trafend itself.
	Self func(*Process) bool
	// CatalogUnsigned uses an unsigned catalog in DataDir/catalog
	// (development: edit the data without a release key). Never in the
	// service.
	CatalogUnsigned bool
}

// Engine is a running core.
type Engine struct {
	opts  Options
	log   *slog.Logger
	bus   *runtime.Bus
	mgr   runtime.Manager
	tasks *runtime.Tasks

	cfg      *config.Config
	appDB    *sql.DB
	histDB   *sql.DB
	apps     *apps.Store
	lists    *lists.Lists
	geo      *geo.DB
	priv     privacyState
	risk     riskState
	persist  persistState
	expo     exposureState
	extras   extrasState // camera and microphone, telemetry, leftovers (extras.go)
	metered  meteredState
	sched    scheduleState
	pipe     *verdict.Pipeline
	prompts  *prompt.Manager
	netlog   *netlog.Log
	resolver *dns.Resolver
	sysDNS   *dns.SystemDNS
	dnsSrv   *dns.Server
	icpt     platform.Interceptor
	caps     platform.Capabilities
	portal   netenv.Detector
	net      netState     // the network watch (网络环境)
	traffic  trafficState // system proxy and hosts file (流量劫持)
	checker  status.SelfChecker
	features features.Gate
	// capWatch follows the privacy indicators (macOS, capaccess.go)
	capWatch *capaccess.Watcher

	mu          sync.Mutex
	paused      bool
	pausedUntil time.Time
	pauseTimer  *time.Timer
	selfCheck   string
	upKey       string
	upGroup     *dns.Group
	// "auto" DNS: the provider chosen, how fast it was, and when
	autoPick    string
	autoLatency time.Duration
	autoAt      time.Time
	autoBusy    bool
	flows       map[uint64]*flowInfo
	runs        *runChoices // once-answers, while the program runs
	lastStatus  string
	learnUntil  time.Time
	stopped     bool // game mode: interception switched off
	stopUntil   time.Time
	stopTimer   *time.Timer
}

// interceptor is the current interceptor (game mode swaps nothing, but
// keeps calls away while it is stopped).
func (e *Engine) interceptor() platform.Interceptor {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped {
		return platform.None{}
	}
	return e.icpt
}

type flowInfo struct {
	subject verdict.Subject
	verdict apitypes.Verdict
}

// New prepares an engine; Start runs it.
func New(opts Options) (*Engine, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Interceptor == nil {
		opts.Interceptor = platform.None{}
	}
	e := &Engine{opts: opts, log: opts.Logger, bus: runtime.NewBus(), icpt: opts.Interceptor,
		flows: map[uint64]*flowInfo{}, runs: newRunChoices(), selfCheck: "pending", features: features.All{}}
	e.caps = e.icpt.Capabilities()
	e.mgr.Log = e.log
	e.mgr.Add(
		runtime.Func{N: "store", StartFn: e.startStore, StopFn: e.stopStore},
		runtime.Func{N: "config", StartFn: e.startConfig},
		runtime.Func{N: "apps", StartFn: e.startApps},
		runtime.Func{N: "lists", StartFn: e.startLists},
		runtime.Func{N: "netlog", StartFn: e.startNetlog},
		runtime.Func{N: "dns", StartFn: e.startDNS, StopFn: e.stopDNS},
		runtime.Func{N: "platform", StartFn: e.startPlatform, StopFn: func(context.Context) error { return e.interceptor().Stop() }},
		runtime.Func{N: "netenv", StartFn: e.startNetenv},
		runtime.Func{N: "status", StartFn: e.startStatus},
	)
	return e, nil
}

// Bus is the event bus (for the API server).
func (e *Engine) Bus() *runtime.Bus { return e.bus }

// Start starts every module.
func (e *Engine) Start(ctx context.Context) error {
	e.tasks = runtime.NewTasks(context.Background(), e.log)
	if err := e.mgr.Start(ctx); err != nil {
		e.tasks.Stop(5 * time.Second)
		return err
	}
	return nil
}

// Stop stops the modules in reverse order and waits for background tasks.
func (e *Engine) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	e.mu.Lock()
	if e.pauseTimer != nil {
		e.pauseTimer.Stop()
	}
	e.mu.Unlock()
	terr := e.tasks.Stop(8 * time.Second)
	return errors.Join(terr, e.mgr.Stop(ctx))
}

func (e *Engine) path(name string) string {
	if e.opts.DataDir == "" {
		return ""
	}
	return filepath.Join(e.opts.DataDir, name)
}

// loadCatalog puts in use the newest catalog that checks out: a
// downloaded one in DataDir/catalog, else the built-in one. Its parts go
// in together: when one does not load, all of the built-in one does.
func (e *Engine) loadCatalog() {
	b := catalog.Builtin()
	if dir := e.path("catalog"); dir != "" {
		var err error
		if b, err = catalog.Open(dir, catalog.PublicKey, e.opts.CatalogUnsigned); err != nil {
			e.log.Warn("catalog: using the built-in one", "err", err)
		}
	}
	load := func(b catalog.Bundle) error {
		return errors.Join(known.Load(b.Files["agents.json"]), lists.LoadCatalog(b.Files["lists.json"]),
			privacy.LoadCatalog(b.Files["privacy.json"]), dns.LoadCatalog(b.Files["dns.json"]),
			verdict.LoadCatalog(b.Files["dns.json"]), known.LoadApps(b.Files["apps.json"]),
			risk.LoadCatalog(b.Files["risk.json"]), telemetry.LoadCatalog(b.Files["telemetry.json"]))
	}
	if err := load(b); err != nil {
		e.log.Warn("catalog: using the built-in one", "from", b.Source, "err", err)
		b = catalog.Builtin()
		load(b)
	}
	// A downloaded bundle may bring translations of its own texts (new
	// agents, reports, lists): l10n-en.json, l10n-ja.json, signed with
	// the rest. The built-in ones are in the program's own catalogs.
	for _, lang := range l10n.Languages {
		if data := b.Files["l10n-"+lang+".json"]; data != nil {
			if err := l10n.Add(lang, data); err != nil {
				e.log.Warn("catalog: translations", "lang", lang, "err", err)
			}
		}
	}
	e.log.Info("catalog", "version", b.Version, "from", b.Source)
}

// ---- modules ----

func (e *Engine) startStore(context.Context) error {
	var err error
	if e.appDB, err = store.Open(e.path("trafend.db"), apps.Migrations); err != nil {
		return fmt.Errorf("trafend.db: %w", err)
	}
	histPath := e.path("history.db")
	if histPath == "" {
		// a separate in-memory database for the history
		histPath = filepath.Join(os.TempDir(), fmt.Sprintf("trafend-history-%d-%d.db", os.Getpid(), time.Now().UnixNano()))
	}
	if e.histDB, err = store.Open(histPath, netlog.Migrations); err != nil {
		e.appDB.Close()
		return fmt.Errorf("history.db: %w", err)
	}
	return nil
}

func (e *Engine) stopStore(context.Context) error {
	return errors.Join(e.histDB.Close(), e.appDB.Close())
}

func (e *Engine) startConfig(context.Context) error {
	e.loadCatalog()
	var err error
	e.cfg, err = config.Load(e.path("settings.json"), e.bus)
	return err
}

func (e *Engine) startApps(context.Context) error {
	var err error
	if e.apps, err = apps.Open(e.appDB, e.bus); err != nil {
		return err
	}
	if e.opts.Self != nil {
		e.apps.SetSelf(e.opts.Self)
	}
	if lang := e.apps.KV("lang"); lang != "" {
		l10n.SetLang(lang)
	}
	e.prompts = prompt.New(e.bus)
	e.prompts.Remember = func(id string, allow bool) {
		st := apitypes.Denied
		if allow {
			st = apitypes.Allowed
		}
		e.apps.SetState(id, st)
	}
	e.prompts.HasUI = func() bool { return e.bus.HasSubscribers(apitypes.TPrompts) }
	e.startLearning()
	e.tasks.Every("apps.procs", 5*time.Minute, func(context.Context) { e.apps.CleanProcs(30 * time.Minute) })
	// React to app changes: close its prompt, re-judge its live connections.
	ch, _ := e.bus.Subscribe(apitypes.TApps, 256)
	e.tasks.Go("apps.watch", func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case ev, ok := <-ch:
				if !ok {
					return nil
				}
				if a, ok := ev.Data.(apitypes.App); ok && ev.Event == "changed" {
					e.appChanged(a)
				}
			}
		}
	})
	return nil
}

func (e *Engine) startLists(context.Context) error {
	sources := e.opts.Sources
	if sources == nil {
		sources = lists.DefaultSources()
	}
	e.lists = lists.New(e.path("lists"), sources, nil, e.log)
	var allowed []string
	json.Unmarshal([]byte(e.apps.KV("allowedDomains")), &allowed)
	e.lists.SetUserAllowed(allowed)
	if e.opts.DataDir != "" {
		if err := e.lists.LoadCached(); err != nil {
			e.log.Warn("lists: cached copies", "err", err)
		}
	}
	e.pipe = verdict.New(e.cfg, e.lists)
	if !e.opts.NoDownload {
		e.tasks.Go("lists.update", func(ctx context.Context) error {
			for {
				if err := e.lists.Update(ctx); err != nil {
					e.log.Warn("lists update", "err", err)
				}
				e.publishStatus()
				hours := max(1, e.cfg.Int(config.ListsUpdateHrs))
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(time.Duration(hours) * time.Hour):
				}
			}
		})
	}
	return nil
}

func (e *Engine) startNetlog(context.Context) error {
	var err error
	e.netlog, err = netlog.New(e.histDB, e.bus, e.apps.Get, e.log)
	if err != nil {
		return err
	}
	e.netlog.Keep = func() int { return e.cfg.Int(config.HistoryKeepDays) }
	e.startPrivacy()
	e.startRisk()
	e.startMetered()
	e.startSchedules()
	e.startCapWatch()
	// countries of destinations, for the flow picture (downloaded monthly)
	e.geo = geo.New(e.path("geo"), nil, e.log)
	if e.opts.DataDir != "" {
		e.geo.Load()
	}
	e.netlog.SetGeo(func(ip string) (string, string) { c := e.geo.Lookup(ip); return c.Code, c.Name },
		func() string { return geo.Attribution })
	if !e.opts.NoDownload && e.opts.DataDir != "" {
		e.tasks.Go("geo.update", func(ctx context.Context) error {
			for {
				if err := e.geo.Update(ctx); err != nil {
					e.log.Warn("geo update", "err", err)
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(24 * time.Hour):
				}
			}
		})
	}
	e.tasks.Go("netlog", e.netlog.Run)
	e.tasks.Go("netlog.redact", e.redactHistory)
	e.tasks.Go("apps.tidy", func(ctx context.Context) error {
		for wait := time.Minute; ; wait = 24 * time.Hour {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
			e.tidyApps()
		}
	})
	e.tasks.Every("live", time.Second, func(context.Context) {
		if e.bus.HasSubscribers(apitypes.TStatsLive) {
			e.bus.Publish(apitypes.TStatsLive, "tick", e.netlog.Live())
		}
		if e.bus.HasSubscribers(apitypes.TFlowsLive) {
			act := e.netlog.Active()
			if len(act) > 200 {
				act = act[:200]
			}
			e.bus.Publish(apitypes.TFlowsLive, "tick", act)
		}
	})
	return nil
}

func (e *Engine) startDNS(context.Context) error {
	e.sysDNS = &dns.SystemDNS{Exclude: map[netip.Addr]bool{}}
	if e.opts.DNSAddr != "" {
		if ap, err := netip.ParseAddrPort(e.opts.DNSAddr); err == nil {
			e.sysDNS.Exclude[ap.Addr()] = true
		}
	}
	if !e.opts.NoNetwork {
		if err := e.sysDNS.Reload(); err != nil {
			e.log.Warn("system DNS", "err", err)
		}
	}
	r := dns.NewResolver()
	r.Log = e.log
	r.System = e.sysDNS
	r.Upstreams = e.upstreams
	r.Judge = func(app apitypes.App, domain string, cnames []string) verdict.Result {
		return e.pipe.Decide(&verdict.Subject{App: app, Kind: "dns", Protocol: "dns", Domain: domain, CNAMEs: cnames})
	}
	r.Record = func(c apitypes.Connection) { e.netlog.Add(c) }
	r.Paused = e.isPaused
	r.BlockAnswer = func() string { return e.cfg.String(config.DNSBlockAnswer, nil) }
	r.MaxTTL = func() uint32 { return uint32(max(1, e.cfg.Int(config.DNSTTL))) }
	r.Rebind = func() bool { return e.cfg.Bool(config.DNSRebind, nil) }
	r.OnSelfCheck = e.checker.Seen
	e.risk.watch = risk.NewDNSWatch()
	r.OnQuery = func(a apitypes.App, domain string) {
		if e.riskOn() {
			e.risk.watch.Observe(a, domain)
		}
	}
	r.OnNoName = func(a apitypes.App, domain string) {
		if e.riskOn() {
			e.risk.watch.ObserveFail(a, domain)
		}
	}
	if e.opts.SelfCheckByClients {
		e.checker.Lookup = func(_ context.Context, name string) { e.bus.Publish(apitypes.TSelfCheck, "probe", name) }
	}
	e.resolver = r
	e.restoreDNSCounts()
	e.tasks.Every("dns.counts", time.Minute, func(context.Context) { e.saveDNSCounts() })
	e.tasks.Every("ipmap.clean", time.Minute, func(context.Context) { r.IPs.Clean() })
	if !e.opts.NoNetwork {
		e.tasks.Every("dns.probe", time.Minute, func(ctx context.Context) {
			e.upstreams().Probe(ctx)
			// auto: measure again every half hour, or at once when DNS fails
			e.mu.Lock()
			stale := time.Since(e.autoAt) > 30*time.Minute
			e.mu.Unlock()
			_, ok := e.upstreams().Healthy()
			if stale || !ok || e.resolver.FallingBack() {
				e.pickDNS(ctx, !ok || e.resolver.FallingBack())
			}
		})
		e.tasks.Go("dns.pick", func(ctx context.Context) error { e.pickDNS(ctx, true); return nil })
	}
	// settings changes: rebuild upstreams, flush cache, re-judge live flows
	ch, _ := e.bus.Subscribe(apitypes.TSettings, 64)
	e.tasks.Go("settings.watch", func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case _, ok := <-ch:
				if !ok {
					return nil
				}
				r.Flush()
				e.rejudgeAll()
				e.publishStatus()
			}
		}
	})
	if e.opts.DNSAddr != "" {
		e.dnsSrv = &dns.Server{Addr: e.opts.DNSAddr, Resolver: r}
		if err := e.dnsSrv.Start(); err != nil {
			return fmt.Errorf("DNS server on %s: %w", e.opts.DNSAddr, err)
		}
		e.checker.Via = e.dnsSrv.ListenAddr()
		e.log.Info("DNS server listening", "addr", e.dnsSrv.ListenAddr())
	}
	return nil
}

// dnsSummary is safe DNS at a glance, for the home page.
func (e *Engine) dnsSummary() apitypes.DNSSummary {
	name, ok := e.upstreams().Healthy()
	name = e.autoName(l10n.T(name))
	if e.opts.NoNetwork {
		ok = true
	}
	_, q, b := e.resolver.Today()
	e.mu.Lock()
	sc := e.selfCheck
	e.mu.Unlock()
	fb := e.resolver.FallingBack()
	return apitypes.DNSSummary{Provider: name, Healthy: ok, Fallback: fb, SelfCheck: sc, Queries: q, Blocked: b,
		Encrypted: e.cfg.String(config.DNSProvider, nil) != "system" && !fb}
}

// The day's DNS counts survive a restart (kept in trafend.db).
func (e *Engine) saveDNSCounts() {
	day, q, b := e.resolver.Today()
	e.apps.SetKV("dnsCounts", fmt.Sprintf("%s %d %d", day.Format(time.DateOnly), q, b))
}

func (e *Engine) restoreDNSCounts() {
	var d string
	var q, b int
	if _, err := fmt.Sscanf(e.apps.KV("dnsCounts"), "%s %d %d", &d, &q, &b); err != nil {
		return
	}
	if day, err := time.ParseInLocation(time.DateOnly, d, time.Local); err == nil {
		e.resolver.RestoreToday(day, q, b)
	}
}

// pickDNS measures the auto candidates and switches to the best; soon
// says the last measurement may be recent (a network change, a failure),
// though never more than every 20 seconds.
func (e *Engine) pickDNS(ctx context.Context, soon bool) {
	if e.cfg.String(config.DNSProvider, nil) != "auto" || e.opts.Upstreams != nil || e.opts.NoNetwork {
		return
	}
	e.mu.Lock()
	since := time.Since(e.autoAt)
	if e.autoBusy || (soon && since < 20*time.Second) || (!soon && since < 30*time.Minute) {
		e.mu.Unlock()
		return
	}
	e.autoBusy = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.autoBusy = false
		e.mu.Unlock()
	}()
	var mu sync.Mutex
	lat := map[string]time.Duration{}
	var wg sync.WaitGroup
	for _, p := range dns.AutoCandidates() {
		for _, raw := range dns.Presets()[p] {
			u, err := dns.ParseUpstream(raw)
			if err != nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if t, err := dns.Measure(ctx, u, 3); err == nil {
					mu.Lock()
					if old, ok := lat[p]; !ok || t < old {
						lat[p] = t
					}
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	pick, ok := dns.Pick(lat)
	e.mu.Lock()
	if ok && dns.Keep(e.autoPick, pick, lat) {
		pick = e.autoPick
	}
	e.autoAt = time.Now()
	changed := ok && pick != e.autoPick
	if ok {
		e.autoPick, e.autoLatency = pick, lat[pick]
	}
	e.mu.Unlock()
	e.log.Info("dns: auto", "pick", pick, "latency", lat)
	if changed {
		e.resolver.Flush()
		e.publishStatus()
	}
}

// autoName is how the auto choice is shown: "阿里 DNS（自动选的，23 ms）".
func (e *Engine) autoName(name string) string {
	if e.cfg.String(config.DNSProvider, nil) != "auto" {
		return name
	}
	e.mu.Lock()
	l := e.autoLatency
	e.mu.Unlock()
	if l > 0 {
		return l10n.Tf("%s（自动选择，%d 毫秒）", name, l.Milliseconds())
	}
	return l10n.Tf("%s（自动）", name)
}

func (e *Engine) stopDNS(context.Context) error {
	e.saveDNSCounts()
	if e.dnsSrv != nil {
		return e.dnsSrv.Stop()
	}
	return nil
}

// DNSAddr is the local DNS server's address, if any.
func (e *Engine) DNSAddr() string {
	if e.dnsSrv == nil {
		return ""
	}
	return e.dnsSrv.ListenAddr()
}

// upstreams returns the resolver group for the current settings.
func (e *Engine) upstreams() *dns.Group {
	if e.opts.NoUpstream && e.opts.Upstreams == nil {
		e.opts.Upstreams = []dns.Upstream{}
	}
	if e.opts.Upstreams != nil {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.upGroup == nil {
			e.upGroup = dns.NewGroup(e.opts.Upstreams)
		}
		return e.upGroup
	}
	provider := e.cfg.String(config.DNSProvider, nil)
	custom := e.cfg.String(config.DNSCustom, nil)
	key := provider + "|" + custom
	if provider == "system" {
		key += "|" + strings.Join(e.sysDNS.Servers(), ",")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if provider == "auto" {
		key += "|" + e.autoPick
	}
	if e.upGroup != nil && e.upKey == key {
		return e.upGroup
	}
	var ups []dns.Upstream
	switch provider {
	case "system":
		for _, s := range e.sysDNS.Servers() {
			if u, err := dns.ParseUpstream("dns://" + netip.AddrPortFrom(netip.MustParseAddr(s), 53).String() + "?name=" + l10n.N("系统默认")); err == nil {
				ups = append(ups, u)
			}
		}
	case "auto":
		// the chosen one first, the others behind it for failover
		order := []string{e.autoPick}
		for _, p := range dns.AutoCandidates() {
			if p != e.autoPick {
				order = append(order, p)
			}
		}
		for _, p := range order {
			for _, raw := range dns.Presets()[p] {
				if u, err := dns.ParseUpstream(raw); err == nil {
					ups = append(ups, u)
				}
			}
		}
	case "custom":
		for _, raw := range strings.Fields(custom) {
			u, err := dns.ParseUpstream(raw)
			if err != nil {
				e.log.Warn("custom DNS", "err", err)
				continue
			}
			ups = append(ups, u)
		}
	default:
		for _, raw := range dns.Presets()[provider] {
			if u, err := dns.ParseUpstream(raw); err == nil {
				ups = append(ups, u)
			}
		}
	}
	if len(ups) == 0 { // never leave the user without DNS
		for _, raw := range dns.Presets()["cloudflare"] {
			u, _ := dns.ParseUpstream(raw)
			ups = append(ups, u)
		}
	}
	e.upKey, e.upGroup = key, dns.NewGroup(ups)
	return e.upGroup
}

func (e *Engine) startPlatform(ctx context.Context) error {
	if w, ok := e.icpt.(platform.Watched); ok && e.opts.OnFailOpen != nil {
		w.SetOnFailOpen(func() {
			e.noteFailOpen(time.Now())
			e.opts.OnFailOpen()
		})
	}
	return e.icpt.Start(ctx, handler{e})
}

func (e *Engine) startNetenv(context.Context) error {
	if e.opts.NoNetwork {
		e.selfCheck = "pending"
		return nil
	}
	e.startNetEnv()
	w := &netenv.Watcher{OnChange: e.networkChanged}
	e.tasks.Go("netenv.watch", w.Run)
	e.tasks.Go("netenv.first", func(ctx context.Context) error {
		e.networkChanged()
		return nil
	})
	e.tasks.Every("netenv.portal", 2*time.Minute, func(ctx context.Context) {
		if e.portal.Last().Captive {
			e.checkPortal(ctx)
		}
	})
	return nil
}

// networkChanged: flush the cache, re-read the system DNS, check for a
// portal, run the self-check (design §7.4).
func (e *Engine) networkChanged() {
	ctx := e.tasks.Context()
	e.resolver.Flush()
	if err := e.sysDNS.Reload(); err != nil {
		e.log.Warn("system DNS", "err", err)
	}
	e.pickDNS(ctx, true)
	e.readNetwork(ctx)
	e.checkPortal(ctx)
	e.RunSelfCheck(ctx)
}

func (e *Engine) checkPortal(ctx context.Context) {
	p := e.portal.Check(ctx)
	if p.Captive {
		e.pipe.AllowPortal(p.Domains)
	} else {
		e.pipe.AllowPortal(nil)
	}
	e.publishStatus()
}

// RunSelfCheck checks that DNS passes through Trafend.
func (e *Engine) RunSelfCheck(ctx context.Context) string {
	if e.opts.SelfCheckByClients && !e.bus.HasSubscribers(apitypes.TSelfCheck) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.selfCheck // nobody to ask: keep the last result
	}
	res := "failed"
	if e.checker.Run(ctx, dns.SelfCheckZone) {
		res = "ok"
	}
	e.mu.Lock()
	e.selfCheck = res
	e.mu.Unlock()
	e.publishStatus()
	return res
}

func (e *Engine) startStatus(context.Context) error {
	e.tasks.Every("status", 2*time.Second, func(context.Context) { e.publishStatus() })
	e.publishStatus()
	return nil
}

// Status computes the current status.
func (e *Engine) Status() apitypes.Status {
	e.mu.Lock()
	paused, until, sc := e.paused, e.pausedUntil, e.selfCheck
	stopped, stopUntil, learnUntil := e.stopped, e.stopUntil, e.learnUntil
	e.mu.Unlock()
	if !learnUntil.After(time.Now()) {
		learnUntil = time.Time{}
	}
	problem := ""
	if w, ok := e.icpt.(platform.Watched); ok && !stopped {
		problem = w.Problem()
	}
	name, ok := e.upstreams().Healthy()
	name = e.autoName(l10n.T(name))
	if e.opts.NoNetwork {
		ok = true
	}
	st := status.Compute(status.Inputs{
		Paused: paused, PausedUntil: until, Captive: e.portal.Last().Captive,
		ListsReady: e.lists.Ready(), UpstreamOK: ok, UpstreamName: name, SelfCheck: sc,
		Platform: e.caps.Name, Intercepting: e.caps.Name != "none",
		AskNewApps: e.cfg.String(config.NewApps, nil) != "allow", Pending: len(e.prompts.List()),
		DNSFallback: e.resolver.FallingBack(), LearningUntil: learnUntil, Stopped: stopped, StoppedUntil: stopUntil,
		Problem: problem, ListsProblem: e.lists.Problem(time.Now()), FailOpens: e.failOpens(time.Now()),
	})
	st.Metered = e.meteredNow()
	return st
}

func (e *Engine) publishStatus() {
	if e.lists == nil || e.prompts == nil || e.resolver == nil {
		return
	}
	st := e.Status()
	data, _ := json.Marshal(st)
	e.mu.Lock()
	same := string(data) == e.lastStatus
	e.lastStatus = string(data)
	e.mu.Unlock()
	if !same {
		e.bus.Publish(apitypes.TStatus, "changed", st)
	}
}

// ---- first-run learning ----

// startLearning begins the learning period on the very first start, or
// picks up one still running.
func (e *Engine) startLearning() {
	now := time.Now()
	if e.opts.LearnFirstRun > 0 && e.apps.KV("learnStarted") == "" {
		e.apps.SetKV("learnStarted", now.Format(time.RFC3339))
		e.apps.SetKV("learnUntil", now.Add(e.opts.LearnFirstRun).Format(time.RFC3339))
	}
	if until, err := time.Parse(time.RFC3339, e.apps.KV("learnUntil")); err == nil && until.After(now) {
		e.mu.Lock()
		e.learnUntil = until
		e.mu.Unlock()
		time.AfterFunc(until.Sub(now), e.publishStatus)
	}
}

// learning reports whether new apps are allowed on their own now.
func (e *Engine) learning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return !e.learnUntil.IsZero() && time.Now().Before(e.learnUntil)
}

// Learn sets the learning period to end d from now: the user chose how
// long on the welcome page. Only programs that were here before the very
// first start are allowed on their own, however long it lasts.
func (e *Engine) Learn(d time.Duration) {
	now := time.Now()
	if e.apps.KV("learnStarted") == "" {
		e.apps.SetKV("learnStarted", now.Format(time.RFC3339))
	}
	until := now.Add(d)
	e.mu.Lock()
	e.learnUntil = until
	e.mu.Unlock()
	e.apps.SetKV("learnUntil", until.Format(time.RFC3339))
	time.AfterFunc(d, e.publishStatus)
	e.publishStatus()
}

// SetLang says the core's texts (reasons, findings, settings) in the
// language the UI shows, from now on and after a restart.
func (e *Engine) SetLang(tag string) {
	tag = l10n.Normalize(tag)
	if tag == l10n.Lang() && e.apps.KV("lang") == tag {
		return
	}
	prev := cmp.Or(e.apps.KV("lang"), l10n.Chinese)
	l10n.SetLang(tag)
	e.apps.SetKV("lang", tag)
	e.publishStatus()
	if prev == tag {
		return
	}
	// The reports are stored as text: make them again in the new
	// language (the privacy check only when there was one).
	if !e.privacyReport().At.IsZero() {
		e.ScanPrivacy()
	}
	if e.tasks != nil {
		e.tasks.Go("risk.lang", func(ctx context.Context) error {
			e.runRisk(ctx)
			return nil
		})
	}
}

// StopLearning ends the learning period.
func (e *Engine) StopLearning() {
	e.mu.Lock()
	e.learnUntil = time.Time{}
	e.mu.Unlock()
	e.apps.SetKV("learnUntil", "")
	e.publishStatus()
}

// learnable: only programs that were on the computer before Trafend came
// and look properly installed are allowed on their own while learning:
// the file is older than the learning period, and it is signed or sits
// where only administrators install (Program Files, /Applications).
// Anything new, or unsigned in the user's own folders (downloads, temp,
// AppData), is asked about as usual: what slips in during these minutes
// is exactly what should not be waved through.
func (e *Engine) learnable(p *platform.Process) bool {
	if p == nil || p.Path == "" {
		return false
	}
	if p.Responsible != nil {
		p = p.Responsible
	}
	started, err := time.Parse(time.RFC3339, e.apps.KV("learnStarted"))
	if err != nil {
		return false
	}
	born, ok := fileBorn(p.Path)
	if !ok || !born.Before(started) {
		return false
	}
	if _, dev := known.Toolchain(p.Path); dev && e.cfg.Bool(config.DevMode, nil) {
		return true // a developer's toolchains (uv's Python in ~/.local, nvm's node)
	}
	return p.TeamID != "" || adminInstalled(p.Path)
}

// adminInstalled: the path is where only administrators can install.
func adminInstalled(path string) bool {
	lp := strings.ToLower(filepath.ToSlash(path))
	for _, base := range []string{"c:/program files/", "c:/program files (x86)/", "/applications/", "/system/", "/usr/"} {
		if strings.HasPrefix(lp, base) {
			return true
		}
	}
	return false
}

// learn allows an app that would have been asked about, and marks it so
// the user can look the list over later.
func (e *Engine) learn(app apitypes.App) verdict.Result {
	e.apps.Update(app.ID, func(a *apitypes.App) {
		if a.State == apitypes.Undecided {
			a.State, a.Learned = apitypes.Allowed, true
		}
	})
	return verdict.Result{Verdict: apitypes.Allow, Reason: apitypes.Reason{Decider: apitypes.DeciderLearned, Text: l10n.T("熟悉期自动允许")}}
}

// autoAllow: why an undecided app is allowed without asking, or "": its
// developer is one the user trusts, or the setting allows what the
// advice says to allow (signed by a known publisher, installed by its
// signer, from the Store, a system component).
func (e *Engine) autoAllow(a apitypes.App) string {
	if a.State != apitypes.Undecided || a.System || strings.HasPrefix(a.ID, apps.DevPrefix) {
		return ""
	}
	if a.TeamID != "" && e.trusted(a.TeamID) {
		return l10n.N("受信任的开发者")
	}
	if e.cfg.String(config.NewApps, nil) == "verified" {
		if adv, why := prompt.Advise(a); adv == "allow" {
			return why
		}
	}
	return ""
}

// allowAuto allows an app on its own and marks it, with why, so the user
// can see it and change it.
func (e *Engine) allowAuto(app apitypes.App, why string) verdict.Result {
	e.apps.Update(app.ID, func(a *apitypes.App) {
		if a.State == apitypes.Undecided {
			a.State, a.Auto = apitypes.Allowed, why
		}
	})
	return verdict.Result{Verdict: apitypes.Allow, Reason: apitypes.Reason{Decider: apitypes.DeciderAuto, Text: l10n.Tf("自动允许：%s", apps.SayAuto(why))}}
}

// trustKey keeps the developers the user trusts (signers, one per line).
const trustKey = "trust.signers"

func (e *Engine) trustList() []string {
	var out []string
	for _, s := range strings.Split(e.apps.KV(trustKey), "\n") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (e *Engine) trusted(signer string) bool { return slices.Contains(e.trustList(), signer) }

// setTrust adds or removes a developer; trusting one allows the questions
// open about its programs at once.
func (e *Engine) setTrust(signer string, trust bool) []string {
	list := slices.DeleteFunc(e.trustList(), func(s string) bool { return s == signer })
	if trust {
		list = append(list, signer)
	}
	e.apps.SetKV(trustKey, strings.Join(list, "\n"))
	if trust {
		for _, p := range e.prompts.List() {
			if a, ok := e.apps.Get(p.AppID); ok && a.TeamID == signer {
				e.apps.Update(a.ID, func(a *apitypes.App) { a.Auto = l10n.N("受信任的开发者") })
				e.prompts.Answer(p.ID, apitypes.DecideAllow)
			}
		}
	}
	return list
}

// ---- game mode ----

// StopInterception switches interception off entirely for d (0: until
// resumed): Trafend's filters are gone and it watches no connection, for
// games whose anti-cheat dislikes it. Only restartable interceptors can.
func (e *Engine) StopInterception(d time.Duration) error {
	if _, ok := e.icpt.(platform.Restartable); !ok {
		return apiError("unsupported", "%s", l10n.T("此平台不支持完全停止拦截，请使用暂停"))
	}
	e.mu.Lock()
	if e.stopTimer != nil {
		e.stopTimer.Stop()
		e.stopTimer = nil
	}
	e.stopUntil = time.Time{}
	if d > 0 {
		e.stopUntil = time.Now().Add(d)
		e.stopTimer = time.AfterFunc(d, func() { e.StartInterception() })
	}
	was := e.stopped
	e.stopped = true
	e.mu.Unlock()
	if !was {
		if err := e.icpt.Stop(); err != nil {
			e.log.Warn("stop interception", "err", err)
		}
	}
	e.publishStatus()
	return nil
}

// StartInterception ends game mode.
func (e *Engine) StartInterception() error {
	e.mu.Lock()
	if e.stopTimer != nil {
		e.stopTimer.Stop()
		e.stopTimer = nil
	}
	was := e.stopped
	e.stopped, e.stopUntil = false, time.Time{}
	e.mu.Unlock()
	var err error
	if was {
		if err = e.icpt.Start(e.tasks.Context(), handler{e}); err != nil {
			e.log.Error("restart interception", "err", err)
		}
	}
	e.publishStatus()
	return err
}

// ---- pause ----

func (e *Engine) isPaused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.paused
}

// Pause stops filtering for d (0: until Resume). Connections are allowed
// and nothing is blocked; the interceptor keeps running (design §7.3).
func (e *Engine) Pause(d time.Duration) {
	e.mu.Lock()
	e.paused = true
	e.pausedUntil = time.Time{}
	if e.pauseTimer != nil {
		e.pauseTimer.Stop()
		e.pauseTimer = nil
	}
	if d > 0 {
		e.pausedUntil = time.Now().Add(d)
		e.pauseTimer = time.AfterFunc(d, e.Resume)
	}
	e.mu.Unlock()
	e.resolver.Flush()
	e.publishStatus()
}

// Resume turns filtering back on.
func (e *Engine) Resume() {
	e.mu.Lock()
	e.paused = false
	e.pausedUntil = time.Time{}
	if e.pauseTimer != nil {
		e.pauseTimer.Stop()
		e.pauseTimer = nil
	}
	e.mu.Unlock()
	e.resolver.Flush()
	e.rejudgeAll()
	e.publishStatus()
}

// ---- platform handler ----

type handler struct{ e *Engine }

func (h handler) NewFlow(f platform.Flow) platform.Decision { return h.e.newFlow(f) }
func (h handler) Prejudge(p *platform.Process) bool         { return h.e.prejudge(p) }
func (h handler) BlockInbound(p *platform.Process) bool     { return h.e.blockInbound(p) }
func (h handler) InboundDropped(remote, local netip.AddrPort, proto string) {
	h.e.inboundSeen(remote, local, proto, "", true)
}

// blockInbound: are connections coming in to this program stopped? As
// the pipeline says for an inbound flow: system components never, denied
// apps always, others by the setting (the app's own, else the global one).
func (e *Engine) blockInbound(p *platform.Process) bool {
	if p == nil || p.Path == "" || e.isPaused() {
		return false
	}
	a := e.apps.Peek(p)
	if a.System || a.ID == apps.SelfID {
		return false
	}
	// a denied app is stopped both ways
	// on a public network, when the user keeps that setting on
	return a.State == apitypes.Denied || e.cfg.Bool(config.BlockInbound, a.Overrides) || e.netTight()
}

// prejudge: would every connection of this program, just started, be
// stopped — it is denied, or undecided and would be asked about? Then a
// platform that cannot hold connections stops them before the first
// leaves (platform.Prejudger).
func (e *Engine) prejudge(p *platform.Process) bool {
	if p == nil || p.Path == "" || e.pipe == nil || e.isPaused() {
		return false
	}
	a := e.apps.Peek(p)
	if a.State == apitypes.Denied && !a.System && a.ID != apps.SelfID {
		return true
	}
	if e.timedStops(a) {
		return true // a schedule's period or metered pausing
	}
	if m := e.cfg.String(config.NewApps, nil); m != "ask" && m != "verified" {
		return false
	}
	if e.autoAllow(a) != "" {
		return false
	}
	if a.State != apitypes.Undecided || a.System || a.ID == apps.SelfID || strings.HasPrefix(a.ID, apps.DevPrefix) {
		return false // dev tools: developer mode lets some of their connections through
	}
	if (e.learning() && e.learnable(p)) || e.allowedLauncher(p) != "" {
		return false
	}
	if allow, ok := e.runs.get(a.ID, nil); ok {
		return !allow
	}
	return true
}

// release tells a platform that stops apps ahead that the app may connect.
func (e *Engine) release(path string) {
	if r, ok := e.interceptor().(platform.AppReleaser); ok && path != "" {
		r.ReleaseApp(path)
	}
}
func (h handler) FlowStats(id uint64, in, out int64) { h.e.netlog.Bytes(id, in, out) }
func (h handler) FlowClosed(id uint64) {
	h.e.netlog.End(id)
	h.e.mu.Lock()
	delete(h.e.flows, id)
	h.e.mu.Unlock()
}

// FlowTLS records what a flow's TLS handshake said (platform.TLSObserver).
func (h handler) FlowTLS(id uint64, sni, ja4 string) { h.e.netlog.SetTLS(id, sni, ja4) }

func (h handler) DNSQuery(raw []byte, proc *platform.Process) []byte {
	app, _ := h.e.apps.Resolve(proc)
	ctx, cancel := context.WithTimeout(h.e.tasks.Context(), 8*time.Second)
	defer cancel()
	return h.e.resolver.ResolveRaw(ctx, raw, app)
}

// Handler returns the platform handler (for bridges and tests).
func (e *Engine) Handler() platform.Handler { return handler{e} }

func (e *Engine) newFlow(f platform.Flow) platform.Decision {
	var app apitypes.App
	if f.Self {
		app, _ = e.apps.Get(apps.SelfID)
	} else {
		app, _ = e.apps.Resolve(f.Proc)
	}
	if app.ID == apps.SystemID && (f.Remote.Port() == apps.DeliveryPort || f.Inbound && f.Local.Port() == apps.DeliveryPort) {
		// Delivery Optimization sharing updates: shown as its own
		if d, ok := e.apps.Get(apps.DeliveryID); ok {
			app = d
		}
	}
	s := verdict.Subject{App: app, Kind: "flow", Inbound: f.Inbound, Protocol: f.Protocol,
		Domain: f.RemoteHost, IP: f.Remote.Addr(), Port: int(f.Remote.Port()), Self: f.Self}
	if s.Domain == "" {
		if m, ok := e.resolver.IPs.Lookup(app.ID, f.Remote.Addr()); ok {
			s.Domain, s.CNAMEs = m.Domain, m.CNAMEs
		}
	}
	var res verdict.Result
	if e.isPaused() {
		res = verdict.Result{Verdict: apitypes.Allow, Reason: apitypes.Reason{Decider: apitypes.DeciderPaused, Text: l10n.T("保护已暂停")}}
	} else {
		res = e.pipe.Decide(&s)
		// on a public network, devices nearby don't connect in (macOS: the
		// filter sees inbound flows; Windows applies it with its filters)
		if res.Verdict != apitypes.Block && !f.Remote.Addr().IsLoopback() {
			if r, ok := e.tightFlow(f.Inbound, f.Self, app); ok {
				res = r
			}
		}
	}
	conn := apitypes.Connection{Kind: "flow", AppID: app.ID, AppName: app.Name, Domain: s.Domain,
		RemoteIP: f.Remote.Addr().String(), RemotePort: int(f.Remote.Port()), Protocol: f.Protocol,
		Direction: map[bool]string{true: "in", false: "out"}[f.Inbound], Verdict: res.Verdict, Reason: res.Reason}
	if f.Proc != nil && f.Proc.Agent != nil {
		a := f.Proc.Agent
		conn.Agent, conn.Session = a.Kind, fmt.Sprintf("%s-%d-%d", a.Kind, a.PID, a.StartTime)
		conn.AgentDir, conn.AgentVia = a.Dir, a.Via
	}
	if f.Proc != nil {
		conn.Cmdline, conn.Dir, conn.StartedBy = f.Proc.Cmdline, f.Proc.Dir, f.Proc.StartedBy
	}
	if f.Inbound && !f.Self && (res.Verdict == apitypes.Allow || !e.reportsDrops()) {
		// scans and password guessing: what a firewall stopped the
		// platform reports itself (InboundDropped)
		e.inboundSeen(f.Remote, f.Local, f.Protocol, app.ID, res.Verdict == apitypes.Block)
	}
	e.discoverySent(f, app.ID)
	if f.Self || res.Reason.Decider == apitypes.DeciderInternal && s.IP.IsLoopback() {
		// not worth a log line
		if res.Verdict == apitypes.Block {
			return platform.Drop
		}
		return platform.Allow
	}
	if res.Verdict == apitypes.Ask {
		if allow, ok := e.runs.get(app.ID, f.Proc); ok {
			res.Verdict, res.Reason = runReason(allow)
			conn.Verdict, conn.Reason = res.Verdict, res.Reason
		}
	}
	if res.Verdict == apitypes.Ask && e.learning() && e.learnable(f.Proc) {
		res = e.learn(app)
		conn.Verdict, conn.Reason = res.Verdict, res.Reason
	}
	if res.Verdict == apitypes.Ask {
		if why := e.autoAllow(app); why != "" {
			res = e.allowAuto(app, why)
			conn.Verdict, conn.Reason = res.Verdict, res.Reason
		}
	}
	switch res.Verdict {
	case apitypes.Block:
		e.netlog.Start(f.ID, conn)
		return platform.Drop
	case apitypes.Ask:
		return e.ask(f, s, conn)
	}
	e.netlog.Start(f.ID, conn)
	e.mu.Lock()
	e.flows[f.ID] = &flowInfo{subject: s, verdict: apitypes.Allow}
	e.mu.Unlock()
	return platform.Allow
}

// ask holds the flow (if the platform can) until the user answers.
func (e *Engine) ask(f platform.Flow, s verdict.Subject, conn apitypes.Connection) platform.Decision {
	e.netlog.Start(f.ID, conn)
	e.mu.Lock()
	e.flows[f.ID] = &flowInfo{subject: s, verdict: apitypes.Ask}
	e.mu.Unlock()
	var mu sync.Mutex
	returned := false
	var early *prompt.Outcome
	by := e.allowedLauncher(f.Proc)
	apply := func(o prompt.Outcome) platform.Decision {
		v, r := outcomeVerdict(o)
		if o.Decision == apitypes.DecideOnce || o.Decision == apitypes.DecideDenyOnce {
			e.runs.set(s.App.ID, o.Decision == apitypes.DecideOnce, f.Proc)
		}
		if (o.Decision == apitypes.DecideOnce || o.Decision == apitypes.DecideAllow) && f.Proc != nil {
			e.release(f.Proc.Path)
		}
		if o.Decision == "" && by != "" {
			v, r = apitypes.Allow, launcherReason(by)
		}
		e.netlog.SetVerdict(f.ID, v, r)
		e.mu.Lock()
		if fi := e.flows[f.ID]; fi != nil {
			fi.verdict = v
		}
		e.mu.Unlock()
		if v == apitypes.Block {
			return platform.Drop
		}
		return platform.Allow
	}
	timeout := time.Duration(max(5, e.cfg.Int(config.PromptTimeout))) * time.Second
	e.prompts.Ask(s.App, s.Domain, timeout, func(o prompt.Outcome) {
		mu.Lock()
		if !returned {
			early = &o
			mu.Unlock()
			return
		}
		mu.Unlock()
		d := apply(o)
		if e.caps.CanPause {
			e.interceptor().Resume(f.ID, d)
		} else if d == platform.Drop && e.caps.CanRetroDrop {
			e.interceptor().Update(f.ID, d)
		}
	}, func(p *apitypes.Prompt) {
		p.Cmdline, p.StartedBy = conn.Cmdline, conn.StartedBy
	})
	mu.Lock()
	returned = true
	o := early
	mu.Unlock()
	if o != nil {
		return apply(*o)
	}
	if e.caps.CanPause {
		return platform.Pause
	}
	// Cannot hold the flow: deny this time, the prompt stays open.
	if by != "" {
		e.netlog.SetVerdict(f.ID, apitypes.Allow, launcherReason(by))
		return platform.Allow
	}
	e.netlog.SetVerdict(f.ID, apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderPromptMiss, Text: l10n.T("待决定，本次已拦截")})
	return platform.Drop
}

func outcomeVerdict(o prompt.Outcome) (apitypes.Verdict, apitypes.Reason) {
	switch o.Decision {
	case apitypes.DecideAllow:
		return apitypes.Allow, apitypes.Reason{Decider: apitypes.DeciderPrompt, Text: l10n.T("已始终允许")}
	case apitypes.DecideOnce:
		return apitypes.Allow, apitypes.Reason{Decider: apitypes.DeciderPrompt, Text: l10n.T("已允许这一次")}
	case apitypes.DecideDeny:
		return apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderAppOff, Text: l10n.T("已始终拒绝")}
	case apitypes.DecideDenyOnce:
		return apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderPrompt, Text: l10n.T("已拒绝这一次")}
	case "switch":
		if o.Allow {
			return apitypes.Allow, apitypes.Reason{Decider: apitypes.DeciderDefault, Text: l10n.T("已放行")}
		}
		return apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderAppOff, Text: l10n.T("已拒绝联网")}
	}
	return apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderPromptMiss, Text: l10n.T("询问超时，本次已拦截")}
}

// appChanged closes the app's prompt and re-judges its live connections.
func (e *Engine) appChanged(a apitypes.App) {
	if a.State == apitypes.Allowed {
		e.release(a.Path)
	}
	if a.State != apitypes.Undecided {
		e.runs.clear(a.ID)
		e.prompts.Drop(a.ID, a.State == apitypes.Allowed)
	}
	e.rejudge(func(fi *flowInfo) bool { return fi.subject.App.ID == a.ID }, func(fi *flowInfo) { fi.subject.App = a })
}

func (e *Engine) rejudgeAll() {
	e.rejudge(func(*flowInfo) bool { return true }, func(fi *flowInfo) {
		if a, ok := e.apps.Get(fi.subject.App.ID); ok {
			fi.subject.App = a
		}
	})
}

// rejudge runs the pipeline again over matching live flows and cuts those
// now blocked, where the platform can (design §4.6).
func (e *Engine) rejudge(match func(*flowInfo) bool, refresh func(*flowInfo)) {
	if e.isPaused() || e.pipe == nil {
		return
	}
	type change struct {
		id  uint64
		res verdict.Result
	}
	var changes []change
	e.mu.Lock()
	for id, fi := range e.flows {
		if !match(fi) || fi.verdict != apitypes.Allow {
			continue
		}
		refresh(fi)
		s := fi.subject
		res := e.pipe.Decide(&s)
		if res.Verdict == apitypes.Block {
			fi.verdict = apitypes.Block
			changes = append(changes, change{id, res})
		}
	}
	e.mu.Unlock()
	for _, c := range changes {
		if !e.caps.CanRetroDrop {
			continue
		}
		e.interceptor().Update(c.id, platform.Drop)
		e.netlog.SetVerdict(c.id, apitypes.Block, c.res.Reason)
	}
}

// ---- for the API ----

// Diagnostics is a plain-text report for support.
func (e *Engine) Diagnostics() string {
	var b strings.Builder
	st := e.Status()
	fmt.Fprintf(&b, "Trafend core %s (%s/%s, %s)\n", Version, goruntime.GOOS, goruntime.GOARCH, goruntime.Version())
	fmt.Fprintf(&b, "time: %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintf(&b, "status: %s — %s\n", st.Level, st.Text)
	for _, m := range st.Modules {
		fmt.Fprintf(&b, "  %-10s %-6s %s\n", m.Name, m.Level, m.Text)
	}
	fmt.Fprintf(&b, "platform: %+v\n", e.caps)
	fmt.Fprintf(&b, "system DNS: %v\n", e.sysDNS.Servers())
	fmt.Fprintf(&b, "DNS cache: %d entries, IP map: %d entries\n", e.resolver.Cache.Len(), e.resolver.IPs.Len())
	b.WriteString("settings:\n")
	for _, s := range e.cfg.List(nil, false) {
		mark := " "
		if s.Changed {
			mark = "*"
		}
		fmt.Fprintf(&b, " %s %-26s %v\n", mark, s.Key, s.Value)
	}
	b.WriteString("lists:\n")
	for _, l := range e.lists.Info() {
		fmt.Fprintf(&b, "  %-8s %-22s %7d domains  %s %s\n", l.Category, l.Source, l.Domains, l.Updated.Format(time.DateTime), l.Error)
	}
	if u, err := e.netlog.Usage(); err == nil {
		fmt.Fprintf(&b, "history: %d rows, %d bytes, keep %d days\n", u.Rows, u.Bytes, u.RetentionDays)
	}
	fmt.Fprintf(&b, "apps: %d, open prompts: %d, live flows: %d\n", len(e.apps.List()), len(e.prompts.List()), len(e.netlog.Active()))
	return b.String()
}

// httpClient is used for list downloads; kept for tests to override.
var _ = http.DefaultClient

func init() {
	config.Validators[config.DNSCustom] = func(s string) error {
		for _, raw := range strings.Fields(s) {
			if _, err := dns.ParseUpstream(raw); err != nil {
				return errors.New(l10n.Tf("DNS 地址 %q 无效：%v", raw, err))
			}
		}
		return nil
	}
}

// redactRules goes up when known.Redact learns to hide more: the history
// then goes through it once more.
const redactRules = "2"

func (e *Engine) redactHistory(ctx context.Context) error {
	if e.apps.KV("redactRules") == redactRules {
		return nil
	}
	n, err := e.netlog.Redact(ctx, known.Redact)
	if err != nil {
		e.log.Warn("history: hide secrets in command lines", "err", err)
		return nil // again at the next start
	}
	e.apps.SetKV("redactRules", redactRules)
	e.log.Info("history: hid secrets in command lines", "changed", n)
	return nil
}

// tidyApps removes app profiles that no longer stand for anything
// (apps.Store.Tidy).
func (e *Engine) tidyApps() {
	seen, err := e.netlog.LastSeen()
	if err != nil {
		e.log.Warn("apps: tidy", "err", err)
		return
	}
	if gone := e.apps.Tidy(seen); len(gone) > 0 {
		e.log.Info("apps: tidied", "removed", gone)
	}
}
