// Package apitypes holds the data types shared by the Trafend core and its
// clients (the app, command-line tools). Everything here is plain data and is
// sent as JSON over the local API (design §6).
package apitypes

import (
	"encoding/json"
	"time"
)

// Verdict is the outcome of the decision pipeline (design §4.6).
type Verdict string

const (
	Allow Verdict = "allow"
	Block Verdict = "block"
	Ask   Verdict = "ask"
)

// AppState is the user's "may connect" decision for an app.
type AppState string

const (
	Undecided AppState = "undecided"
	Allowed   AppState = "allow"
	Denied    AppState = "deny"
)

// Decider IDs, used in Reason.Decider and as log filter keys.
const (
	DeciderInternal   = "internal"
	DeciderKill       = "killswitch"
	DeciderAppOff     = "app-off"
	DeciderRules      = "rules"
	DeciderBypass     = "bypass"
	DeciderScope      = "scope"   // inbound / LAN / internet / direct-IP restrictions
	DeciderLearned    = "learned" // allowed on its own in the first-run learning period
	DeciderAuto       = "auto"    // a new app allowed without asking: verified, or its developer trusted
	DeciderVPN        = "vpn"     // a VPN or proxy client, allowed on its own
	DeciderDev        = "dev"     // developer mode: a toolchain reaching a package registry
	DeciderList       = "list"
	DeciderUpstream   = "upstream"
	DeciderRebind     = "rebind"
	DeciderUnknown    = "unknown-process"
	DeciderPrompt     = "prompt"
	DeciderPromptMiss = "prompt-timeout"
	// DeciderLauncher: no answer in time, but the program was started by
	// an allowed app and is installed with it (git → git-lfs)
	DeciderLauncher = "launcher"
	DeciderDefault  = "default"
	DeciderPaused   = "paused"
)

// List categories (design §4.5).
const (
	ListMalware = "malware"
	ListAds     = "ads"
	ListAdult   = "adult"
)

// Reason explains a verdict in plain words.
type Reason struct {
	Decider string `json:"decider"`
	Text    string `json:"text"`
	List    string `json:"list,omitempty"`   // list category that matched
	Domain  string `json:"domain,omitempty"` // the (parent / CNAME) domain that matched
}

// App is an application's profile.
type App struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Vendor    string            `json:"vendor,omitempty"`
	Path      string            `json:"path,omitempty"`
	SigningID string            `json:"signingId,omitempty"`
	TeamID    string            `json:"teamId,omitempty"`
	State     AppState          `json:"state"`
	System    bool              `json:"system,omitempty"` // system component or system service
	Kind      string            `json:"kind,omitempty"`   // "vpn": a VPN or proxy client; "dev": a developer toolchain
	FirstSeen time.Time         `json:"firstSeen"`
	Revision  int               `json:"revision"`
	Overrides map[string]any    `json:"overrides,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
	// Learned: allowed on its own while Trafend was learning (first run).
	Learned bool `json:"learned,omitempty"`
	// Auto: allowed on its own, without asking, and why: 已验证开发者
	// (the setting allows verified apps) or 你信任的开发者.
	Auto string `json:"auto,omitempty"`
	// BlockedSites are domains this app may not reach (with their
	// subdomains), e.g. one site in a browser that is otherwise allowed.
	BlockedSites []string `json:"blockedSites,omitempty"`
}

// AppStats is an app with today's numbers.
type AppStats struct {
	App
	BytesIn  int64     `json:"bytesIn"`
	BytesOut int64     `json:"bytesOut"`
	Conns    int       `json:"conns"`
	Blocked  int       `json:"blocked"`
	LastSeen time.Time `json:"lastSeen,omitzero"`
	Pending  bool      `json:"pending,omitempty"` // has an unanswered prompt
	// RunChoice is what the user chose for this run of an undecided app
	// (这次允许 / 这次拒绝): "allow", "deny" or "".
	RunChoice string `json:"runChoice,omitempty"`
}

// Bytes is the total traffic.
func (a AppStats) Bytes() int64 { return a.BytesIn + a.BytesOut }

// Connection is one record of the log: a connection or a DNS query.
type Connection struct {
	ID         int64     `json:"id"`
	Kind       string    `json:"kind"` // "flow" or "dns"
	AppID      string    `json:"appId"`
	AppName    string    `json:"appName"`
	Domain     string    `json:"domain,omitempty"`
	RemoteIP   string    `json:"remoteIp,omitempty"`
	RemotePort int       `json:"remotePort,omitempty"`
	Protocol   string    `json:"protocol,omitempty"`
	Direction  string    `json:"direction,omitempty"` // "out" or "in"
	Verdict    Verdict   `json:"verdict"`
	Reason     Reason    `json:"reason"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end,omitzero"`
	BytesIn    int64     `json:"bytesIn,omitempty"`
	BytesOut   int64     `json:"bytesOut,omitempty"`
	// SNI is the name in the TLS handshake and JA4 the client's TLS
	// fingerprint (read in the clear, nothing decrypted).
	SNI string `json:"sni,omitempty"`
	JA4 string `json:"ja4,omitempty"`
	// Flags are what the behaviour analysis noticed (Flag…).
	Flags []string `json:"flags,omitempty"`
	// Agent is the AI coding agent behind the connection (claude, codex…)
	// and Session its run: everything one agent process started.
	Agent   string `json:"agent,omitempty"`
	Session string `json:"session,omitempty"`
	// AgentDir is the agent's working folder (the project), AgentVia the
	// program that started it (WindowsTerminal, Code…).
	AgentDir string `json:"agentDir,omitempty"`
	AgentVia string `json:"agentVia,omitempty"`
	// Cmdline (secrets hidden), Dir and StartedBy of a program outside an
	// app bundle: what script ran, in which folder, started by whom
	// (Terminal, launchd…).
	Cmdline   string `json:"cmdline,omitempty"`
	Dir       string `json:"dir,omitempty"`
	StartedBy string `json:"startedBy,omitempty"`
}

// AgentSession is one run of an AI coding agent and where everything it
// started connected to.
type AgentSession struct {
	ID       string       `json:"id"`
	Agent    string       `json:"agent"`         // kind: claude, codex…
	Name     string       `json:"name"`          // Claude Code
	Dir      string       `json:"dir,omitempty"` // its working folder: the project
	Via      string       `json:"via,omitempty"` // what started it: WindowsTerminal, Code…
	Started  time.Time    `json:"started"`
	Last     time.Time    `json:"last"`
	Conns    int          `json:"conns"`
	Blocked  int          `json:"blocked"`
	BytesIn  int64        `json:"bytesIn"`
	BytesOut int64        `json:"bytesOut"`
	Programs []string     `json:"programs"` // programs that connected: node, git, curl…
	Places   []AgentPlace `json:"places"`   // most used first, at most 60
	Other    int          `json:"other"`    // places outside the usual (PlaceOther)
}

// AgentPlace is where an agent session connected to.
type AgentPlace struct {
	Dest  string `json:"dest"`  // domain, else address
	Place string `json:"place"` // model, registry, code, own, report, other
	// Vendor of a model API: official (the agent vendor's), third (a
	// relay or another provider), or "" when not known
	Vendor string `json:"vendor,omitempty"`
	// Note: what stopping a report place costs, when it is more than the
	// reports themselves
	Note string `json:"note,omitempty"`
	// AppID is the program that went there (the first one, when several)
	AppID    string    `json:"appId,omitempty"`
	Conns    int       `json:"conns"`
	Blocked  int       `json:"blocked"`
	BytesIn  int64     `json:"bytesIn"`
	BytesOut int64     `json:"bytesOut"`
	Programs []string  `json:"programs"`
	First    time.Time `json:"first"`
}

// What the behaviour analysis notices about a connection.
const (
	FlagNew         = "new"         // a place the app had not been to before
	FlagBeat        = "beat"        // part of a steady beat to one place
	FlagUpload      = "upload"      // sent far more than it received
	FlagNoDNS       = "nodns"       // named in TLS but never looked up through the system DNS
	FlagBrowserLike = "browserlike" // speaks TLS exactly like a browser, but is not one
	FlagScript      = "script"      // a system tool that fetches and runs code (PowerShell, mshta…)
	FlagService     = "service"     // a public service often used to carry data out (bot APIs, paste sites…)
	FlagLocation    = "location"    // an unsigned program run from Downloads or a temporary folder
	FlagPort        = "port"        // a port with a meaning (mining, remote control, IRC, Tor…)
	FlagScan        = "scan"        // part of scanning the local network
	FlagRegion      = "region"      // a country the app had not reached before
	FlagAttack      = "attack"      // came in from an address scanning or guessing logins
)

// RiskReport is what the behaviour analysis noticed lately (连接风险).
type RiskReport struct {
	Updated  time.Time     `json:"updated,omitzero"`
	Days     int           `json:"days"` // days of history looked at; under 3, baselines are not ready
	Findings []RiskFinding `json:"findings"`
}

// RiskFinding is one thing worth a look, said in plain words.
type RiskFinding struct {
	ID       string    `json:"id"`    // kind:appID, stable: acknowledgements hold for it
	Kind     string    `json:"kind"`  // beacon, upload, newplaces, dnsdata, nodns, browserlike, script, service, location, port, lanscan, listen, region, dnsfail, scan, brute
	Level    string    `json:"level"` // "notice" (建议看看) or "info" (仅供参考)
	AppID    string    `json:"appId,omitempty"`
	AppName  string    `json:"appName"`
	Path     string    `json:"path,omitempty"`
	Domain   string    `json:"domain,omitempty"` // the one place it is about (a beat's destination), for its connections
	Title    string    `json:"title"`            // what it did: 每 5 分钟往同一个地址发一次数据
	Detail   string    `json:"detail,omitempty"` // compared with usual: 平时一天约 20 MB
	Evidence []string  `json:"evidence,omitempty"`
	Advice   string    `json:"advice,omitempty"`
	Chart    string    `json:"chart,omitempty"` // "hours" (a beat's connections per hour) or "series" (amounts by day); Series oldest first
	Series   []float64 `json:"series,omitempty"`
	Since    time.Time `json:"since,omitzero"`
	Acked    bool      `json:"acked,omitempty"` // the user said it is fine
}

// AppBehavior is how an app usually uses the network, next to today.
type AppBehavior struct {
	AppID       string        `json:"appId"`
	Days        int           `json:"days"`     // days it has been seen
	DailyOut    []int64       `json:"dailyOut"` // bytes up per day, the last 7 days, today last
	TypicalOut  int64         `json:"typicalOut"`
	Places      int           `json:"places"`      // places it usually goes to in a day
	PlacesToday int           `json:"placesToday"` // places today
	NewPlaces   []string      `json:"newPlaces,omitempty"`
	BeatGap     time.Duration `json:"beatGap,omitempty"`
	BeatDest    string        `json:"beatDest,omitempty"`
	NoDNS       int           `json:"noDns,omitempty"` // connections today that skipped the system DNS
	BrowserLike bool          `json:"browserLike,omitempty"`
	Findings    []RiskFinding `json:"findings,omitempty"`
}

// Prompt asks the user whether an app may connect (design §4.8).
type Prompt struct {
	ID      string `json:"id"`
	AppID   string `json:"appId"`
	AppName string `json:"appName"`
	AppPath string `json:"appPath,omitempty"` // the executable, to show where it lives
	Domain  string `json:"domain,omitempty"`
	// Caution is a line worth reading before allowing: an unsigned
	// program running from a download or temporary folder.
	Caution string `json:"caution,omitempty"`
	// Cmdline and StartedBy of a script or command-line program (see
	// Connection): which script of a toolchain is asking.
	Cmdline   string `json:"cmdline,omitempty"`
	StartedBy string `json:"startedBy,omitempty"`
	// Signer is who signed the program, as its signature says ("" without
	// one); Vendor the company its own file names, which nothing checks.
	Signer string `json:"signer,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	// Advice is what the facts suggest: "allow", "deny", or "" (they do
	// not say); AdviceWhy those facts, in a few words.
	Advice    string    `json:"advice,omitempty"`
	AdviceWhy string    `json:"adviceWhy,omitempty"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	Waiting   int       `json:"waiting"` // connections held for it
	Expired   bool      `json:"expired"` // timed out; still answerable
}

// Prompt decisions.
const (
	DecideAllow    = "allow"
	DecideDeny     = "deny"
	DecideOnce     = "once"      // allow this time, not remembered
	DecideDenyOnce = "deny-once" // deny this time, not remembered
)

// Level is a traffic-light status.
type Level string

const (
	Green  Level = "green"
	Yellow Level = "yellow"
	Red    Level = "red"
)

// ModuleStatus is a module's own health.
type ModuleStatus struct {
	Name  string `json:"name"`
	Level Level  `json:"level"`
	Text  string `json:"text,omitempty"`
}

// Status is the overall state (design §4.10).
type Status struct {
	Level       Level          `json:"level"`
	Text        string         `json:"text"`
	Protecting  bool           `json:"protecting"`
	Paused      bool           `json:"paused"`
	PausedUntil time.Time      `json:"pausedUntil,omitzero"` // zero with Paused: until resumed
	Captive     bool           `json:"captive"`
	SelfCheck   string         `json:"selfCheck"` // "ok", "failed", "pending"
	ListsReady  bool           `json:"listsReady"`
	Upstream    string         `json:"upstream,omitempty"` // resolver in use
	Platform    string         `json:"platform"`
	Modules     []ModuleStatus `json:"modules"`
	Pending     int            `json:"pending"` // unanswered prompts
	// LearningUntil: new apps are allowed on their own until then (first
	// run), zero when not learning.
	LearningUntil time.Time `json:"learningUntil,omitzero"`
	// Stopped: interception is switched off entirely (game mode), not just
	// paused; StoppedUntil is zero until resumed by hand.
	Stopped      bool      `json:"stopped,omitempty"`
	StoppedUntil time.Time `json:"stoppedUntil,omitzero"`
	// DNSFallback: the encrypted resolvers are unreachable and the
	// network's own DNS answers for now (hotel Wi-Fi before login).
	DNSFallback bool `json:"dnsFallback,omitempty"`
	// Metered: the network is paid by the amount used (计费网络).
	Metered bool `json:"metered,omitempty"`
}

// ReasonCount is a count of blocks for one reason.
type ReasonCount struct {
	Key   string `json:"key"` // list category or decider ID
	Text  string `json:"text"`
	Count int    `json:"count"`
	Sites int    `json:"sites"` // distinct domains (or IPs without one)
}

// Summary feeds the home page.
type Summary struct {
	Day              time.Time `json:"day"`
	ConnsToday       int       `json:"connsToday"`
	BlockedToday     int       `json:"blockedToday"`
	BlockedYesterday int       `json:"blockedYesterday"`
	// Sites: distinct domains (or IPs without one) blocked. One telemetry
	// address retried all day is one, not thousands.
	BlockedSitesToday     int           `json:"blockedSitesToday"`
	BlockedSitesYesterday int           `json:"blockedSitesYesterday"`
	AppsToday             int           `json:"appsToday"` // apps that connected today
	BytesToday            int64         `json:"bytesToday"`
	TopApps               []AppStats    `json:"topApps"`    // by traffic
	TopBlocked            []AppStats    `json:"topBlocked"` // by blocks
	RecentBlocked         []Connection  `json:"recentBlocked"`
	Reasons               []ReasonCount `json:"reasons"`
	DeniedApps            int           `json:"deniedApps"`
	TotalApps             int           `json:"totalApps"`
	Hourly                []HourStat    `json:"hourly"` // 24 hours of today
	DNS                   DNSSummary    `json:"dns"`
}

// FlowMap is who talks to whom through Trafend, for the home page's
// flow picture: apps on the left, destinations (grouped by company) on
// the right. Live covers connections open now or ended in the last
// minute; otherwise today.
type FlowMap struct {
	Live      bool          `json:"live"`
	Apps      []FlowNode    `json:"apps"`  // biggest first; the rest merged into one "others" node
	Dests     []FlowNode    `json:"dests"` // the same
	Links     []FlowLink    `json:"links"` // allowed traffic, app → destination
	Bytes     int64         `json:"bytes"`
	Conns     int           `json:"conns"`
	Blocked   int           `json:"blocked"`
	BlockedBy []ReasonCount `json:"blockedBy"` // blocks by reason (list category or decider)
	// Hours is today hour by hour, on the same nodes (asked with replay).
	Hours []FlowHour `json:"hours,omitempty"`
	Geo   string     `json:"geo,omitempty"` // the country data's attribution, when countries are known
}

// FlowNode is an app or a destination in a FlowMap.
type FlowNode struct {
	Key         string   `json:"key"` // app ID, or destination key; "*" is the merged rest
	Name        string   `json:"name"`
	App         *App     `json:"app,omitempty"`     // app nodes: the profile, for the icon
	Domains     []string `json:"domains,omitempty"` // destination nodes: a few of its addresses
	Others      int      `json:"others,omitempty"`  // the merged node: how many it stands for
	Bytes       int64    `json:"bytes"`
	BytesIn     int64    `json:"bytesIn"`  // downloaded
	BytesOut    int64    `json:"bytesOut"` // uploaded
	Conns       int      `json:"conns"`
	Blocked     int      `json:"blocked"`
	Plain       int      `json:"plain,omitempty"`       // connections without encryption (plain HTTP)
	New         bool     `json:"new,omitempty"`         // destination: an app goes there for the first time today
	Country     string   `json:"country,omitempty"`     // destination: where most of its connections go
	CountryCode string   `json:"countryCode,omitempty"` // and its ISO code (for the flag)
}

// FlowLink is allowed traffic from an app to a destination.
type FlowLink struct {
	App      string `json:"app"`
	Dest     string `json:"dest"`
	Bytes    int64  `json:"bytes"`
	BytesIn  int64  `json:"bytesIn"`
	BytesOut int64  `json:"bytesOut"`
	Conns    int    `json:"conns"`
	Plain    int    `json:"plain,omitempty"`
	New      bool   `json:"new,omitempty"` // the app never went there before today
}

// FlowHour is one hour of a FlowMap, for replaying the day.
type FlowHour struct {
	Links   []FlowLink     `json:"links"`
	Blocked map[string]int `json:"blocked,omitempty"` // by app node key
}

// PrivacyReport is the privacy check: software or settings that let
// someone watch what you do on this computer.
type PrivacyReport struct {
	At       time.Time        `json:"at"`      // when the last check finished; zero: never
	Running  bool             `json:"running"` // a check is under way
	Findings []PrivacyFinding `json:"findings"`
	Checks   []PrivacyCheck   `json:"checks"` // what was looked at
}

// PrivacyFinding is one thing worth knowing.
type PrivacyFinding struct {
	ID       string   `json:"id"`
	Group    string   `json:"group"` // monitor, behavior, https, remote
	Level    string   `json:"level"` // alert, warn, info
	Title    string   `json:"title"`
	Kind     string   `json:"kind,omitempty"` // what sort of software: 员工监控, 终端管控…
	Sees     string   `json:"sees,omitempty"` // what it can see
	Evidence []string `json:"evidence,omitempty"`
	Advice   string   `json:"advice,omitempty"`
	AppID    string   `json:"appId,omitempty"` // when Trafend knows it as an app
	Path     string   `json:"path,omitempty"`
	Running  bool     `json:"running,omitempty"`
	Acked    bool     `json:"acked,omitempty"` // the user said it is fine
}

// PrivacyCheck says one check ran and what it covered.
type PrivacyCheck struct {
	Group string `json:"group"`
	Text  string `json:"text"`
}

// DNSSummary is safe DNS at a glance: who answers, whether it is
// encrypted, and today's numbers.
type DNSSummary struct {
	Provider  string `json:"provider"`  // name shown, e.g. Cloudflare
	Encrypted bool   `json:"encrypted"` // queries leave the computer encrypted
	Fallback  bool   `json:"fallback"`  // encrypted resolvers unreachable: the network's DNS answers for now
	Healthy   bool   `json:"healthy"`   // the provider answers
	SelfCheck string `json:"selfCheck"` // ok, failed, pending: queries really pass through Trafend
	Queries   int    `json:"queries"`   // lookups answered today
	Blocked   int    `json:"blocked"`   // of them, blocked (ads, malware, …)
}

// HourStat is one hour of statistics.
type HourStat struct {
	Hour     time.Time `json:"hour"`
	Conns    int       `json:"conns"`
	Blocked  int       `json:"blocked"`
	BytesIn  int64     `json:"bytesIn"`
	BytesOut int64     `json:"bytesOut"`
}

// DomainStat is how often an app reached one domain.
type DomainStat struct {
	Domain  string    `json:"domain"`
	Count   int       `json:"count"`
	Blocked int       `json:"blocked"`
	Last    time.Time `json:"last"`
}

// AppDetail is the app page.
type AppDetail struct {
	AppStats
	WeekBytes int64        `json:"weekBytes"`
	Domains   []DomainStat `json:"domains"`
	Recent    []Connection `json:"recent"`
	Hourly    []HourStat   `json:"hourly"`
}

// LogQuery filters the log (design §4.9).
type LogQuery struct {
	Filter string `json:"filter,omitempty"` // "", "all", "blocked", "allowed"
	AppID  string `json:"appId,omitempty"`
	Domain string `json:"domain,omitempty"`
	Reason string `json:"reason,omitempty"` // list category or decider ID
	Range  string `json:"range,omitempty"`  // "today" (default) or "7d"
	Hour   *int   `json:"hour,omitempty"`   // hour of today, 0–23
	Search string `json:"search,omitempty"`
	Oldest bool   `json:"oldest,omitempty"` // oldest first
	// Notable: only connections the behaviour analysis flagged.
	Notable bool   `json:"notable,omitempty"`
	Session string `json:"session,omitempty"` // one agent session
	// AgentDir: what agents did in this folder (a project)
	AgentDir string `json:"agentDir,omitempty"`
	Cursor   string `json:"cursor,omitempty"`
	Limit    int    `json:"limit,omitempty"` // default 50
}

// LogPage is one page of the log.
type LogPage struct {
	Items []Connection `json:"items"`
	Next  string       `json:"next,omitempty"`
	Total int          `json:"total"`
	Stats *LogStats    `json:"stats,omitempty"` // first page only: what the filter matches, summed up
}

// LogStats sums up the records a log query matches.
type LogStats struct {
	Blocked int `json:"blocked"`
	Allowed int `json:"allowed"`
	// BlockedSites: distinct domains (or IPs without one) among the blocked
	BlockedSites int        `json:"blockedSites"`
	Bytes        int64      `json:"bytes"`
	Apps         int        `json:"apps"`    // distinct apps
	Reasons      []LogCount `json:"reasons"` // why blocked, most first
	TopApps      []LogCount `json:"topApps"` // most blocked apps (all records when none blocked)
	TopSites     []LogCount `json:"topSites"`
	Notable      int        `json:"notable,omitempty"` // flagged by the behaviour analysis
}

// LogCount is a key with a count.
type LogCount struct {
	Key   string `json:"key"`
	Name  string `json:"name,omitempty"`
	Count int    `json:"count"`
}

// Option is a choice of an enum setting.
type Option struct {
	Value any    `json:"value"`
	Label string `json:"label"`
	Help  string `json:"help,omitempty"` // what choosing it means, in plain words
}

// Setting describes one setting and its current value (design §4.2).
type Setting struct {
	Key      string   `json:"key"`
	Type     string   `json:"type"` // bool, int, string, enum
	Category string   `json:"category"`
	Advanced bool     `json:"advanced,omitempty"`
	PerApp   bool     `json:"perApp,omitempty"`
	Feature  string   `json:"feature,omitempty"`
	Label    string   `json:"label"`
	Help     string   `json:"help,omitempty"`
	Options  []Option `json:"options,omitempty"`
	Min      int      `json:"min,omitempty"` // int settings: allowed range
	Max      int      `json:"max,omitempty"`
	Unit     string   `json:"unit,omitempty"`
	Default  any      `json:"default"`
	Value    any      `json:"value"`
	Changed  bool     `json:"changed"` // differs from the preset
}

// HistoryUsage is the disk use of the history.
type HistoryUsage struct {
	Bytes         int64     `json:"bytes"`
	Rows          int64     `json:"rows"`
	Oldest        time.Time `json:"oldest,omitzero"`
	RetentionDays int       `json:"retentionDays"`
}

// LiveStats is the real-time rate (stats.live topic).
type LiveStats struct {
	Time     time.Time `json:"time"`
	BytesIn  int64     `json:"bytesIn"` // in the last second
	BytesOut int64     `json:"bytesOut"`
	Active   int       `json:"active"`
}

// Frame is one message of the local API. Requests carry ID+Method+Params,
// responses ID+Result|Error, pushed events Topic+Event+Data.
type Frame struct {
	ID     int64           `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
	Topic  string          `json:"topic,omitempty"`
	Event  string          `json:"event,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

// Error is an API error.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// API methods.
const (
	MStatus        = "status.get"
	MPause         = "protect.pause"  // {minutes, full}: 0 = until resumed; full stops interception entirely (game mode)
	MResume        = "protect.resume" //
	MSettings      = "settings.list"
	MSettingSet    = "settings.set"    // SetSetting
	MSettingReset  = "settings.reset"  // {key, appId?}
	MPreset        = "settings.preset" // {preset}
	MApps          = "apps.list"
	MAppDetail     = "apps.detail"    // {id}
	MAppSetState   = "apps.setState"  // {id, state}
	MAppForget     = "apps.forget"    // {id}
	MAppBlockSite  = "apps.blockSite" // {id, domain, block} → App
	MPrompts       = "prompts.list"
	MPromptAnswer  = "prompts.answer" // {id, decision}
	MTrustList     = "trust.list"     // → signers whose new programs are allowed without asking
	MTrustSet      = "trust.set"      // {signer, trust} → the list
	MSummary       = "summary.today"
	MPrivacyGet    = "privacy.get"     // the last report
	MPrivacyScan   = "privacy.scan"    // check again; the report comes on TPrivacy
	MPrivacyAck    = "privacy.ack"     // {id, ok}: the user says a finding is fine (or takes that back)
	MRiskGet       = "risk.get"        // → RiskReport
	MRiskAck       = "risk.ack"        // {id, ok} → RiskReport
	MAppBehavior   = "apps.behavior"   // {appId} → AppBehavior
	MAgentSessions = "agents.sessions" // {range: today|7d} → []AgentSession, newest first
	MFlow          = "flow.get"        // {live}: FlowMap
	MHourly        = "stats.hourly"    // {from, to, appId?}
	MLog           = "log.query"       // LogQuery
	MLogClear      = "log.clear"
	MHistoryUsage  = "history.usage"
	MListsUpdate   = "lists.update"
	MListsInfo     = "lists.info"
	MDNSFlush      = "dns.flush"
	MSelfCheck     = "selfcheck.run"
	MDiagnostics   = "diag.export"
	MSimScenarios  = "dev.scenarios" // → []SimScenario; empty unless simulating
	MLearnStop     = "learn.stop"    // end the first-run learning period now → Status
	MLearnSet      = "learn.set"     // {minutes}: learn for this long from now (0 ends it) → Status
	MSimulate      = "dev.simulate"  // {key} → domain
	MLang          = "ui.lang"       // {lang}: the language the UI shows; the core's texts follow it
	MSubscribe     = "subscribe"     // {topic}
	MUnsubscribe   = "unsubscribe"   // {topic}
	MAllowDomain   = "rules.allowDomain"
	MAllowedDomain = "rules.allowed"
)

// Topics for subscriptions.
const (
	TStatus    = "status"
	TSettings  = "settings"
	TApps      = "apps" // also "apps/<id>"
	TFlowsLive = "flows.live"
	TPrompts   = "prompts"
	TStatsLive = "stats.live"
	TPrivacy   = "privacy" // a privacy check finished
	TRisk      = "risk"    // the behaviour analysis has a new report
	TLog       = "log"     // new log records (batched)
	// TSelfCheck: the core asks the app to look up a name (event "probe",
	// data the name), where the core cannot (macOS: its own lookups skip
	// the DNS proxy). Answering is the app's part of the self-check.
	TSelfCheck = "selfcheck"
)

// SetSetting is the params of settings.set.
type SetSetting struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
	AppID string `json:"appId,omitempty"`
}

// ListInfo describes a loaded filter list.
type ListInfo struct {
	Category string    `json:"category"`
	Source   string    `json:"source"`
	Domains  int       `json:"domains"`
	Updated  time.Time `json:"updated,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// SimScenario is a dev-mode "模拟联网" entry.
type SimScenario struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// ---- exposure ----

// Exposure check (安全体检 → 对外开放): what this computer lets other
// devices reach, and whether the router forwards any of it to the
// internet. Read only: it never changes the router or the system.
const (
	MExposureGet  = "exposure.get"  // → ExposureReport (the router as last read; read again when stale)
	MExposureScan = "exposure.scan" // read the router again → ExposureReport; the result comes on TExposure
	MExposureAck  = "exposure.ack"  // {id, ok}: the user says a finding is fine (or takes that back) → ExposureReport
	TExposure     = "exposure"      // the router was read (event "done")
)

// ExposureReport is the exposure check's result.
type ExposureReport struct {
	At       time.Time         `json:"at"` // when the ports were read
	Ports    []OpenPort        `json:"ports,omitempty"`
	Router   RouterInfo        `json:"router"`
	Findings []ExposureFinding `json:"findings,omitempty"`
	// Supported: this platform lists open ports (false: the list is
	// unknown, not empty).
	Supported bool `json:"supported,omitempty"`
}

// OpenPort is one app waiting for connections on one port.
type OpenPort struct {
	AppID    string `json:"appId"`
	AppName  string `json:"appName"`
	Path     string `json:"path,omitempty"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // tcp, udp
	// Addr is the one address it is bound to; "" for all of this
	// computer's addresses.
	Addr    string `json:"addr,omitempty"`
	Service string `json:"service,omitempty"` // 远程桌面, 文件共享（SMB）…
	// Blocked: Trafend stops connections coming in to it (阻止入站连接,
	// or the app is denied).
	Blocked bool `json:"blocked,omitempty"`
	System  bool `json:"system,omitempty"`
	// Quiet: a system component announcing or finding devices (mDNS,
	// SSDP, LLMNR, NetBIOS): always there, listed last.
	Quiet bool `json:"quiet,omitempty"`
	// Forwarded: the router forwards a port from the internet to it.
	Forwarded bool `json:"forwarded,omitempty"`
}

// RouterInfo is what the router (an Internet Gateway Device, over UPnP)
// says about forwarding ports from the internet.
type RouterInfo struct {
	At      time.Time `json:"at,omitzero"` // last read; zero: not yet
	Running bool      `json:"running,omitempty"`
	// State: "upnp" (it answered), "noupnp" (no router answered over
	// UPnP), "offline" (this computer is on no local network), "error"
	// (it answered but could not be read), "" (not read).
	State      string        `json:"state,omitempty"`
	Name       string        `json:"name,omitempty"` // its model, as it says
	ExternalIP string        `json:"externalIp,omitempty"`
	Mappings   []PortMapping `json:"mappings,omitempty"` // to this computer
	Others     int           `json:"others,omitempty"`   // mappings to other devices
	Error      string        `json:"error,omitempty"`
}

// PortMapping is a port the router forwards from the internet to this
// computer.
type PortMapping struct {
	Protocol     string `json:"protocol"` // tcp, udp
	ExternalPort int    `json:"externalPort"`
	InternalPort int    `json:"internalPort"`
	Client       string `json:"client"`               // this computer's address it goes to
	RemoteHost   string `json:"remoteHost,omitempty"` // only from this address ("" from anywhere)
	Description  string `json:"description,omitempty"`
	Enabled      bool   `json:"enabled"`
	Lease        int    `json:"lease,omitempty"` // seconds left; 0 for good
	AppID        string `json:"appId,omitempty"` // who listens on the port now
	AppName      string `json:"appName,omitempty"`
	Service      string `json:"service,omitempty"`
}

// ExposureFinding is something about the exposure worth telling.
type ExposureFinding struct {
	ID      string `json:"id"`
	Level   string `json:"level"` // notice: worth a look; info: for reference
	Title   string `json:"title"`
	Detail  string `json:"detail,omitempty"`
	Advice  string `json:"advice,omitempty"`
	AppID   string `json:"appId,omitempty"`
	AppName string `json:"appName,omitempty"`
	Port    int    `json:"port,omitempty"`
	Acked   bool   `json:"acked,omitempty"`
}

// ---- netenv (网络环境与局域网设备) ----

// What the user calls a network.
const (
	NetHome   = "home"   // 家庭
	NetWork   = "work"   // 公司
	NetPublic = "public" // 公共
)

// Network environment methods and topic.
const (
	MNetEnv        = "netenv.get"     // → NetEnv
	MNetEnvSetType = "netenv.setType" // {id, type: home|work|public|""} → NetEnv
	TNetEnv        = "netenv"         // the current network or its devices changed (event "update", data NetEnv)
)

// NetEnv is the network this computer is on now and the devices seen on it.
type NetEnv struct {
	Network   *NetProfile `json:"network,omitempty"` // nil: offline, or not read yet
	Devices   []LANDevice `json:"devices,omitempty"` // the router first, then by address
	Tightened bool        `json:"tightened"`         // public network: connections coming in are blocked
	Learning  bool        `json:"learning"`          // the network's usual devices are still being learnt
	// Proxy is the system proxy in use ("127.0.0.1:7890 · Clash Verge"),
	// "" none; Hosts how many names the hosts file sets.
	Proxy string `json:"proxy,omitempty"`
	Hosts int    `json:"hosts,omitempty"`
}

// NetProfile is one network, remembered by its router's hardware address
// and its Wi-Fi name.
type NetProfile struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"` // the Wi-Fi name, else Windows' name for it
	SSID       string    `json:"ssid,omitempty"`
	Wireless   bool      `json:"wireless,omitempty"`
	Interface  string    `json:"interface,omitempty"`
	Local      string    `json:"local,omitempty"` // this computer's address/prefix
	Gateway    string    `json:"gateway"`
	GatewayMAC string    `json:"gatewayMac"`
	DNS        []string  `json:"dns,omitempty"`
	Category   string    `json:"category,omitempty"` // Windows: public, private, domain
	Type       string    `json:"type"`               // home, work, public
	TypeSet    bool      `json:"typeSet,omitempty"`  // chosen by the user (else from Windows)
	First      time.Time `json:"first,omitzero"`
}

// LANDevice is a device seen on the local network (from the neighbour
// table: nothing is scanned).
type LANDevice struct {
	IP      string    `json:"ip"`
	MAC     string    `json:"mac"`
	Random  bool      `json:"random,omitempty"`  // a made-up address (a phone's privacy feature)
	Gateway bool      `json:"gateway,omitempty"` // the router
	Online  bool      `json:"online,omitempty"`  // reachable just now
	New     bool      `json:"new,omitempty"`     // joined in the last day, after the usual set was learnt
	First   time.Time `json:"first,omitzero"`
	Last    time.Time `json:"last,omitzero"`
}

// ---- privacy: camera and microphone, telemetry, leftovers ----

const (
	MCapAccess    = "capaccess.get" // → CapReport
	MTelemetryGet = "telemetry.get" // → TelemetryReport
	MTelemetrySet = "telemetry.set" // {vendors: [id], on} → TelemetryReport; vendors empty: every detected one
	ListTelemetry = "telemetry"     // Reason.List of a blocked telemetry address
)

// CapReport is which apps used the camera, microphone and location in the
// last 7 days, from Windows' own record (摄像头与麦克风).
type CapReport struct {
	At        time.Time `json:"at,omitzero"`
	Supported bool      `json:"supported"` // the system keeps such a record (Windows)
	Apps      []CapApp  `json:"apps"`
}

// CapApp is one app with the capabilities it used, in use now first.
type CapApp struct {
	Name     string    `json:"name"`
	Path     string    `json:"path,omitempty"`
	Package  string    `json:"package,omitempty"` // Store apps
	AppID    string    `json:"appId,omitempty"`   // when Trafend knows it
	Uses     []CapUse  `json:"uses"`
	Last     time.Time `json:"last"`
	Unsigned bool      `json:"unsigned,omitempty"` // a desktop program without a signature
}

// CapUse is one capability's last use: "webcam", "microphone", "location".
type CapUse struct {
	Cap    string    `json:"cap"`
	Start  time.Time `json:"start"`
	Stop   time.Time `json:"stop,omitzero"`
	Active bool      `json:"active,omitempty"` // in use now
}

// TelemetryReport is the telemetry seen on this computer over 7 days and
// what is blocked (遥测).
type TelemetryReport struct {
	At           time.Time         `json:"at,omitzero"`
	Vendors      []TelemetryVendor `json:"vendors"`
	Apps         []TelemetryApp    `json:"apps"`
	Guesses      []TelemetryGuess  `json:"guesses,omitempty"`
	Conns        int               `json:"conns"`        // contacts let through, 7 days
	BlockedToday int               `json:"blockedToday"` // stopped today, all vendors
}

// TelemetryVendor is one vendor's switch.
type TelemetryVendor struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Note         string `json:"note,omitempty"`
	Domains      int    `json:"domains"`
	On           bool   `json:"on"`
	Detected     bool   `json:"detected,omitempty"` // seen on this computer
	BlockedToday int    `json:"blockedToday,omitempty"`
}

// TelemetryApp is an app seen sending one vendor's telemetry.
type TelemetryApp struct {
	AppID        string    `json:"appId"`
	AppName      string    `json:"appName"`
	Path         string    `json:"path,omitempty"`
	Vendor       string    `json:"vendor"`
	VendorName   string    `json:"vendorName"`
	Domains      []string  `json:"domains"`
	Conns        int       `json:"conns"` // let through, 7 days
	Out          int64     `json:"out"`
	Last         time.Time `json:"last,omitzero"`
	Blocked      bool      `json:"blocked,omitempty"` // the vendor's switch is on
	BlockedToday int       `json:"blockedToday,omitempty"`
}

// TelemetryGuess is a host whose name suggests telemetry, not on the list:
// only mentioned, never blocked.
type TelemetryGuess struct {
	AppID   string `json:"appId"`
	AppName string `json:"appName"`
	Host    string `json:"host"`
	Conns   int    `json:"conns"`
	Out     int64  `json:"out"`
}

// ---- metered networks and schedules (计费网络省流, 定时规则) ----

// Deciders of the user's own time and network rules.
const (
	DeciderMetered  = "metered"  // paused while the network is metered
	DeciderSchedule = "schedule" // the app's schedule forbids it now
)

// MeteredState is whether the network is paid by the amount used now, and
// which apps stop on such a network.
type MeteredState struct {
	Metered bool   `json:"metered"`
	Why     string `json:"why,omitempty"`  // windows (the system says so), hotspot (a phone's), mobile (mobile data)
	Text    string `json:"text,omitempty"` // in words: 手机热点
	// Pausing: the setting is on and the network is metered: the apps
	// marked Paused cannot connect now.
	Pausing bool         `json:"pausing"`
	Apps    []MeteredApp `json:"apps"` // suggested or chosen, paused first
}

// MeteredApp is an app that stops, or may stop, on a metered network.
type MeteredApp struct {
	AppID     string `json:"appId"`
	Name      string `json:"name"`
	Paused    bool   `json:"paused"`              // stops on a metered network
	Suggested bool   `json:"suggested,omitempty"` // recognised as cloud sync, a game store or an updater
	Bytes     int64  `json:"bytes,omitempty"`     // used on this metered network in the last 30 minutes
}

// MeteredUsage: an app used a lot of a metered network (TMetered, event
// "heavy").
type MeteredUsage struct {
	AppID   string `json:"appId"`
	AppName string `json:"appName"`
	Bytes   int64  `json:"bytes"`
	Minutes int    `json:"minutes"` // within this many minutes
}

// ScheduleRule is a period of the week for one app.
type ScheduleRule struct {
	Days []int  `json:"days,omitempty"` // weekdays, 0 Sunday … 6 Saturday; none: every day
	From string `json:"from"`           // "22:00", local wall-clock time
	To   string `json:"to"`             // "07:00"; earlier than From: past midnight; equal: all day
	// Allow: the app may connect only in this period; otherwise it may
	// not connect in it.
	Allow bool `json:"allow,omitempty"`
}

// AppSchedule is an app's schedule and what it means now.
type AppSchedule struct {
	AppID   string         `json:"appId"`
	AppName string         `json:"appName"`
	Rules   []ScheduleRule `json:"rules"`
	Texts   []string       `json:"texts"`            // each rule in words: 工作日 09:00–18:00 禁止联网
	Blocked bool           `json:"blocked"`          // forbidden right now
	Reason  string         `json:"reason,omitempty"` // why, when blocked
}

// API methods and topic.
const (
	MMeteredGet    = "metered.get"    // → MeteredState
	MMeteredSetApp = "metered.setApp" // {appId, pause} → MeteredState
	MSchedules     = "schedule.list"  // → []AppSchedule
	MScheduleSet   = "schedule.set"   // {appId, rules}: no rules removes the schedule → []AppSchedule
	// TMetered: event "changed" with MeteredState when the network or the
	// list changes, "heavy" with MeteredUsage.
	TMetered = "metered"
)

// ---- diagnose ----

// Network diagnosis (网络诊断): why something does not connect, or the
// network is slow.
const (
	MDiagnose = "diagnose.run" // {id, query} → DiagnoseReport; partial reports come on TDiagnose
	TDiagnose = "diagnose"     // event "progress": a DiagnoseReport with the steps done so far
)

// Diagnosis states, of a step, an item and the whole report.
const (
	DiagOK      = "ok"
	DiagWarn    = "warn"
	DiagFail    = "fail"
	DiagRunning = "running"
)

// DiagnoseReport is one run of the network diagnosis.
type DiagnoseReport struct {
	ID      string         `json:"id"`
	Query   string         `json:"query,omitempty"` // the app or site asked about
	Started time.Time      `json:"started"`
	Done    bool           `json:"done"`
	State   string         `json:"state"`  // Diag…: the worst step
	Title   string         `json:"title"`  // the verdict: 网络正常 / DNS 解析出了问题
	Detail  string         `json:"detail"` // one line on what to do
	Steps   []DiagnoseStep `json:"steps"`
}

// DiagnoseStep is one line of the checklist.
type DiagnoseStep struct {
	Key     string           `json:"key"` // network, dns, internet, trafend, bandwidth
	Title   string           `json:"title"`
	State   string           `json:"state"`
	Line    string           `json:"line"`
	Items   []DiagnoseItem   `json:"items,omitempty"`
	Actions []DiagnoseAction `json:"actions,omitempty"`
}

// DiagnoseItem is a detail of a step: one site probed, one app blocked.
type DiagnoseItem struct {
	State  string          `json:"state"`
	Text   string          `json:"text"`
	Detail string          `json:"detail,omitempty"`
	Action *DiagnoseAction `json:"action,omitempty"`
	// AppID: the app the item is about, to diagnose it on its own (查看原因)
	AppID string `json:"appId,omitempty"`
}

// DiagnoseAction is something the user can do about a step or an item.
type DiagnoseAction struct {
	Kind     string `json:"kind"` // allowSite, allowApp, answer, openApp, resume, settings, open
	Label    string `json:"label"`
	AppID    string `json:"appId,omitempty"`
	Domain   string `json:"domain,omitempty"`
	PromptID string `json:"promptId,omitempty"`
	URL      string `json:"url,omitempty"`
}
