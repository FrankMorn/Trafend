// Package platform defines the interception layer the core talks to
// (design §5.1): it reports connections and DNS queries, the core answers
// with verdicts. Platforms implement Interceptor; Simulator is a fake one
// for development and tests.
package platform

import (
	"context"
	"net/netip"
)

// Process is the process behind a connection.
type Process struct {
	PID       int    `json:"pid"`
	StartTime int64  `json:"startTime"` // tells reused PIDs apart
	Path      string `json:"path"`
	SigningID string `json:"signingId,omitempty"` // macOS code signing identifier (bundle ID)
	TeamID    string `json:"teamId,omitempty"`
	Platform  bool   `json:"platform,omitempty"` // Apple platform binary / Windows system file
	// Name and Vendor, when the platform knows better than the path
	// (Windows version resources: FileDescription, CompanyName).
	Name   string `json:"name,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	// Responsible is the app a helper works for (WebKit's networking
	// process → Safari), when the platform knows it.
	Responsible *Process `json:"responsible,omitempty"`
	// Agent is the AI coding agent this process is, or was started by
	// (claude → bash → npm → node), when the platform can tell.
	Agent *AgentRef `json:"agent,omitempty"`
	// Launcher is the program that started this one, past shells
	// (git.exe for git-lfs.exe), when the platform can tell. Only its own
	// fields are set.
	Launcher *Process `json:"launcher,omitempty"`
	// Cmdline (secrets hidden, shortened) and Dir, the working folder, of
	// a program outside an app bundle, and StartedBy, the program that
	// started it past shells ("launchd" for a launchd job), when the
	// platform can tell. For people: what a script is and who ran it.
	Cmdline   string `json:"cmdline,omitempty"`
	Dir       string `json:"dir,omitempty"`
	StartedBy string `json:"startedBy,omitempty"`
}

// AgentRef names one run of an AI coding agent: which agent, and its
// process (a session).
type AgentRef struct {
	Kind      string `json:"kind"` // known.Agents key: claude, codex…
	PID       int    `json:"pid"`
	StartTime int64  `json:"startTime"`
	Dir       string `json:"dir,omitempty"` // its working folder: the project
	Via       string `json:"via,omitempty"` // the program that started it, past shells: WindowsTerminal, Code…
}

// Flow is a new connection.
type Flow struct {
	ID         uint64         `json:"id"`
	Inbound    bool           `json:"inbound"`
	Protocol   string         `json:"protocol"` // tcp, udp
	Local      netip.AddrPort `json:"local"`
	Remote     netip.AddrPort `json:"remote"`
	RemoteHost string         `json:"remoteHost,omitempty"` // when the platform knows the hostname
	Proc       *Process       `json:"proc,omitempty"`
	Self       bool           `json:"self,omitempty"` // Trafend's own connection
}

// Decision is the verdict handed to the platform.
type Decision int

const (
	Allow Decision = iota
	Drop
	Pause // hold the flow until Resume
)

func (d Decision) String() string {
	switch d {
	case Allow:
		return "allow"
	case Drop:
		return "drop"
	case Pause:
		return "pause"
	}
	return "?"
}

// Capabilities says what the platform can do; the core degrades by them
// instead of branching on the platform.
type Capabilities struct {
	Name         string `json:"name"`
	CanPause     bool   `json:"canPause"`
	CanRetroDrop bool   `json:"canRetroDrop"` // cut an already allowed flow
	PeriodicStat bool   `json:"periodicStat"` // byte counts arrive while the flow lives
	DNS          bool   `json:"dns"`          // DNS queries arrive via DNSQuery
}

// Handler is the core side, called by the platform.
type Handler interface {
	// NewFlow must answer quickly; the platform allows the flow if it
	// takes too long.
	NewFlow(f Flow) Decision
	// FlowStats reports cumulative bytes.
	FlowStats(id uint64, in, out int64)
	FlowClosed(id uint64)
	// DNSQuery answers a raw DNS query; nil means no answer (drop).
	DNSQuery(raw []byte, proc *Process) []byte
}

// Prejudger is a Handler that can say, as a program starts, that all its
// connections would be stopped: the app is denied, or undecided and would
// be asked about. A platform that cannot hold connections then stops them
// before the first leaves, and reports the first one stopped (NewFlow).
type Prejudger interface {
	Prejudge(p *Process) bool
}

// InboundGuard is a Handler that says whether connections coming in to a
// program that listens are stopped (the user blocks inbound). A platform
// that cannot hold connections stops them before they are made.
type InboundGuard interface {
	BlockInbound(p *Process) bool
}

// InboundObserver is a Handler that is told of every connection coming
// in that a firewall stopped, the system's own firewall's too: scans and
// password guessing show there. A platform that does so says so
// (DropReporter); others leave the core to count what it stops itself.
type InboundObserver interface {
	InboundDropped(remote, local netip.AddrPort, protocol string)
}

// DropReporter is an Interceptor that tells InboundObservers of the
// connections coming in that it, or another firewall, stopped.
type DropReporter interface {
	ReportsInboundDrops() bool
}

// Listening is a program waiting for connections from other devices.
type Listening struct {
	Proc     *Process
	Local    netip.AddrPort
	Protocol string
}

// ListenerLister is an Interceptor that lists the programs waiting for
// connections from other devices (not on loopback only).
type ListenerLister interface {
	Listening() []Listening
}

// AppReleaser is an Interceptor that stops apps ahead (see Prejudger):
// the core says when the app at path may connect again.
type AppReleaser interface {
	ReleaseApp(path string)
}

// TLSObserver is a Handler that also wants what a flow's TLS handshake
// says in the clear (platforms that see the packets call it once per flow).
type TLSObserver interface {
	FlowTLS(id uint64, sni, ja4 string)
}

// Interceptor is the platform side.
type Interceptor interface {
	Capabilities() Capabilities
	Start(ctx context.Context, h Handler) error
	Stop() error
	// Resume finishes a paused flow.
	Resume(id uint64, d Decision)
	// Update changes the verdict of a live flow (CanRetroDrop).
	Update(id uint64, d Decision)
}

// None is an interceptor that intercepts nothing: the core then works as a
// DNS filter only (development mode without a simulator).
type None struct{}

func (None) Capabilities() Capabilities           { return Capabilities{Name: "none"} }
func (None) Start(context.Context, Handler) error { return nil }
func (None) Stop() error                          { return nil }
func (None) Resume(uint64, Decision)              {}
func (None) Update(uint64, Decision)              {}

// Restartable is an Interceptor that can be stopped and started again
// (game mode switches interception off entirely and back on).
type Restartable interface {
	Restartable()
}

// Watched is an Interceptor with a watchdog: it switches interception off
// when the core stops answering, and says so.
type Watched interface {
	Problem() string
	SetOnFailOpen(func())
}
