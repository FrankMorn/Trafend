package known

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"trafend.local/core/internal/catalog"
)

// AI coding agents: which processes are one, and where an agent's
// connections usually go. A session is one run of an agent with
// everything it starts (claude → bash → npm → node).

// The catalog of agents lives in agents.json (package catalog): which
// programs are agents and where their connections go. It changes as
// agents do, so it is data: the copy built in, or a newer signed one
// (Load).

// Catalog is agents.json.
type Catalog struct {
	Version int              `json:"version"`
	Updated string           `json:"updated"`
	Agents  map[string]Agent `json:"agents"`
	// ModelAPIs are model API hosts, official and relays, mainland China
	// included. Matched as domain suffixes.
	ModelAPIs []string `json:"modelAPIs"`
	// CodeHosts are where code lives (and its APIs).
	CodeHosts []string `json:"codeHosts"`
	// Configs are where agents keep the model endpoint a user set (by hand
	// or through cc-switch), under the home folder.
	Configs []string `json:"configs"`
}

// Agent is an AI coding agent Trafend recognizes.
type Agent struct {
	Name string `json:"name"` // display name
	// Exes are executable names without .exe (lower case).
	Exes []string `json:"exes,omitempty"`
	// Packages are npm packages the agent runs from under node or bun:
	// matched against the command line.
	Packages []string `json:"packages,omitempty"`
	// Own are the agent's own services (sign-in, updates), matched as
	// domain suffixes.
	Own []string `json:"own,omitempty"`
	// Models are the vendor's own model API hosts (exact): any other model
	// API is a third party, a relay.
	Models []string `json:"models,omitempty"`
	// Reports are where the agent reports usage and errors: the user may
	// stop these without breaking the agent.
	Reports []Report `json:"reports,omitempty"`
}

// Report is one place an agent reports to.
type Report struct {
	Host     string `json:"host"`               // matched as a domain suffix
	What     string `json:"what,omitempty"`     // what goes there: 使用统计、错误日志、功能开关
	Note     string `json:"note,omitempty"`     // what stopping it costs, beyond the reports
	Off      string `json:"off,omitempty"`      // how to turn it off in the agent itself
	Evidence string `json:"evidence,omitempty"` // source or doc that shows it
}

var cur atomic.Pointer[Catalog]

func init() {
	if err := Load(catalog.Builtin().Files["agents.json"]); err != nil {
		panic("known: agents.json: " + err.Error())
	}
}

// Load checks a catalog and, when it is sound, puts it in use.
func Load(data []byte) error {
	var c Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	if len(c.Agents) == 0 || len(c.ModelAPIs) == 0 {
		return errors.New("no agents or model APIs")
	}
	host := func(h string) bool {
		return h != "" && h == strings.ToLower(h) && !strings.ContainsAny(h, ":/ *")
	}
	for k, a := range c.Agents {
		if k == "" || a.Name == "" || len(a.Exes)+len(a.Packages) == 0 {
			return fmt.Errorf("agent %q: no name, or nothing to know it by", k)
		}
		for _, hs := range [][]string{a.Own, a.Models} {
			for _, h := range hs {
				if !host(h) {
					return fmt.Errorf("agent %q: bad host %q", k, h)
				}
			}
		}
		for _, r := range a.Reports {
			if !host(r.Host) {
				return fmt.Errorf("agent %q: bad report host %q", k, r.Host)
			}
		}
	}
	for _, h := range append(slices.Clone(c.ModelAPIs), c.CodeHosts...) {
		if !host(h) {
			return fmt.Errorf("bad host %q", h)
		}
	}
	cur.Store(&c)
	return nil
}

// Current is the catalog in use.
func Current() *Catalog { return cur.Load() }

// AgentInfo is what the catalog says of one agent (zero when unknown).
func AgentInfo(kind string) Agent { return cur.Load().Agents[kind] }

// AgentName is an agent's display name, its kind when unknown.
func AgentName(kind string) string {
	if n := AgentInfo(kind).Name; n != "" {
		return n
	}
	return kind
}

// runtimes run an agent shipped as a script: the command line tells which.
var runtimes = map[string]bool{"node": true, "bun": true, "deno": true, "python": true, "python3": true, "pythonw": true, "uv": true}

// AgentOf tells whether a process is an AI coding agent, from its
// executable and, for script runtimes, its command line. Only programs
// in installed locations count: a lookalike in Downloads does not.
func AgentOf(path, cmdline string) (kind string, ok bool) {
	if path == "" || !Trusted(path) {
		return "", false
	}
	base := exeName(path)
	if runtimes[base] || pythonExe.MatchString(base) {
		cl := strings.ToLower(strings.ReplaceAll(cmdline, "\\", "/"))
		for k, a := range cur.Load().Agents {
			for _, p := range a.Packages {
				if strings.Contains(cl, "/"+p+"/") || strings.Contains(cl, "/"+p+"@") {
					return k, true
				}
			}
		}
		if strings.Contains(cl, "aider") && strings.Contains(cl, "python") {
			return "aider", true
		}
		return "", false
	}
	for k, a := range cur.Load().Agents {
		for _, e := range a.Exes {
			if base == e {
				return k, true
			}
		}
	}
	return "", false
}

// WantsCmdline reports executables whose command line tells which agent
// they run (script runtimes): reading it costs a little, so only those.
func WantsCmdline(path string) bool {
	base := exeName(path)
	return runtimes[base] || pythonExe.MatchString(base)
}

// exeName is an executable's name in lower case without .exe. A program
// that updates itself in place renames the running file first
// (claude.exe.old.1796862001606.34360): that is still claude.
//
// On macOS Claude Code runs as ~/.local/share/claude/versions/2.1.337:
// a file named after its version in a versions folder is the program the
// folder above is named after.
func exeName(path string) string {
	slashed := strings.ReplaceAll(path, "\\", "/")
	base := strings.ToLower(filepath.Base(slashed))
	if versionName.MatchString(base) {
		if dir := filepath.Dir(slashed); strings.EqualFold(filepath.Base(dir), "versions") {
			return strings.ToLower(filepath.Base(filepath.Dir(dir)))
		}
	}
	if i := strings.Index(base, ".exe."); i > 0 {
		base = base[:i]
	}
	return strings.TrimSuffix(base, ".exe")
}

var versionName = regexp.MustCompile(`^v?\d+(\.\d+)+$`)

// Where an agent session's connection went.
const (
	PlaceModel    = "model"    // 模型接口
	PlaceRegistry = "registry" // 软件源
	PlaceCode     = "code"     // 代码托管
	PlaceOwn      = "own"      // the agent's own services
	PlaceReport   = "report"   // the agent's usage and error reports
	PlaceOther    = "other"    // 其他: worth a look
)

func suffix(d string, list []string) bool {
	for _, r := range list {
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	return false
}

// PlaceOf sorts where an agent session's connection went.
func PlaceOf(kind, domain string) string {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	switch {
	case d == "":
		return PlaceOther
	case suffix(d, reportHosts(kind)):
		return PlaceReport
	case slices.Contains(AgentInfo(kind).Models, d), suffix(d, cur.Load().ModelAPIs):
		return PlaceModel
	case suffix(d, AgentInfo(kind).Own):
		return PlaceOwn
	case suffix(d, cur.Load().CodeHosts):
		return PlaceCode
	case Registry(d):
		return PlaceRegistry
	}
	return PlaceOther
}

// ReportNote is what stopping a report host costs, "" when nothing more
// than the reports.
func ReportNote(kind, domain string) string {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	for _, r := range AgentInfo(kind).Reports {
		if suffix(d, []string{r.Host}) {
			return r.Note
		}
	}
	return ""
}

func reportHosts(kind string) []string {
	var hs []string
	for _, r := range AgentInfo(kind).Reports {
		hs = append(hs, r.Host)
	}
	return hs
}

// Vendor tells a model API host apart: "official" is the agent vendor's
// own, "third" anyone else's (a relay, another provider), "" when the
// agent's own hosts are not known.
func Vendor(kind, domain string) string {
	ms := AgentInfo(kind).Models
	if len(ms) == 0 {
		return ""
	}
	if slices.Contains(ms, strings.TrimSuffix(strings.ToLower(domain), ".")) {
		return "official"
	}
	return "third"
}

var baseURL = regexp.MustCompile(`(?i)(?:base_?url|baseURL|api_?base|endpoint)["']?\s*[:=]\s*["']?(https?://[^"'\s,}/]+)`)

// ConfiguredModelHosts reads the model endpoints set in the agents'
// configs under a home folder.
func ConfiguredModelHosts(home string) []string {
	var hosts []string
	for _, f := range cur.Load().Configs {
		b, err := os.ReadFile(filepath.Join(home, f))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		for _, m := range baseURL.FindAllSubmatch(b, -1) {
			u, err := url.Parse(string(m[1]))
			if err != nil || u.Hostname() == "" {
				continue
			}
			h := strings.ToLower(u.Hostname())
			if h != "localhost" && h != "127.0.0.1" && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
}

// PlaceIn is PlaceOf with the user's own model endpoints.
func PlaceIn(kind, domain string, model func(string) bool) string {
	p := PlaceOf(kind, domain)
	if p == PlaceOther && model != nil && model(strings.TrimSuffix(strings.ToLower(domain), ".")) {
		return PlaceModel
	}
	return p
}
