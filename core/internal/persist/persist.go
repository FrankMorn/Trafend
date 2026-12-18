// Package persist watches what starts by itself: registry Run keys,
// Startup folders, services, scheduled tasks and the classic hijacks
// (Winlogon, Image File Execution Options). Malware stays this way, and
// bundled installers sneak in this way. The first look is the baseline;
// what appears after it is told for a week. It only reads and tells.
package persist

import (
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
	"time"
)

// Keep is how long a new entry is told about.
const Keep = 7 * 24 * time.Hour

// Kinds of entries.
const (
	KindRun      = "run"      // registry Run
	KindRunOnce  = "runonce"  // registry RunOnce
	KindStartup  = "startup"  // a Startup folder
	KindService  = "service"  // a Windows service
	KindTask     = "task"     // a scheduled task
	KindWinlogon = "winlogon" // Winlogon Shell/Userinit not the default
	KindIFEO     = "ifeo"     // an Image File Execution Options Debugger
)

// Entry is one thing set to start by itself.
type Entry struct {
	Kind    string `json:"kind"`
	Key     string `json:"key"`               // where it is and its name: stable across looks
	Name    string `json:"name"`              // for people: value name, display name, task name
	Command string `json:"command"`           // what it runs, as written
	DLL     string `json:"dll,omitempty"`     // a service's ServiceDll: what svchost runs
	Where   string `json:"where"`             // registry key, folder or task path
	User    string `json:"user,omitempty"`    // the user it starts for; "" for everyone
	Profile string `json:"profile,omitempty"` // that user's profile folder, for %APPDATA%
	Scope   string `json:"scope,omitempty"`   // "hive:<SID>" for a user's registry
	Start   string `json:"start,omitempty"`   // service: auto, delayed, manual; task: its triggers
	Author  string `json:"author,omitempty"`  // task
	RunAs   string `json:"runAs,omitempty"`   // task or service account
	Hidden  bool   `json:"hidden,omitempty"`  // task
}

// ID names the entry and what it runs: a changed command is new.
func (e Entry) ID() string {
	h := fnv.New32a()
	h.Write([]byte(strings.ToLower(e.Command + "|" + e.DLL)))
	return fmt.Sprintf("%s:%x", e.Key, h.Sum32())
}

// Snapshot is one look.
type Snapshot struct {
	Entries map[string]Entry // by ID
	// Unseen are the kinds and scopes this look could not read (a failed
	// source, a user who is not logged on): what was there stays.
	Unseen map[string]bool
}

// Add puts an entry in the snapshot.
func (s *Snapshot) Add(e Entry) {
	if strings.TrimSpace(e.Command) == "" {
		return
	}
	if s.Entries == nil {
		s.Entries = map[string]Entry{}
	}
	s.Entries[e.ID()] = e
}

// Miss records a kind or scope that could not be read.
func (s *Snapshot) Miss(what string) {
	if s.Unseen == nil {
		s.Unseen = map[string]bool{}
	}
	s.Unseen[what] = true
}

// Seen is a new entry and when it appeared.
type Seen struct {
	Entry Entry     `json:"entry"`
	At    time.Time `json:"at"`
}

// State is what is kept between looks.
type State struct {
	Snap map[string]Entry `json:"snap"` // nil: never looked
	New  map[string]Seen  `json:"new"`
}

// Update folds a look in. The first look is the baseline; after that
// what appeared is new for a week, and what went away is forgotten.
func (s *State) Update(snap Snapshot, now time.Time) {
	cur := maps.Clone(snap.Entries)
	if cur == nil {
		cur = map[string]Entry{}
	}
	for id, e := range s.Snap { // what this look could not see stays
		if snap.Unseen[e.Kind] || (e.Scope != "" && snap.Unseen[e.Scope]) {
			cur[id] = e
		}
	}
	if s.New == nil {
		s.New = map[string]Seen{}
	}
	if s.Snap != nil {
		for _, e := range Added(s.Snap, cur) {
			s.New[e.ID()] = Seen{Entry: e, At: now}
		}
	}
	for id, n := range s.New {
		if _, ok := cur[id]; !ok || now.Sub(n.At) > Keep {
			delete(s.New, id)
		}
	}
	s.Snap = cur
}

// Added are the entries of cur not in prev, in a steady order.
func Added(prev, cur map[string]Entry) []Entry {
	var out []Entry
	for id, e := range cur {
		if _, ok := prev[id]; !ok {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.ID(), b.ID()) })
	return out
}

// Recent are the new entries, oldest first.
func (s *State) Recent() []Seen {
	out := slices.Collect(maps.Values(s.New))
	slices.SortFunc(out, func(a, b Seen) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		return strings.Compare(a.Entry.ID(), b.Entry.ID())
	})
	return out
}

// NonDefault is what Winlogon's Shell or Userinit runs besides Windows'
// own (explorer.exe, userinit.exe), or "".
func NonDefault(name, value string) string {
	def := "explorer.exe"
	if strings.EqualFold(name, "Userinit") {
		def = "userinit.exe"
	}
	var extra []string
	for _, p := range strings.Split(value, ",") {
		p = strings.TrimSpace(p)
		if p == "" || base(strings.Trim(p, `"`))+".exe" == def {
			continue
		}
		extra = append(extra, p)
	}
	return strings.Join(extra, ",")
}
