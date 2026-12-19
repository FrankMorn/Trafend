// Package apps identifies the app behind a process and keeps app profiles
// (design §4.7).
package apps

import (
	"database/sql"
	"encoding/json"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform"
	"trafend.local/core/internal/runtime"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Special app IDs.
const (
	UnknownID = "unknown"
	SystemID  = "system"
	// DeliveryID is Windows Delivery Optimization: a system service
	// sharing updates with other PCs on port 7680, told apart from the
	// rest of the system's traffic.
	DeliveryID   = "system:delivery"
	DeliveryPort = 7680
	SelfID       = "trafend"
)

// Migrations of trafend.db owned by this package.
var Migrations = []string{
	`CREATE TABLE apps (id TEXT PRIMARY KEY, data TEXT NOT NULL);
	 CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
}

// Store holds app profiles in memory, backed by trafend.db.
type Store struct {
	mu    sync.RWMutex
	apps  map[string]*apitypes.App
	db    *sql.DB
	bus   *runtime.Bus
	procs map[procKey]procEntry
	now   func() time.Time
	// self tells Trafend's own programs (its window, where the core runs
	// apart from it) from others: they are Trafend, never asked about.
	self func(*platform.Process) bool
}

// SetSelf sets how Trafend's own programs are recognized. Call it before
// the store is used.
func (s *Store) SetSelf(fn func(*platform.Process) bool) { s.self = fn }

type procKey struct {
	pid   int
	start int64
}

type procEntry struct {
	id   string
	seen time.Time
}

// Open loads the profiles from db (nil keeps them in memory only).
func Open(db *sql.DB, bus *runtime.Bus) (*Store, error) {
	s := &Store{apps: map[string]*apitypes.App{}, db: db, bus: bus,
		procs: map[procKey]procEntry{}, now: time.Now}
	if db != nil {
		rows, err := db.Query(`SELECT data FROM apps`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var data string
			if err := rows.Scan(&data); err != nil {
				return nil, err
			}
			var a apitypes.App
			if json.Unmarshal([]byte(data), &a) == nil && a.ID != "" {
				if a.Kind == "" && known.VPN(a.Path) { // seen before VPN clients were recognized
					a.Kind = "vpn"
				}
				s.apps[a.ID] = &a
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	s.ensure(SystemID, l10n.N("系统服务"), "Apple / Microsoft", true, apitypes.Allowed)
	if goruntime.GOOS == "windows" {
		s.ensure(DeliveryID, l10n.N("传递优化"), "Microsoft", true, apitypes.Allowed)
	}
	s.ensure(UnknownID, l10n.N("无法识别的程序"), "", false, apitypes.Undecided)
	s.ensure(SelfID, "Trafend", "Trafend", true, apitypes.Allowed)
	return s, nil
}

func (s *Store) ensure(id, name, vendor string, system bool, state apitypes.AppState) {
	if _, ok := s.apps[id]; ok {
		return
	}
	a := &apitypes.App{ID: id, Name: name, Vendor: vendor, System: system, State: state, FirstSeen: s.now()}
	s.apps[id] = a
	s.save(a)
}

// Fingerprint derives a stable app ID from what is known about a process:
// code signature first (macOS team + bundle ID; Windows signer + install
// folder), then platform signing ID, then the path without version
// folders. Updates keep the ID; so does a replaced unsigned program, which
// is the price of not asking again after every update.
func (s *Store) Fingerprint(p *platform.Process) string {
	if p == nil {
		return SystemID
	}
	if p.Responsible != nil {
		p = p.Responsible
	}
	if t, ok := known.Toolchain(p.Path); ok {
		// every version of a toolchain is one app; each project it runs
		// is one of its own (Python · btlab)
		if _, project := known.Script(p.Path, p.Cmdline, p.Dir); project != "" {
			return DevPrefix + t.Key + ":" + strings.ToLower(filepath.ToSlash(project))
		}
		return DevPrefix + t.Key
	}
	switch {
	case p.TeamID != "" && p.SigningID != "":
		return "sig:" + p.TeamID + ":" + p.SigningID
	case p.Platform && p.SigningID != "":
		return "platform:" + p.SigningID
	case p.Path != "" && !strings.ContainsAny(p.Path, `/\`):
		return "name:" + strings.ToLower(p.Path) // a bare name (protected process)
	case p.Path != "":
		return "path:" + versionless(p.Path)
	}
	return UnknownID
}

// versionFolder matches folders named after a version: 1.2.3, app-1.0.9.
var versionFolder = regexp.MustCompile(`^(app-|v)?\d+(\.\d+)+[^/]*$`)

// versionless is the path in lower case with version folders replaced by
// "*", so an update that moves the program to a new version folder keeps
// the app (unsigned programs; signed ones are known by their signer).
func versionless(p string) string {
	segs := strings.Split(strings.ToLower(filepath.ToSlash(p)), "/")
	for i, s := range segs[:len(segs)-1] {
		if versionFolder.MatchString(s) {
			segs[i] = "*"
		}
	}
	return strings.Join(segs, "/")
}

// DevPrefix starts the ID of a developer toolchain's app.
const DevPrefix = "dev:"

// legacyIDs are the IDs earlier versions gave this process: the path with
// a hash of the file, so each update was a new app; and for a toolchain,
// each version that was its own app before versions were merged.
func (s *Store) legacyIDs(p *platform.Process) []string {
	if p == nil || p.Path == "" {
		return nil
	}
	if p.Responsible != nil {
		p = p.Responsible
	}
	if t, ok := known.Toolchain(p.Path); ok {
		var out []string
		for id, a := range s.apps {
			if o, ok := known.Toolchain(a.Path); ok && o.Key == t.Key && !strings.HasPrefix(id, DevPrefix) {
				out = append(out, id)
			}
		}
		return out
	}
	prefix := "path:" + strings.ToLower(filepath.ToSlash(p.Path)) + "#"
	var out []string
	for id := range s.apps {
		if strings.HasPrefix(id, prefix) {
			out = append(out, id)
		}
	}
	return out
}

// Resolve returns the app of a process, creating its profile the first time
// (state Undecided, or Allowed for system components). The result is cached
// by PID + start time.
func (s *Store) Resolve(p *platform.Process) (app apitypes.App, created bool) {
	if p != nil && p.PID > 0 {
		k := procKey{p.PID, p.StartTime}
		s.mu.Lock()
		e, ok := s.procs[k]
		if ok {
			e.seen = s.now()
			s.procs[k] = e
			if a, ok := s.apps[e.id]; ok {
				s.mu.Unlock()
				return said(*a), false
			}
		}
		s.mu.Unlock()
	}
	id := s.Fingerprint(p)
	if p != nil && known.SystemService(exeName(p.Path)) {
		id = SystemID
	}
	if p != nil && s.self != nil && s.self(p) {
		id = SelfID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p != nil && p.PID > 0 {
		s.procs[procKey{p.PID, p.StartTime}] = procEntry{id, s.now()}
	}
	if a, ok := s.apps[id]; ok {
		s.follow(a, p)
		return said(*a), false
	}
	a := &apitypes.App{ID: id, State: apitypes.Undecided, FirstSeen: s.now()}
	describe(a, p)
	// a helper with a signing ID of its own starts from its app's decision
	if o := s.sibling(a); o != nil && a.State == apitypes.Undecided {
		a.State = o.State
	}
	// a project starts with what the user decided for its toolchain
	tool, _, project := strings.Cut(strings.TrimPrefix(id, DevPrefix), ":")
	project = project && strings.HasPrefix(id, DevPrefix)
	if o, ok := s.apps[DevPrefix+tool]; ok && project {
		a.State, a.Overrides, a.BlockedSites = o.State, maps.Clone(o.Overrides), slices.Clone(o.BlockedSites)
	}
	// carry the user's decision over from an ID of an earlier version
	var gone []string
	var legacy []string
	if !project {
		legacy = s.legacyIDs(p)
	}
	for _, old := range legacy {
		o := s.apps[old]
		if a.State == apitypes.Undecided || o.State == apitypes.Denied {
			a.State = o.State
		}
		if a.Overrides == nil && len(o.Overrides) > 0 {
			a.Overrides = o.Overrides
		}
		if o.FirstSeen.Before(a.FirstSeen) {
			a.FirstSeen = o.FirstSeen
		}
		delete(s.apps, old)
		if s.db != nil {
			s.db.Exec(`DELETE FROM apps WHERE id = ?`, old)
		}
		gone = append(gone, old)
	}
	s.apps[id] = a
	s.save(a)
	if s.bus != nil {
		for _, old := range gone {
			s.bus.Publish(apitypes.TApps+"/"+old, "removed", old)
		}
	}
	if s.bus != nil {
		s.bus.Publish(apitypes.TApps, "added", said(*a))
	}
	return said(*a), true
}

// follow moves an app's path to where its program now runs, when the
// one on record is gone or temporary (an update moved it, the browser
// ran from its update copy) and the new one is not. s.mu held.
func (s *Store) follow(a *apitypes.App, p *platform.Process) {
	if p == nil {
		return
	}
	if p.Responsible != nil {
		p = p.Responsible
	}
	if p.Path == "" || p.Path == a.Path || a.Path == "" || temporary(p.Path) || !strings.ContainsAny(p.Path, `/\`) {
		return
	}
	if !temporary(a.Path) && exists(a.Path) {
		return
	}
	a.Path = p.Path
	a.Revision++
	s.save(a)
}

func exeName(p string) string {
	return path.Base(filepath.ToSlash(p))
}

// describe fills name, vendor and system flags from the process.
func describe(a *apitypes.App, p *platform.Process) {
	if p.Responsible != nil {
		p = p.Responsible
	}
	a.Path, a.SigningID, a.TeamID = p.Path, p.SigningID, p.TeamID
	a.Name = DisplayName(p.Path)
	if p.Name != "" {
		a.Name = p.Name
	}
	a.Vendor = p.Vendor
	if t, ok := known.Toolchain(p.Path); ok {
		a.Name, a.Kind, a.Vendor = t.Name, "dev", l10n.N("开发工具")
		if _, project := known.Script(p.Path, p.Cmdline, p.Dir); project != "" {
			a.Name += " · " + path.Base(filepath.ToSlash(project))
			a.Meta = map[string]string{"project": project}
		}
	}
	if p.Platform {
		a.System = true
		if a.Vendor == "" {
			a.Vendor = "Apple"
		}
		a.State = apitypes.Allowed // signed system components are allowed in every preset
	}
	if a.Vendor == "" {
		a.Vendor = vendorOf(p.SigningID)
	}
	// A VPN or proxy client is allowed at once: asking first, or blocking
	// while the user is away, would cut the user off. Not when it runs from
	// a temporary or download folder, where an impostor would.
	if known.VPN(p.Path) {
		a.Kind = "vpn"
		if a.State == apitypes.Undecided && known.Trusted(p.Path) {
			a.State = apitypes.Allowed
		}
	}
}

// DisplayName turns a path into a name: the .app bundle's name on macOS,
// the file name without .exe elsewhere.
func DisplayName(p string) string {
	p = filepath.ToSlash(p)
	for _, part := range strings.Split(p, "/") {
		if strings.HasSuffix(part, ".app") {
			return strings.TrimSuffix(part, ".app")
		}
	}
	b := path.Base(p)
	// ~/.local/share/claude/versions/2.1.337: Claude Code on macOS
	if dir := path.Dir(p); versionFolder.MatchString(b) && path.Base(dir) == "versions" && path.Dir(dir) != "." {
		return path.Base(path.Dir(dir))
	}
	if strings.EqualFold(path.Ext(b), ".exe") {
		b = b[:len(b)-4]
	}
	if b == "." || b == "/" || b == "" {
		return l10n.N("无法识别的程序")
	}
	return b
}

// vendorOf guesses a vendor from a reverse-DNS signing ID.
func vendorOf(signingID string) string {
	parts := strings.Split(signingID, ".")
	if len(parts) < 2 {
		return ""
	}
	v := parts[1]
	if v == "" {
		return ""
	}
	return strings.ToUpper(v[:1]) + v[1:]
}

// said returns a with the built-in names and vendors ("系统服务",
// "开发工具", …), which are stored in Chinese, in the language in use.
func said(a apitypes.App) apitypes.App {
	a.Name, a.Vendor, a.Auto = l10n.T(a.Name), l10n.T(a.Vendor), SayAuto(a.Auto)
	return a
}

// SayAuto says why an app was allowed on its own (prompt's advice, kept in
// Chinese in the profile) in the language in use: a fixed text, or a
// signer's name followed by " 签名的正规应用" or " 签名".
func SayAuto(why string) string {
	if n, ok := strings.CutSuffix(why, " 签名的正规应用"); ok { // l10n:keep: stored form
		return l10n.Tf("%s 签名的正规应用", n)
	}
	if n, ok := strings.CutSuffix(why, " 签名"); ok { // l10n:keep: stored form
		return l10n.Tf("%s 签名", n)
	}
	return l10n.T(why)
}

// Get returns a profile.
func (s *Store) Get(id string) (apitypes.App, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.apps[id]
	if !ok {
		return apitypes.App{}, false
	}
	return said(*a), true
}

// List returns every profile sorted by name.
func (s *Store) List() []apitypes.App {
	s.mu.RLock()
	out := make([]apitypes.App, 0, len(s.apps))
	for _, a := range s.apps {
		out = append(out, said(*a))
	}
	s.mu.RUnlock()
	slices.SortFunc(out, func(a, b apitypes.App) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

// Update changes a profile, bumps its revision and announces it.
func (s *Store) Update(id string, fn func(a *apitypes.App)) (apitypes.App, bool) {
	s.mu.Lock()
	a, ok := s.apps[id]
	if !ok {
		s.mu.Unlock()
		return apitypes.App{}, false
	}
	fn(a)
	a.Revision++
	cp := said(*a)
	s.save(a)
	s.mu.Unlock()
	if s.bus != nil {
		s.bus.Publish(apitypes.TApps+"/"+id, "changed", cp)
	}
	return cp, true
}

// SetState sets the "may connect" decision.
func (s *Store) SetState(id string, st apitypes.AppState) (apitypes.App, bool) {
	return s.Update(id, func(a *apitypes.App) { a.State = st })
}

// Forget deletes a profile: the app is asked about again next time.
func (s *Store) Forget(id string) bool {
	if id == SystemID || id == UnknownID || id == SelfID || id == DeliveryID {
		return false
	}
	s.mu.Lock()
	_, ok := s.apps[id]
	delete(s.apps, id)
	for k, e := range s.procs {
		if e.id == id {
			delete(s.procs, k)
		}
	}
	if ok && s.db != nil {
		s.db.Exec(`DELETE FROM apps WHERE id = ?`, id)
	}
	s.mu.Unlock()
	if ok && s.bus != nil {
		s.bus.Publish(apitypes.TApps+"/"+id, "removed", id)
	}
	return ok
}

// CleanProcs drops process cache entries not seen for a while.
func (s *Store) CleanProcs(maxAge time.Duration) {
	cut := s.now().Add(-maxAge)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.procs {
		if e.seen.Before(cut) {
			delete(s.procs, k)
		}
	}
}

func (s *Store) save(a *apitypes.App) {
	if s.db == nil {
		return
	}
	data, _ := json.Marshal(a)
	s.db.Exec(`INSERT INTO apps (id, data) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data`, a.ID, string(data))
}

// KV reads a small value from trafend.db.
func (s *Store) KV(key string) string {
	if s.db == nil {
		return ""
	}
	var v string
	s.db.QueryRow(`SELECT value FROM kv WHERE key = ?`, key).Scan(&v)
	return v
}

// SetKV writes a small value to trafend.db.
func (s *Store) SetKV(key, value string) {
	if s.db == nil {
		return
	}
	s.db.Exec(`INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
}

// Peek is the app a process would resolve to, without recording anything:
// a program starting may never connect. An app not seen yet comes back
// as Resolve would make it (undecided, unless an earlier version, a
// sibling or its toolchain was decided).
func (s *Store) Peek(p *platform.Process) apitypes.App {
	id := s.Fingerprint(p)
	if p != nil && known.SystemService(exeName(p.Path)) {
		id = SystemID
	}
	if p != nil && s.self != nil && s.self(p) {
		id = SelfID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.apps[id]; ok {
		return *a
	}
	a := &apitypes.App{ID: id, State: apitypes.Undecided}
	describe(a, p)
	if o := s.sibling(a); o != nil {
		a.State = o.State
	}
	tool, _, project := strings.Cut(strings.TrimPrefix(id, DevPrefix), ":")
	if o, ok := s.apps[DevPrefix+tool]; ok && project && strings.HasPrefix(id, DevPrefix) {
		a.State = o.State
	}
	for _, old := range s.legacyIDs(p) {
		if o := s.apps[old]; a.State == apitypes.Undecided || o.State == apitypes.Denied {
			a.State = o.State
		}
	}
	return *a
}
