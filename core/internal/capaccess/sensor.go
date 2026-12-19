package capaccess

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// macOS: Control Center logs each change of its privacy indicators:
//
//	Active activity attributions changed to ["cam:us.zoom.xos","mic:us.zoom.xos","scr:com.tencent.xinWeChat"]
//	Sorted active attributions from SystemStatus update: [[scr] 微信 (com.tencent.xinWeChat)]
//
// The first says everything in use now; the second also has the apps'
// names. Each signed-in user's Control Center logs the same changes.

// Predicate selects those lines in log stream and log show.
const Predicate = `subsystem == "com.apple.controlcenter" AND category == "sensor-indicators"`

// sensorCaps are the indicators' prefixes; others (new kinds) are left
// out.
var sensorCaps = map[string]string{"cam": Webcam, "mic": Microphone, "scr": Screen, "loc": Location}

// Attr is one capability one app uses.
type Attr struct {
	Cap string
	ID  string // bundle ID, or a program's path
}

// Event is one line of the log that matters.
type Event struct {
	Time time.Time
	// Active is everything in use now (Names nil), or nil.
	Active []Attr
	// Names are apps' names by ID (from the sorted list), or nil.
	Names map[string]string
}

const (
	activePrefix = "Active activity attributions changed to "
	sortedPrefix = "Sorted active attributions from SystemStatus update: "
	logTime      = "2006-01-02 15:04:05.999999-0700"
)

// sortedItem is one "[cap] name (id)" of the sorted list.
var sortedItem = regexp.MustCompile(`\[([a-z]+)\] (.+?) \(([^()\s]+)\)`)

// ParseLine reads one ndjson line of log stream or log show; ok is false
// for every other line (the header, the summary, other messages).
func ParseLine(line []byte) (ev Event, ok bool) {
	var l struct {
		Time    string `json:"timestamp"`
		Message string `json:"eventMessage"`
	}
	if json.Unmarshal(line, &l) != nil || l.Time == "" {
		return Event{}, false
	}
	t, err := time.Parse(logTime, l.Time)
	if err != nil {
		return Event{}, false
	}
	ev.Time = t
	switch {
	case strings.HasPrefix(l.Message, activePrefix):
		var items []string
		if json.Unmarshal([]byte(l.Message[len(activePrefix):]), &items) != nil {
			return Event{}, false
		}
		ev.Active = []Attr{}
		for _, it := range items {
			p, id, ok := strings.Cut(it, ":")
			c := sensorCaps[p]
			if !ok || c == "" || id == "" {
				continue
			}
			if a := (Attr{c, id}); !slices.Contains(ev.Active, a) {
				ev.Active = append(ev.Active, a)
			}
		}
		return ev, true
	case strings.HasPrefix(l.Message, sortedPrefix):
		ev.Names = map[string]string{}
		for _, m := range sortedItem.FindAllStringSubmatch(l.Message[len(sortedPrefix):], -1) {
			if n := strings.TrimSpace(m[2]); n != "" && n != "<private>" {
				ev.Names[m[3]] = n
			}
		}
		return ev, len(ev.Names) > 0
	}
	return Event{}, false
}

// Session is one use: from start to stop.
type Session struct {
	Cap   string    `json:"cap"`
	ID    string    `json:"id"`
	Start time.Time `json:"start"`
	Stop  time.Time `json:"stop,omitzero"` // zero: in use
}

// Keep is how long ended uses are kept.
const Keep = 8 * 24 * time.Hour

// maxSessions bounds the record (a busy week of calls is far fewer).
const maxSessions = 5000

// Tracker turns the indicators' changes into uses and keeps them.
type Tracker struct {
	mu sync.Mutex
	st trackerState
}

type trackerState struct {
	Sessions []Session         `json:"sessions"`
	Names    map[string]string `json:"names,omitempty"`
	// Seen is the time of the last change applied: older lines (read
	// again when catching up) are not applied again.
	Seen time.Time `json:"seen,omitzero"`
	// Alive is when the log was last known followed: uses still on when
	// the Mac restarted end then.
	Alive time.Time `json:"alive,omitzero"`
}

// Load restores what Marshal kept. Uses on from before boot (the Mac
// restarted since) end when the log was last followed.
func (t *Tracker) Load(b []byte, boot time.Time) {
	var st trackerState
	if len(b) > 0 && json.Unmarshal(b, &st) != nil {
		st = trackerState{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st = st
	last := st.Seen
	if st.Alive.After(last) {
		last = st.Alive
	}
	if !boot.IsZero() && boot.After(last) {
		for i, s := range t.st.Sessions {
			if s.Stop.IsZero() {
				t.st.Sessions[i].Stop = last
				if last.Before(s.Start) {
					t.st.Sessions[i].Stop = s.Start
				}
			}
		}
	}
}

// Marshal is the record to keep, ended uses older than Keep before now
// left out.
func (t *Tracker) Marshal(now time.Time) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.st.Sessions = slices.DeleteFunc(t.st.Sessions, func(s Session) bool {
		return !s.Stop.IsZero() && now.Sub(s.Stop) > Keep
	})
	if n := len(t.st.Sessions); n > maxSessions {
		t.st.Sessions = slices.Delete(t.st.Sessions, 0, n-maxSessions)
	}
	for id := range t.st.Names {
		if !slices.ContainsFunc(t.st.Sessions, func(s Session) bool { return s.ID == id }) {
			delete(t.st.Names, id)
		}
	}
	b, _ := json.Marshal(t.st)
	return b
}

// Touch notes that the log is followed at now.
func (t *Tracker) Touch(now time.Time) {
	t.mu.Lock()
	t.st.Alive = now
	t.mu.Unlock()
}

// Apply applies one event; changed: a use began or ended, or a name is
// new. The latest list is what is in use: every user's Control Center
// says the same, and a list from one that has quit would otherwise keep
// a use on.
func (t *Tracker) Apply(ev Event) (changed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, n := range ev.Names {
		if t.st.Names[id] != n {
			if t.st.Names == nil {
				t.st.Names = map[string]string{}
			}
			t.st.Names[id] = n
			changed = true
		}
	}
	if ev.Active == nil || ev.Time.Before(t.st.Seen) {
		return changed
	}
	t.st.Seen = ev.Time
	open := map[Attr]bool{}
	for i, s := range t.st.Sessions {
		if !s.Stop.IsZero() {
			continue
		}
		a := Attr{s.Cap, s.ID}
		if slices.Contains(ev.Active, a) && !open[a] {
			open[a] = true
			continue
		}
		t.st.Sessions[i].Stop = ev.Time
		changed = true
	}
	for _, a := range ev.Active {
		if !open[a] {
			t.st.Sessions = append(t.st.Sessions, Session{Cap: a.Cap, ID: a.ID, Start: ev.Time})
			open[a] = true
			changed = true
		}
	}
	return changed
}

// Apps are the apps with a use since since, in use first, then the
// latest: each capability's latest use, as on Windows.
func (t *Tracker) Apps(since time.Time) []App {
	t.mu.Lock()
	defer t.mu.Unlock()
	byID := map[string]*App{}
	var ids []string
	for _, s := range t.st.Sessions {
		u := Use{Cap: s.Cap, Start: s.Start, Stop: s.Stop, Active: s.Stop.IsZero()}
		if !u.Active && u.Stop.Before(since) {
			continue
		}
		a := byID[s.ID]
		if a == nil {
			a = &App{Name: t.st.Names[s.ID]}
			if strings.HasPrefix(s.ID, "/") {
				a.Path = s.ID
				if a.Name == "" {
					a.Name = path.Base(s.ID)
				}
			} else {
				a.BundleID = s.ID
			}
			byID[s.ID] = a
			ids = append(ids, s.ID)
		}
		if i := slices.IndexFunc(a.Uses, func(x Use) bool { return x.Cap == u.Cap }); i >= 0 {
			if newer(u, a.Uses[i]) {
				a.Uses[i] = u
			}
		} else {
			a.Uses = append(a.Uses, u)
		}
	}
	out := make([]App, 0, len(ids))
	for _, id := range ids {
		out = append(out, *byID[id])
	}
	return finish(out)
}
