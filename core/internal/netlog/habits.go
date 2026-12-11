package netlog

import (
	"slices"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// Habit is how an app used the network lately, for the privacy check.
type Habit struct {
	App      apitypes.App
	In, Out  int64 // bytes down, up
	NightOut int64 // bytes up between midnight and six
	Conns    int
	// The steadiest beat: a destination it calls at nearly equal
	// intervals, from one process run (an agent session) when known.
	Beacon              string
	BeaconGap           time.Duration
	BeaconN             int
	BeaconIn, BeaconOut int64   // bytes of the beat's own connections
	BeaconHours         [24]int // its connections per hour, oldest first
	BeaconAgent         string  // the coding agent whose session it is
}

// Habits sums each app's allowed connections since from and looks for a
// steady beat: many connections to one place at nearly equal intervals,
// as monitoring software reporting in.
//
// DNS lookups are left out of the beat: a program asks again whenever its
// cache runs out (Claude Code every 40 s), which says nothing about what
// it sends. Sessions of an agent are looked at one by one, since several
// running at once blur each other's rhythm.
func (l *Log) Habits(from time.Time) ([]Habit, error) {
	if err := l.prepare(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT app_id, app_name, CASE WHEN domain != '' THEN domain ELSE remote_ip END, session, agent, remote_port, start, bytes_in, bytes_out
		FROM connections WHERE start >= ? AND verdict != 'block' AND kind = 'flow' ORDER BY app_id, 3, session, start`, from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byApp := map[string]*Habit{}
	var order []string
	var lastApp, lastDest, lastSession, lastAgent string
	var starts []int64
	var gIn, gOut int64
	var hours [24]int
	flush := func() {
		if h := byApp[lastApp]; h != nil {
			if gap, n := beat(starts); n > h.BeaconN {
				h.Beacon, h.BeaconGap, h.BeaconN = lastDest, gap, n
				h.BeaconIn, h.BeaconOut, h.BeaconHours, h.BeaconAgent = gIn, gOut, hours, lastAgent
			}
		}
		starts, gIn, gOut, hours, lastAgent = starts[:0], 0, 0, [24]int{}, ""
	}
	for rows.Next() {
		var id, name, dest, session, agent string
		var port int
		var start, in, out int64
		if err := rows.Scan(&id, &name, &dest, &session, &agent, &port, &start, &in, &out); err != nil {
			return nil, err
		}
		if id != lastApp || dest != lastDest || session != lastSession {
			flush()
			lastApp, lastDest, lastSession = id, dest, session
		}
		h := byApp[id]
		if h == nil {
			h = &Habit{App: l.appName(id, name)}
			byApp[id] = h
			order = append(order, id)
		}
		h.In += in
		h.Out += out
		h.Conns++
		if t := time.UnixMilli(start); t.Hour() < 6 {
			h.NightOut += out
		}
		if port == 53 || port == 853 {
			continue // a lookup, not a call
		}
		starts = append(starts, start)
		gIn += in
		gOut += out
		if agent != "" {
			lastAgent = agent
		}
		hours[min(23, max(0, int((start-from.UnixMilli())/3600_000)))]++
	}
	flush()
	out := make([]Habit, 0, len(order))
	for _, id := range order {
		out = append(out, *byApp[id])
	}
	return out, rows.Err()
}

// beat finds a steady interval in connection times (ms): at least twelve
// gaps between 20 s and 2 h, most within 15% of their median. It returns
// the interval and how many connections keep it.
func beat(starts []int64) (time.Duration, int) {
	if len(starts) < 13 {
		return 0, 0
	}
	var gaps []int64
	for i := 1; i < len(starts); i++ {
		if g := starts[i] - starts[i-1]; g > 5000 { // bursts are one call
			gaps = append(gaps, g)
		}
	}
	if len(gaps) < 12 {
		return 0, 0
	}
	sorted := slices.Clone(gaps)
	slices.Sort(sorted)
	med := sorted[len(sorted)/2]
	if med < 20_000 || med > 2*3600_000 {
		return 0, 0
	}
	near := 0
	for _, g := range gaps {
		if g >= med*85/100 && g <= med*115/100 {
			near++
		}
	}
	if near*10 < len(gaps)*6 {
		return 0, 0
	}
	return time.Duration(med) * time.Millisecond, near + 1
}
