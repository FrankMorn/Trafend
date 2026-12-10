package netlog

import (
	"slices"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// Habit is how an app used the network lately, for the privacy check.
type Habit struct {
	App       apitypes.App
	In, Out   int64 // bytes down, up
	NightOut  int64 // bytes up between midnight and six
	Conns     int
	Beacon    string        // a destination it calls at a steady beat
	BeaconGap time.Duration // the beat
	BeaconN   int
}

// Habits sums each app's allowed connections since from and looks for a
// steady beat: many connections to one place at nearly equal intervals,
// as monitoring software reporting in.
func (l *Log) Habits(from time.Time) ([]Habit, error) {
	if err := l.prepare(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT app_id, app_name, CASE WHEN domain != '' THEN domain ELSE remote_ip END, start, bytes_in, bytes_out
		FROM connections WHERE start >= ? AND verdict != 'block' AND kind = 'flow' ORDER BY app_id, 3, start`, from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byApp := map[string]*Habit{}
	var order []string
	var lastApp, lastDest string
	var starts []int64
	flush := func() {
		if h := byApp[lastApp]; h != nil {
			if gap, n := beat(starts); n > h.BeaconN {
				h.Beacon, h.BeaconGap, h.BeaconN = lastDest, gap, n
			}
		}
		starts = starts[:0]
	}
	for rows.Next() {
		var id, name, dest string
		var start, in, out int64
		if err := rows.Scan(&id, &name, &dest, &start, &in, &out); err != nil {
			return nil, err
		}
		if id != lastApp || dest != lastDest {
			flush()
			lastApp, lastDest = id, dest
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
		starts = append(starts, start)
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
