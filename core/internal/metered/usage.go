package metered

import (
	"time"
)

// Usage watches how much each app uses of a metered network, from
// running totals sampled now and then, and names each app once when it
// used more than Limit within Window.
type Usage struct {
	Window time.Duration
	Limit  int64

	samples []sample
	told    map[string]bool
}

type sample struct {
	at     time.Time
	totals map[string]int64 // bytes per app since the network became metered (or any fixed point)
}

// Heavy is an app that used a lot within the window.
type Heavy struct {
	AppID string
	Bytes int64
}

// Reset forgets everything: a new metered network starts afresh.
func (u *Usage) Reset() {
	u.samples, u.told = nil, nil
}

// Add records the running totals at now and returns the apps that just
// went over the limit. Totals must only grow; when one shrinks (the
// count started over), the history is dropped and counting starts again.
func (u *Usage) Add(now time.Time, totals map[string]int64) []Heavy {
	if n := len(u.samples); n > 0 {
		for id, b := range u.samples[n-1].totals {
			if totals[id] < b {
				u.samples = nil
				break
			}
		}
	}
	u.samples = append(u.samples, sample{now, totals})
	// keep the newest sample at or before the window's start as the base
	for len(u.samples) > 1 && !u.samples[1].at.After(now.Add(-u.Window)) {
		u.samples = u.samples[1:]
	}
	if u.told == nil {
		u.told = map[string]bool{}
	}
	var out []Heavy
	for id := range totals {
		if b := u.Recent(id); b > u.Limit && !u.told[id] {
			u.told[id] = true
			out = append(out, Heavy{id, b})
		}
	}
	return out
}

// Recent is what an app used within the window (or since counting
// started, when that is shorter).
func (u *Usage) Recent(id string) int64 {
	if len(u.samples) < 2 {
		return 0
	}
	return u.samples[len(u.samples)-1].totals[id] - u.samples[0].totals[id]
}
