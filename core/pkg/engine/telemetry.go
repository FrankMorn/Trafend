package engine

import (
	"time"
	"trafend.local/core/internal/apps"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/telemetry"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// telemetryStale is how long a report is good for: it reads a week of
// history, and the page asks again and again while it is open. Changing a
// switch makes a new one at once.
const telemetryStale = 10 * time.Minute

// telemetryReport is which apps reached listed telemetry over the last 7
// days and what is blocked. The log is read at most once a minute unless
// fresh is asked for.
func (e *Engine) telemetryReport(fresh bool) (apitypes.TelemetryReport, error) {
	now := time.Now()
	x := &e.extras
	x.mu.Lock()
	if !fresh && now.Sub(x.telAt) < telemetryStale {
		r := x.tel
		x.mu.Unlock()
		return e.telemetrySwitches(r), nil
	}
	x.mu.Unlock()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	r := apitypes.TelemetryReport{At: now, Apps: []apitypes.TelemetryApp{}}
	if e.netlog != nil {
		rows, err := e.netlog.DestRows(today.AddDate(0, 0, -6), today)
		if err != nil {
			return r, apiError("internal", "%v", err)
		}
		name := func(id string) (string, string) {
			if a, ok := e.apps.Get(id); ok {
				return a.Name, a.Path
			}
			return id, ""
		}
		for _, h := range telemetry.Detect(rows) {
			v, _ := telemetry.VendorByID(h.Vendor)
			n, p := name(h.App)
			if h.App == apps.SystemID && h.Conns == 0 {
				// only lookups, which Windows makes for every app: whose is not known
				n = l10n.T("某个应用（经系统 DNS 查询）")
			}
			r.Apps = append(r.Apps, apitypes.TelemetryApp{AppID: h.App, AppName: n, Path: p, Vendor: h.Vendor, VendorName: l10n.T(v.Name),
				Domains: h.Domains, Conns: h.Conns, Out: h.Out, Last: h.Last, BlockedToday: h.BlockedToday})
			r.Conns += h.Conns
			r.BlockedToday += h.BlockedToday
		}
		for _, g := range telemetry.Guesses(rows) {
			n, _ := name(g.App)
			r.Guesses = append(r.Guesses, apitypes.TelemetryGuess{AppID: g.App, AppName: n, Host: g.Host, Conns: g.Conns, Out: g.Out})
		}
	}
	x.mu.Lock()
	x.tel, x.telAt = r, now
	x.mu.Unlock()
	return e.telemetrySwitches(r), nil
}

// telemetrySwitches fills in the vendors' switches from the setting.
func (e *Engine) telemetrySwitches(r apitypes.TelemetryReport) apitypes.TelemetryReport {
	on := telemetry.Parse(e.cfg.String(config.TelemetryBlock, nil))
	r.Apps = append([]apitypes.TelemetryApp(nil), r.Apps...)
	detected, blocked := map[string]bool{}, map[string]int{}
	for i, a := range r.Apps {
		r.Apps[i].Blocked = on[a.Vendor]
		detected[a.Vendor] = true
		blocked[a.Vendor] += a.BlockedToday
	}
	r.Vendors = nil
	for _, v := range telemetry.Vendors() {
		r.Vendors = append(r.Vendors, apitypes.TelemetryVendor{ID: v.ID, Name: l10n.T(v.Name), Note: l10n.T(v.Note), Domains: len(v.Domains),
			On: on[v.ID], Detected: detected[v.ID], BlockedToday: blocked[v.ID]})
	}
	return r
}

// setTelemetry turns vendors' blocking on or off; no vendors means every
// vendor seen on this computer ("全部关闭"). The user's choice: the
// setting changes, and the verdict blocks from now on.
func (e *Engine) setTelemetry(ids []string, on bool) (apitypes.TelemetryReport, error) {
	if len(ids) == 0 {
		r, err := e.telemetryReport(false)
		if err != nil {
			return r, err
		}
		for _, v := range r.Vendors {
			if v.Detected {
				ids = append(ids, v.ID)
			}
		}
	}
	set := telemetry.Parse(e.cfg.String(config.TelemetryBlock, nil))
	for _, id := range ids {
		if _, ok := telemetry.VendorByID(id); !ok {
			return apitypes.TelemetryReport{}, apiError("bad_value", "no telemetry vendor %q", id)
		}
		if on {
			set[id] = true
		} else {
			delete(set, id)
		}
	}
	if err := e.cfg.Set(config.TelemetryBlock, telemetry.Format(set)); err != nil {
		return apitypes.TelemetryReport{}, apiError("bad_value", "%v", err)
	}
	return e.telemetryReport(true)
}
