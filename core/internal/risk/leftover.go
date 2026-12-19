package risk

import (
	"time"

	"trafend.local/core/internal/installed"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Install is what is remembered of an app seen inside an installed
// product's folder: which product, from which hive, and since when its
// record has been missing (0: it is there).
type Install struct {
	Product string `json:"p"`
	Hive    string `json:"h"`
	Gone    int64  `json:"g,omitempty"` // Unix seconds
}

// TrackInstalls updates mem from the products installed now and reports
// whether it changed. Only an app once seen installed can become a
// leftover: a portable program never had a record to lose. A record in a
// hive that could not be read (a user signed out) is not missing, and a
// product of the same name still installed (moved, updated) is not gone.
func TrackInstalls(mem map[string]Install, apps []apitypes.App, ps []installed.Product, hives map[string]bool, now time.Time) bool {
	changed := false
	live := map[string]bool{}
	names := map[string]bool{}
	for _, p := range ps {
		names[p.Name] = true
	}
	for _, a := range apps {
		if a.System || a.Path == "" {
			continue
		}
		live[a.ID] = true
		if p := installed.Covering(ps, a.Path); p != nil {
			if m := (Install{Product: p.Name, Hive: p.Hive}); mem[a.ID] != m {
				mem[a.ID] = m
				changed = true
			}
			continue
		}
		m, ok := mem[a.ID]
		if !ok || !hives[m.Hive] {
			continue
		}
		switch {
		case names[m.Product] && m.Gone != 0:
			m.Gone = 0
		case !names[m.Product] && m.Gone == 0:
			m.Gone = now.Unix()
		default:
			continue
		}
		mem[a.ID] = m
		changed = true
	}
	for id := range mem {
		if !live[id] { // forgotten apps
			delete(mem, id)
			changed = true
		}
	}
	return changed
}

// Leftover is an app whose product's record went away, with what it did
// since.
type Leftover struct {
	App     string
	Product string
	Gone    time.Time
	Last    time.Time // its last connection let through
	Exists  bool      // the program is still on disk
	Dests   []string
}

// leftoverGrace: an uninstaller may take a few minutes to stop what it
// removes; a connection this long after the record went is the leftover's.
const leftoverGrace = 10 * time.Minute

// LeftoverFindings are the programs of uninstalled software that still
// connect: an updater, a service or a scheduled helper left behind. Only
// told, at the lowest level.
func LeftoverFindings(now time.Time, ls []Leftover, app func(string) apitypes.App) []apitypes.RiskFinding {
	var out []apitypes.RiskFinding
	for _, l := range ls {
		a := app(l.App)
		if a.System || !l.Exists || l.Gone.IsZero() || l.Last.Before(l.Gone.Add(leftoverGrace)) || now.Sub(l.Last) > 24*time.Hour {
			continue
		}
		ev := []string{l10n.Tf("程序：%s", a.Path), l10n.Tf("卸载记录消失于 %s 前后", l.Gone.Local().Format(l10n.T("1 月 2 日 15:04")))}
		if len(l.Dests) > 0 {
			ev = append(ev, l10n.Tf("去向：%s", placesText(l.Dests[:min(len(l.Dests), 5)])))
		}
		out = append(out, apitypes.RiskFinding{ID: "leftover:" + l.App, Kind: "leftover", Level: "info", AppID: l.App, AppName: a.Name, Path: a.Path,
			Title:    l10n.Tf("已卸载的 %s 仍在联网", l.Product),
			Detail:   l10n.Tf("%s · 最近一次 %s", a.Name, l.Last.Local().Format(l10n.T("1 月 2 日 15:04"))),
			Evidence: ev,
			Advice:   l10n.T("软件卸载后，它的后台服务、更新程序或计划任务仍在运行。可在「服务」「任务计划程序」和「设置 → 应用 → 启动」中找到并删除它，或在 Trafend 中拒绝它联网。")})
	}
	return out
}
