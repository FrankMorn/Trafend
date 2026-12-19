package verdict

import (
	"trafend.local/core/internal/apps"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Rules the user set on time and on the network, checked right after the
// app's own switch. They come before everything that allows, so a period
// the user forbade holds even for an app set to 始终允许: the app is
// allowed in general and not in that period. Only connections are
// stopped; lookups pass, so nothing stale stays in the DNS cache when the
// period ends. System components are left alone: their services share
// processes, and stopping one would stop the others with it.

// timedExempt: subjects these rules never touch.
func timedExempt(s *Subject) bool {
	return s.Kind != "flow" || s.App.System || s.App.ID == apps.UnknownID || s.App.ID == apps.SystemID
}

// 3a. The app's schedule forbids connecting now.
func decideSchedule(p *Pipeline, s *Subject) (Result, bool) {
	if p.Schedule == nil || timedExempt(s) {
		return Result{}, false
	}
	if why, blocked := p.Schedule(s.App); blocked {
		return block(apitypes.DeciderSchedule, why)
	}
	return Result{}, false
}

// 3b. Paused on a metered network.
func decideMetered(p *Pipeline, s *Subject) (Result, bool) {
	if p.Metered == nil || timedExempt(s) || !p.Metered(s.App) {
		return Result{}, false
	}
	return block(apitypes.DeciderMetered, l10n.T("计费网络，已暂停"))
}
