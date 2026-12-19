package verdict

import (
	"trafend.local/core/internal/config"
	"trafend.local/core/internal/telemetry"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 6b. Telemetry the user chose to block, vendor by vendor ("拦截遥测"),
// for the domain and every CNAME. Only addresses on the catalog's list.
func decideTelemetry(p *Pipeline, s *Subject) (Result, bool) {
	if s.Domain == "" {
		return Result{}, false
	}
	set := p.Config.String(config.TelemetryBlock, nil)
	if set == "" {
		return Result{}, false
	}
	on := telemetry.Parse(set)
	for _, d := range append([]string{s.Domain}, s.CNAMEs...) {
		id, m, ok := telemetry.Match(d)
		if !ok || !on[id] || (p.Lists != nil && p.Lists.Exempt(d)) {
			continue
		}
		name := id
		if v, ok := telemetry.VendorByID(id); ok {
			name = l10n.T(v.Name)
		}
		return Result{apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderList, Text: l10n.Tf("遥测（%s）", name),
			List: apitypes.ListTelemetry, Domain: m}}, true
	}
	return Result{}, false
}
