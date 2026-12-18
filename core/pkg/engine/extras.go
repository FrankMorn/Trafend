package engine

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
)

// extrasState holds what the camera and microphone record, the telemetry
// report and the leftover watch keep between calls.
type extrasState struct {
	mu       sync.Mutex
	capAt    time.Time
	cap      apitypes.CapReport
	unsigned map[string]bool // program path → no signature (checking costs)
	telAt    time.Time
	tel      apitypes.TelemetryReport
	installs map[string]risk.Install // app ID → the product it was seen in
}

// handleExtras answers the camera and microphone and the telemetry
// methods.
func (e *Engine) handleExtras(method string, params json.RawMessage) (any, error) {
	switch method {
	case apitypes.MCapAccess:
		return e.capReport(time.Now()), nil
	case apitypes.MTelemetryGet:
		return e.telemetryReport(false)
	case apitypes.MTelemetrySet:
		p, err := decode[struct {
			Vendors []string `json:"vendors"`
			On      bool     `json:"on"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.setTelemetry(p.Vendors, p.On)
	}
	return nil, apiError("unknown_method", "unknown method %q", method)
}

// extraFindings adds to an analysis what the camera and microphone record
// and the uninstalled software say, like its own findings.
func (e *Engine) extraFindings(ctx context.Context, in risk.Inputs, out *risk.Output) {
	var fs []apitypes.RiskFinding
	fs = append(fs, risk.CaptureFindings(e.captures(in.Now), in.Alerts)...)
	if ctx.Err() == nil {
		fs = append(fs, e.leftovers(in)...)
	}
	alerts := e.cfg.String(config.RiskAlerts, nil)
	for _, f := range fs {
		if f.Level == "info" && alerts == "few" {
			continue
		}
		out.Findings = append(out.Findings, f)
		if f.AppID != "" {
			b, ok := out.Behavior[f.AppID]
			if !ok {
				b = apitypes.AppBehavior{AppID: f.AppID}
			}
			b.Findings = append(b.Findings, f)
			out.Behavior[f.AppID] = b
		}
	}
	slices.SortStableFunc(out.Findings, func(x, y apitypes.RiskFinding) int {
		if x.Level != y.Level {
			if x.Level == "notice" {
				return -1
			}
			return 1
		}
		return strings.Compare(x.ID, y.ID)
	})
}
