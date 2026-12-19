package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/lists"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// apiError is returned to clients with a code.
func apiError(code, format string, args ...any) *apitypes.Error {
	return &apitypes.Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

func decode[T any](params json.RawMessage) (T, error) {
	var v T
	if len(params) == 0 || string(params) == "null" {
		return v, nil
	}
	d := json.NewDecoder(strings.NewReader(string(params)))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return v, apiError("bad_params", "%v", err)
	}
	return v, nil
}

// numbers decoded with UseNumber become json.Number; settings want
// float64 like plain JSON.
func plainValue(v any) any {
	if n, ok := v.(json.Number); ok {
		f, _ := n.Float64()
		return f
	}
	return v
}

// Handle answers one API method (design §6).
func (e *Engine) Handle(ctx context.Context, method string, params json.RawMessage) (any, error) {
	switch method {
	case apitypes.MStatus:
		return e.Status(), nil

	case apitypes.MPause:
		p, err := decode[struct {
			Minutes int  `json:"minutes"`
			Full    bool `json:"full"`
		}](params)
		if err != nil {
			return nil, err
		}
		if p.Full {
			if err := e.StopInterception(time.Duration(p.Minutes) * time.Minute); err != nil {
				return nil, err
			}
			return e.Status(), nil
		}
		e.Pause(time.Duration(p.Minutes) * time.Minute)
		return e.Status(), nil
	case apitypes.MResume:
		e.Resume()
		if err := e.StartInterception(); err != nil {
			return nil, apiError("restart_failed", "%s", l10n.Tf("无法恢复拦截：%v", err))
		}
		return e.Status(), nil
	case apitypes.MLearnStop:
		e.StopLearning()
		return e.Status(), nil
	case apitypes.MLang:
		p, err := decode[struct {
			Lang string `json:"lang"`
		}](params)
		if err != nil {
			return nil, err
		}
		e.SetLang(p.Lang)
		return nil, nil
	case apitypes.MLearnSet:
		p, err := decode[struct {
			Minutes int `json:"minutes"`
		}](params)
		if err != nil {
			return nil, err
		}
		if p.Minutes <= 0 {
			e.StopLearning()
		} else {
			e.Learn(time.Duration(min(p.Minutes, 7*24*60)) * time.Minute)
		}
		return e.Status(), nil

	case apitypes.MSettings:
		p, err := decode[struct {
			AppID string `json:"appId"`
		}](params)
		if err != nil {
			return nil, err
		}
		if p.AppID != "" {
			a, ok := e.apps.Get(p.AppID)
			if !ok {
				return nil, apiError("not_found", "no app %q", p.AppID)
			}
			return e.cfg.List(a.Overrides, true), nil
		}
		return e.cfg.List(nil, false), nil
	case apitypes.MSettingSet:
		p, err := decode[apitypes.SetSetting](params)
		if err != nil {
			return nil, err
		}
		v := plainValue(p.Value)
		if p.AppID != "" {
			nv, err := config.Coerce(p.Key, v)
			if err != nil {
				return nil, apiError("bad_value", "%v", err)
			}
			a, ok := e.apps.Update(p.AppID, func(a *apitypes.App) {
				if a.Overrides == nil {
					a.Overrides = map[string]any{}
				}
				a.Overrides[p.Key] = nv
			})
			if !ok {
				return nil, apiError("not_found", "no app %q", p.AppID)
			}
			return a, nil
		}
		if err := e.cfg.Set(p.Key, v); err != nil {
			return nil, apiError("bad_value", "%v", err)
		}
		if p.Key == config.DevMode && e.cfg.Bool(config.DevMode, nil) {
			e.devModeOn()
		}
		if p.Key == config.RiskEnabled || p.Key == config.RiskAlerts {
			e.tasks.Go("risk.now", func(ctx context.Context) error {
				e.runRisk(ctx)
				e.bus.Publish(apitypes.TRisk, "report", e.riskReport()) // also when switched off
				return nil
			})
		}
		return e.cfg.List(nil, false), nil
	case apitypes.MSettingReset:
		p, err := decode[struct {
			Key   string `json:"key"`
			AppID string `json:"appId"`
		}](params)
		if err != nil {
			return nil, err
		}
		if p.AppID != "" {
			a, ok := e.apps.Update(p.AppID, func(a *apitypes.App) { delete(a.Overrides, p.Key) })
			if !ok {
				return nil, apiError("not_found", "no app %q", p.AppID)
			}
			return a, nil
		}
		if err := e.cfg.Reset(p.Key); err != nil {
			return nil, err
		}
		return e.cfg.List(nil, false), nil
	case apitypes.MPreset:
		p, err := decode[struct {
			Preset string `json:"preset"`
		}](params)
		if err != nil {
			return nil, err
		}
		if err := e.cfg.Set(config.Preset, p.Preset); err != nil {
			return nil, apiError("bad_value", "%v", err)
		}
		return e.cfg.List(nil, false), nil

	case apitypes.MApps:
		return e.appStats()
	case apitypes.MAppDetail:
		p, err := decode[struct {
			ID string `json:"id"`
		}](params)
		if err != nil {
			return nil, err
		}
		a, ok := e.apps.Get(p.ID)
		if !ok {
			return nil, apiError("not_found", "no app %q", p.ID)
		}
		d, err := e.netlog.Detail(a)
		d.Pending = e.prompts.Pending(a.ID)
		return d, err
	case apitypes.MAppSetState:
		p, err := decode[struct {
			ID    string            `json:"id"`
			State apitypes.AppState `json:"state"`
		}](params)
		if err != nil {
			return nil, err
		}
		if p.State != apitypes.Allowed && p.State != apitypes.Denied && p.State != apitypes.Undecided {
			return nil, apiError("bad_value", "state must be allow, deny or undecided")
		}
		a, ok := e.apps.SetState(p.ID, p.State)
		if !ok {
			return nil, apiError("not_found", "no app %q", p.ID)
		}
		return a, nil
	case apitypes.MAppForget:
		p, err := decode[struct {
			ID string `json:"id"`
		}](params)
		if err != nil {
			return nil, err
		}
		if !e.apps.Forget(p.ID) {
			return nil, apiError("not_found", "cannot forget %q", p.ID)
		}
		return true, nil

	case apitypes.MAppBlockSite:
		p, err := decode[struct {
			ID     string `json:"id"`
			Domain string `json:"domain"`
			Block  bool   `json:"block"`
		}](params)
		if err != nil {
			return nil, err
		}
		site := lists.Normalize(p.Domain)
		if site == "" {
			return nil, apiError("bad_params", "%s", l10n.Tf("域名无效：%q", p.Domain))
		}
		a, ok := e.apps.Update(p.ID, func(a *apitypes.App) {
			a.BlockedSites = slices.DeleteFunc(a.BlockedSites, func(s string) bool { return s == site })
			if p.Block {
				a.BlockedSites = append(a.BlockedSites, site)
				slices.Sort(a.BlockedSites)
			}
		})
		if !ok {
			return nil, apiError("not_found", "no app %q", p.ID)
		}
		e.resolver.Flush() // cached answers must not skip the new rule
		return a, nil

	case apitypes.MPrompts:
		return e.prompts.List(), nil
	case apitypes.MPromptAnswer:
		p, err := decode[struct {
			ID       string `json:"id"`
			Decision string `json:"decision"`
		}](params)
		if err != nil {
			return nil, err
		}
		if err := e.prompts.Answer(p.ID, p.Decision); err != nil {
			return nil, apiError("not_found", "%v", err)
		}
		return true, nil

	case apitypes.MTrustList:
		return e.trustList(), nil
	case apitypes.MTrustSet:
		p, err := decode[struct {
			Signer string `json:"signer"`
			Trust  bool   `json:"trust"`
		}](params)
		if err != nil || p.Signer == "" {
			return nil, apiError("bad_value", "signer required")
		}
		return e.setTrust(p.Signer, p.Trust), nil

	case apitypes.MNetEnv, apitypes.MNetEnvSetType:
		return e.handleNetEnv(method, params)
	case apitypes.MRiskGet:
		return e.riskReport(), nil
	case apitypes.MRiskAck:
		p, err := decode[struct {
			ID string `json:"id"`
			OK bool   `json:"ok"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.ackRisk(p.ID, p.OK), nil
	case apitypes.MAgentSessions:
		p, err := decode[struct {
			Range string `json:"range"`
		}](params)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		from := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
		if p.Range == "7d" {
			from = from.AddDate(0, 0, -6)
		}
		s, err := e.netlog.Sessions(from, e.modelHost)
		if err != nil {
			return nil, apiError("internal", "%v", err)
		}
		return s, nil
	case apitypes.MAppBehavior:
		p, err := decode[struct {
			AppID string `json:"appId"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.appBehavior(p.AppID), nil
	case apitypes.MPrivacyGet:
		return e.privacyReport(), nil
	case apitypes.MPrivacyScan:
		return e.ScanPrivacy(), nil
	case apitypes.MPrivacyAck:
		p, err := decode[struct {
			ID string `json:"id"`
			OK bool   `json:"ok"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.ackPrivacy(p.ID, p.OK), nil
	case apitypes.MExposureGet, apitypes.MExposureScan, apitypes.MExposureAck:
		return e.exposureCall(method, params)
	case apitypes.MCapAccess, apitypes.MTelemetryGet, apitypes.MTelemetrySet:
		return e.handleExtras(method, params)
	case apitypes.MSummary:
		all := e.apps.List()
		s, err := e.netlog.Summary(all)
		if err == nil {
			s.DNS = e.dnsSummary()
		}
		return s, err
	case apitypes.MFlow:
		p, err := decode[struct {
			Live   bool `json:"live"`
			Replay bool `json:"replay"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.netlog.Flow(p.Live, p.Replay)
	case apitypes.MHourly:
		p, err := decode[struct {
			From  time.Time `json:"from"`
			To    time.Time `json:"to"`
			AppID string    `json:"appId"`
		}](params)
		if err != nil {
			return nil, err
		}
		if p.To.IsZero() {
			p.To = time.Now()
		}
		if p.From.IsZero() || p.To.Sub(p.From) > 366*24*time.Hour {
			p.From = p.To.Add(-24 * time.Hour)
		}
		return e.netlog.Hourly(p.From, p.To, p.AppID)
	case apitypes.MLog:
		q, err := decode[apitypes.LogQuery](params)
		if err != nil {
			return nil, err
		}
		return e.netlog.Query(q)
	case apitypes.MLogClear:
		return true, e.netlog.Clear()
	case apitypes.MHistoryUsage:
		return e.netlog.Usage()

	case apitypes.MListsInfo:
		return e.lists.Info(), nil
	case apitypes.MListsUpdate:
		err := e.lists.Update(ctx)
		e.resolver.Flush()
		e.publishStatus()
		if err != nil {
			return e.lists.Info(), apiError("partial", "%v", err)
		}
		return e.lists.Info(), nil
	case apitypes.MAllowDomain:
		p, err := decode[struct {
			Domain string `json:"domain"`
			Allow  bool   `json:"allow"`
		}](params)
		if err != nil {
			return nil, err
		}
		if lists.Normalize(p.Domain) == "" {
			return nil, apiError("bad_value", "domain is empty")
		}
		e.lists.AllowDomain(p.Domain, p.Allow)
		data, _ := json.Marshal(e.lists.UserAllowed())
		e.apps.SetKV("allowedDomains", string(data))
		e.resolver.Flush()
		return e.lists.UserAllowed(), nil
	case apitypes.MAllowedDomain:
		out := e.lists.UserAllowed()
		slices.Sort(out)
		return out, nil
	case apitypes.MDNSFlush:
		e.resolver.Flush()
		return true, nil
	case apitypes.MSelfCheck:
		return e.RunSelfCheck(ctx), nil
	case apitypes.MDiagnostics:
		return e.Diagnostics(), nil
	case apitypes.MDiagnose:
		p, err := decode[struct {
			ID    string `json:"id"`
			AppID string `json:"appId"` // "" every app
		}](params)
		if err != nil {
			return nil, err
		}
		return e.Diagnose(ctx, p.ID, p.AppID), nil
	case apitypes.MSimScenarios:
		if _, err := e.simulator(); err != nil {
			return []apitypes.SimScenario{}, nil
		}
		return sayScenarios(), nil
	case apitypes.MSimulate:
		p, err := decode[struct {
			Key string `json:"key"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.simulate(p.Key)
	}
	if res, ok, err := e.handleTimed(method, params); ok {
		return res, err
	}
	return nil, apiError("unknown_method", "unknown method %q", method)
}

// appStats lists every app with today's numbers; system placeholders
// without traffic are left out.
func (e *Engine) appStats() ([]apitypes.AppStats, error) {
	all := e.apps.List()
	now := time.Now()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	stats, err := e.netlog.AppStats(day, all)
	if err != nil {
		return nil, err
	}
	out := stats[:0]
	for _, s := range stats {
		if s.ID == "trafend" || (s.System && s.Conns == 0 && s.ID != "system") || (s.ID == "unknown" && s.Conns == 0) {
			continue
		}
		s.Pending = e.prompts.Pending(s.ID)
		if s.State == apitypes.Undecided {
			if allow, ok := e.runs.get(s.ID, nil); ok {
				s.RunChoice = map[bool]string{true: "allow", false: "deny"}[allow]
			}
		}
		out = append(out, s)
	}
	return out, nil
}
