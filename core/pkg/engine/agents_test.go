package engine

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// TestAgentSessions: everything an agent starts is one session, its
// places sorted, the odd one counted and first.
func TestAgentSessions(t *testing.T) {
	e, _, c := start(t)
	ctx := context.Background()
	if err := c.Call(ctx, apitypes.MSettingSet, map[string]any{"key": "filter.newApps", "value": "allow"}, nil); err != nil {
		t.Fatal(err)
	}
	agent := &platform.AgentRef{Kind: "claude", PID: 900, StartTime: 1}
	procs := map[string]*platform.Process{
		"claude": {PID: 900, StartTime: 1, Path: "/Users/me/.local/bin/claude", Agent: agent},
		"node":   {PID: 901, StartTime: 2, Path: "/opt/homebrew/bin/node", Agent: agent},
		"curl":   {PID: 902, StartTime: 3, Path: "/usr/bin/curl", Agent: agent},
		"other":  {PID: 950, StartTime: 1, Path: "/usr/local/bin/other"},
	}
	for i, x := range []struct{ proc, host string }{
		{"claude", "api.anthropic.com"}, {"claude", "api.anthropic.com"}, {"claude", "http-intake.logs.us5.datadoghq.com"},
		{"node", "registry.npmjs.org"}, {"curl", "paste.example.net"}, {"other", "example.org"},
	} {
		e.Handler().NewFlow(platform.Flow{ID: uint64(10 + i), Protocol: "tcp", Remote: netip.MustParseAddrPort("203.0.113.7:443"), RemoteHost: x.host, Proc: procs[x.proc]})
	}
	var ss []apitypes.AgentSession
	if err := c.Call(ctx, apitypes.MAgentSessions, map[string]string{"range": "today"}, &ss); err != nil {
		t.Fatal(err)
	}
	if len(ss) != 1 {
		t.Fatalf("sessions: %+v", ss)
	}
	s := ss[0]
	if s.Name != "Claude Code" || s.Conns != 5 || s.Other != 1 || len(s.Programs) != 3 || time.Since(s.Started) > time.Minute {
		t.Errorf("session: %+v", s)
	}
	want := map[string]string{"paste.example.net": "other", "api.anthropic.com": "model", "http-intake.logs.us5.datadoghq.com": "report", "registry.npmjs.org": "registry"}
	for _, p := range s.Places {
		if want[p.Dest] != p.Place {
			t.Errorf("%s: %s", p.Dest, p.Place)
		}
		if p.Dest == "api.anthropic.com" && (p.Vendor != "official" || p.AppID == "") {
			t.Errorf("model place: %+v", p)
		}
	}
	if s.Places[0].Dest != "paste.example.net" {
		t.Errorf("the odd place is not first: %+v", s.Places)
	}
	var page apitypes.LogPage
	if err := c.Call(ctx, apitypes.MLog, apitypes.LogQuery{Session: s.ID}, &page); err != nil || page.Total != 5 {
		t.Errorf("session log: %d %v", page.Total, err)
	}
}
