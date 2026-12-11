package status

import (
	"strings"
	"testing"

	"trafend.local/core/pkg/apitypes"
)

func healthy() Inputs {
	return Inputs{ListsReady: true, UpstreamOK: true, UpstreamName: "x", SelfCheck: "ok",
		Platform: "windivert", Intercepting: true, AskNewApps: true}
}

func module(s apitypes.Status, name string) apitypes.ModuleStatus {
	for _, m := range s.Modules {
		if m.Name == name {
			return m
		}
	}
	return apitypes.ModuleStatus{}
}

func TestCompute(t *testing.T) {
	s := Compute(healthy())
	if s.Level != apitypes.Green || !s.Protecting {
		t.Fatalf("healthy: %v %q", s.Level, s.Text)
	}

	in := healthy()
	in.ListsProblem = "拦截列表已经 9 天没更新成功"
	s = Compute(in)
	if s.Level != apitypes.Yellow || !strings.HasPrefix(s.Text, in.ListsProblem) || !s.Protecting {
		t.Errorf("stale lists: %v %q protecting=%v", s.Level, s.Text, s.Protecting)
	}
	if m := module(s, "lists"); m.Level != apitypes.Yellow || m.Text != in.ListsProblem {
		t.Errorf("lists module: %+v", m)
	}

	in = healthy()
	in.FailOpens = 2
	s = Compute(in)
	if s.Level != apitypes.Yellow || !strings.Contains(s.Text, "卡住过 2 次") {
		t.Errorf("fail-opens: %v %q", s.Level, s.Text)
	}
	if m := module(s, "firewall"); m.Level != apitypes.Yellow {
		t.Errorf("firewall module: %+v", m)
	}

	// a worse problem still decides the sentence
	in.Problem = "应用防火墙停止了"
	if s = Compute(in); s.Level != apitypes.Red {
		t.Errorf("problem with fail-opens: %v %q", s.Level, s.Text)
	}
}
