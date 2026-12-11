package main

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"trafend.local/core/pkg/apitypes"
)

// TestSimulateFromSettings: the dev-mode buttons make a new app ask.
func TestSimulateFromSettings(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	before := len(st.r.prompts)
	h.click("设置")
	h.must("模拟联网（开发模式）")
	st.simulate("new-app")
	time.Sleep(300 * time.Millisecond)
	h.settle()
	st.loadPrompts()
	h.settle()
	if len(st.r.prompts) != before+1 {
		t.Fatalf("prompts %d → %d", before, len(st.r.prompts))
	}
	p := st.r.prompts[len(st.r.prompts)-1]
	if !strings.HasPrefix(p.AppName, "Test App") || p.AppPath == "" {
		t.Fatalf("new prompt %+v", p)
	}
}

// TestAdvancedSettings: ranges, reset, custom DNS, per-app scope switches.
func TestAdvancedSettings(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	h.tt = ui.NewTester(st.view, 1120, 4000) // the whole settings page fits
	h.click("设置")
	for _, s := range []string{"阻止外部设备主动连进来", "阻止不查网址直接连 IP", "阻止访问局域网", "阻止访问互联网", "5–120 秒"} {
		h.must(s)
	}
	if h.has("自定义 DNS 地址") {
		t.Fatal("custom DNS shown while the provider is not custom")
	}
	// out of range: refused before sending, value unchanged
	st.edits["prompt.timeout"] = "3"
	h.settle()
	h.click("保存")
	if got := normalize(mustSetting(t, st, "prompt.timeout").Value); got != 15 {
		t.Fatalf("timeout changed to %v", got)
	}
	st.edits["prompt.timeout"] = "40"
	h.settle()
	h.click("保存")
	h.settle()
	if s := mustSetting(t, st, "prompt.timeout"); normalize(s.Value) != 40 || !s.Changed {
		t.Fatalf("timeout not saved: %+v", s)
	}
	h.must("恢复默认")
	h.click("恢复默认")
	h.settle()
	if s := mustSetting(t, st, "prompt.timeout"); normalize(s.Value) != 15 || s.Changed {
		t.Fatalf("not reset: %+v", s)
	}
	// custom DNS: shown for "custom", a bad address is refused by the core
	st.setSetting("dns.provider", "custom")
	h.settle()
	h.must("自定义 DNS 地址")
	st.setSetting("dns.custom", "http://nope")
	h.settle()
	if v := mustSetting(t, st, "dns.custom").Value; v != "" {
		t.Fatalf("bad DNS address kept: %v", v)
	}
	st.setSetting("dns.custom", "dot://dns.example.com?bootstrap=1.2.3.4")
	h.settle()
	if v := mustSetting(t, st, "dns.custom").Value; v != "dot://dns.example.com?bootstrap=1.2.3.4" {
		t.Fatalf("good DNS address refused: %v", v)
	}
	st.setSetting("dns.provider", "cloudflare")
	h.settle()
	// the scope switches are offered per app
	if len(st.r.apps) == 0 {
		t.Fatal("no apps")
	}
	st.openApp(st.r.apps[0].ID)
	h.settle()
	h.must("只对这个应用")
	h.must("阻止访问局域网")
}

func mustSetting(t *testing.T, st *state, key string) apitypes.Setting {
	t.Helper()
	s, ok := st.setting(key)
	if !ok {
		t.Fatalf("no setting %s", key)
	}
	return s
}
