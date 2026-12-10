package privacy

import (
	"context"
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/netlog"
	"trafend.local/core/pkg/apitypes"
)

func TestMatch(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Program Files\Sangfor\EDR\agent\bin\edr_agent.exe`:    "深信服 EDR / aES",
		`C:\Program Files (x86)\Oray\SunLogin\SunloginClient.exe`: "向日葵",
		`C:\Program Files\TEC Solutions\IP-guard\winrdlv3.exe`:    "IP-guard",
		`C:\Program Files\Google\Chrome\Application\chrome.exe`:   "",
		`C:\tools\testagent.exe`:                                  "",
	} {
		v, ok := match(in)
		if (want == "") == ok || (ok && v.name != want) {
			t.Errorf("match(%q) = %q, %v", in, v.name, ok)
		}
	}
}

func TestCheck(t *testing.T) {
	r := Check(context.Background(), Inputs{
		System: System{
			Items:   []Item{{Name: "TeramindAgent", Display: "Teramind Agent", Path: `C:\Program Files\Teramind\tmagent.exe`, Service: true, Running: true}},
			Managed: Managed{MDM: "Microsoft Intune"},
		},
		Apps: []apitypes.App{{ID: "x", Name: "Helper", Path: `C:\Users\a\AppData\Roaming\x\helper.exe`},
			{ID: "c", Name: "Chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`}},
		Habits: []netlog.Habit{
			{App: apitypes.App{ID: "x", Name: "Helper", Path: `C:\Users\a\AppData\Roaming\x\helper.exe`}, Out: 300 << 20, In: 2 << 20, Conns: 288,
				NightOut: 90 << 20, Beacon: "203.0.113.9", BeaconGap: 5 * time.Minute, BeaconN: 288},
			{App: apitypes.App{ID: "c", Name: "Chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`}, Out: 900 << 20, In: 10 << 20},
		},
		Probes: []Probe{{Host: "www.baidu.com", Issuer: "Sangfor AC Root CA"}, {Host: "www.qq.com", Issuer: "DigiCert", Public: true}},
	})
	got := map[string]apitypes.PrivacyFinding{}
	for _, f := range r.Findings {
		got[f.ID] = f
	}
	if f, ok := got["sw:Teramind"]; !ok || f.Level != "alert" || !f.Running {
		t.Errorf("Teramind: %+v", f)
	}
	if f := got["https"]; f.Level != "alert" || f.Title != "你的 HTTPS 连接正在被「Sangfor AC Root CA」解密" {
		t.Errorf("https: %+v", f)
	}
	if _, ok := got["mdm"]; !ok {
		t.Error("no MDM")
	}
	if f, ok := got["app:x"]; !ok || len(f.Evidence) < 3 {
		t.Errorf("reporting helper: %+v", f)
	}
	if _, ok := got["app:c"]; ok {
		t.Error("Chrome uploading is ordinary")
	}
	if r.Findings[0].Level != "alert" {
		t.Error("alerts first")
	}
}

func TestKernel(t *testing.T) {
	info := func(p string) (string, string, string) {
		switch {
		case strings.Contains(p, "edr"):
			return "Sangfor Technologies Inc.", "", "Sangfor"
		case strings.Contains(p, "wd"):
			return "", "", "Microsoft Corporation"
		}
		return "", "", ""
	}
	r := Check(context.Background(), Inputs{FileInfo: info, System: System{Kernel: []Hook{
		{Kind: "file", Name: "WdFilter", Path: `C:\Windows\system32\drivers\wd\WdFilter.sys`, Altitude: 328010},
		{Kind: "file", Name: "sfedrflt", Path: `C:\Windows\system32\drivers\edrflt.sys`, Altitude: 385300},
		{Kind: "file", Name: "sysdiag", Display: "Huorong Network Security Core Kext", Path: `C:\Windows\system32\drivers\sysdiag.sys`, Altitude: 324600},
		{Kind: "file", Name: "oddmon", Path: `C:\Windows\system32\drivers\oddmon.sys`, Altitude: 370000},
		{Kind: "net", Name: "INSECURE_NPCAP", Display: "@oem118.inf,%npf%;Npcap Packet Driver (NPCAP)"},
		{Kind: "wfp", Name: "WinDivert", Count: 4},
	}}})
	got := map[string]apitypes.PrivacyFinding{}
	for _, f := range r.Findings {
		got[f.ID] = f
	}
	if f, ok := got["sw:深信服的管控组件"]; !ok || !strings.Contains(strings.Join(f.Evidence, " "), "监视文件操作") {
		t.Errorf("Sangfor by signer: %+v", got)
	}
	if f := got["kernel"]; len(f.Evidence) != 1 || !strings.Contains(f.Evidence[0], "oddmon") {
		t.Errorf("unknown: %+v", f)
	}
	if f := got["kernel-av"]; len(f.Evidence) != 2 {
		t.Errorf("av/npcap: %+v", f)
	}
}
