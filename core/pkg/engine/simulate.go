package engine

import (
	"fmt"
	"sync/atomic"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Scenarios for trying Trafend out by hand in dev mode ("模拟联网"): each
// makes one app connect to one place, through the simulated interception
// layer, so it is decided like real traffic.
var simScenarios = []apitypes.SimScenario{
	{Key: "new-app", Label: l10n.N("一个没见过的新应用联网")},
	{Key: "telegram", Label: l10n.N("Telegram 联网（新应用）")},
	{Key: "notion", Label: l10n.N("Notion 联网（新应用）")},
	{Key: "chrome", Label: l10n.N("Chrome 打开 GitHub")},
	{Key: "ads", Label: l10n.N("Chrome 加载广告")},
	{Key: "malware", Label: l10n.N("Safari 打开恶意网站")},
	{Key: "adult", Label: l10n.N("Safari 打开成人网站")},
	{Key: "bypass", Label: l10n.N("应用绕过 DNS 直连 IP")},
	{Key: "agent", Label: l10n.N("Claude Code 干了一轮活")},
}

// simAgent is the "agent" scenario: Claude Code and what it starts, and
// where each goes. The last one is outside the usual places.
var simAgent = []struct {
	app    platform.SimApp
	domain string
}{
	{platform.SimApp{Path: "/Users/me/.local/bin/claude"}, "api.anthropic.com"},
	{platform.SimApp{Path: "/Users/me/.local/bin/claude"}, "api.anthropic.com"},
	{platform.SimApp{Path: "/Users/me/.local/bin/claude"}, "http-intake.logs.us5.datadoghq.com"},
	{platform.SimApp{Path: "/opt/homebrew/bin/node"}, "registry.npmjs.org"},
	{platform.SimApp{Path: "/opt/homebrew/bin/node"}, "registry.npmjs.org"},
	{platform.SimApp{Path: "/usr/bin/git"}, "github.com"},
	{platform.SimApp{Path: "/usr/bin/curl"}, "paste.example.net"},
}

var simSeq atomic.Int32

func (e *Engine) simulator() (*platform.Simulator, error) {
	s, ok := e.icpt.(*platform.Simulator)
	if !ok {
		return nil, apiError("unsupported", "%s", l10n.T("模拟联网只在开发模式下可用"))
	}
	return s, nil
}

// sayScenarios returns simScenarios in the language in use.
func sayScenarios() []apitypes.SimScenario {
	out := make([]apitypes.SimScenario, len(simScenarios))
	for i, sc := range simScenarios {
		sc.Label = l10n.T(sc.Label)
		out[i] = sc
	}
	return out
}

// simulate runs one scenario.
func (e *Engine) simulate(key string) (string, error) {
	s, err := e.simulator()
	if err != nil {
		return "", err
	}
	chrome := platform.DefaultSimApps[1]
	safari := platform.DefaultSimApps[0]
	listed := func(cat, fallback string) string {
		if d := e.lists.Sample(cat); d != "" {
			return d
		}
		return fallback
	}
	var app platform.SimApp
	var domain string
	switch key {
	case "new-app":
		n := simSeq.Add(1)
		app = platform.SimApp{Path: fmt.Sprintf("/Users/me/Downloads/Test App %d.app/Contents/MacOS/Test App %d", n, n),
			SigningID: fmt.Sprintf("com.example.testapp%d", n), TeamID: "TESTTEAM01"}
		domain = "api.example.org"
	case "telegram":
		app = platform.SimApp{Path: "/Applications/Telegram.app/Contents/MacOS/Telegram", SigningID: "ru.keepcoder.Telegram", TeamID: "6N38VWS5BX"}
		domain = "api.telegram.org"
	case "notion":
		app = platform.SimApp{Path: "/Applications/Notion.app/Contents/MacOS/Notion", SigningID: "notion.id", TeamID: "LBQJ96FQ8D"}
		domain = "www.notion.so"
	case "chrome":
		app, domain = chrome, "github.com"
	case "ads":
		app, domain = chrome, listed(apitypes.ListAds, "googleads.g.doubleclick.net")
	case "malware":
		app, domain = safari, listed(apitypes.ListMalware, "malware.testing.google.test")
	case "adult":
		app, domain = safari, listed(apitypes.ListAdult, "pornhub.com")
	case "bypass":
		app, domain = chrome, "8.8.8.8"
	case "agent":
		for _, x := range simAgent {
			s.SetAgent(x.app.Path, "claude")
		}
		for _, x := range simAgent {
			s.Inject(x.app, x.domain)
		}
		return "paste.example.net", nil
	default:
		return "", apiError("bad_params", "unknown scenario %q", key)
	}
	s.Inject(app, domain)
	return domain, nil
}
