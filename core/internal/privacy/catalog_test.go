package privacy

import (
	"testing"

	"trafend.local/core/internal/catalog"
)

// TestLoadCatalog: the software list from the catalog is checked before
// use; order is kept (the first match wins).
func TestLoadCatalog(t *testing.T) {
	defer LoadCatalog(catalog.Builtin().Files["privacy.json"])
	for _, bad := range []string{
		`{}`,
		`{"kinds":{"远程控制":{"sees":"x","advice":"y"}},"vendors":[{"name":"A","kind":"远程控制","group":"remote","level":"alert","marks":["A"]}],"interceptors":["x"]}`,
		`{"kinds":{},"vendors":[{"name":"A","kind":"远程控制","group":"remote","level":"alert","marks":["a"]}],"interceptors":["x"]}`,
		`{"kinds":{"远程控制":{"sees":"x","advice":"y"}},"vendors":[{"name":"A","kind":"远程控制","group":"other","level":"alert","marks":["a"]}],"interceptors":["x"]}`,
	} {
		if LoadCatalog([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if len(pc().vendors) < 50 || pc().vendors[0].name == "" {
		t.Fatalf("built-in software list replaced: %d", len(pc().vendors))
	}
}

// TestMarksMissOrdinarySoftware: marks are substrings, so none may hit
// the paths, services or signers of everyday software.
func TestMarksMissOrdinarySoftware(t *testing.T) {
	for _, s := range []string{
		`C:\Windows\System32\svchost.exe`, `C:\Windows\explorer.exe`, "Microsoft Windows", "Microsoft Corporation",
		`C:\Program Files\Google\Chrome\Application\chrome.exe`, "Google LLC", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Mozilla Firefox\firefox.exe`, "Mozilla Corporation", `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`,
		`C:\Users\me\AppData\Local\Programs\Microsoft VS Code\Code.exe`, `C:\Program Files\Git\mingw64\bin\git.exe`,
		`C:\Program Files\nodejs\node.exe`, `C:\Program Files\Docker\Docker\Docker Desktop.exe`, "Docker Inc",
		`C:\Program Files (x86)\Steam\steam.exe`, "Valve Corp.", `C:\Users\me\AppData\Roaming\Zoom\bin\Zoom.exe`, "Zoom Video Communications, Inc.",
		`C:\Program Files\Tencent\WeChat\WeChat.exe`, "Tencent Technology(Shenzhen) Company Limited", `C:\Users\me\AppData\Local\LINE\bin\LineLauncher.exe`,
		"LINE Corporation", "LY Corporation", `C:\Program Files\Slack\slack.exe`, `C:\Users\me\AppData\Local\Discord\app-1.0\Discord.exe`,
		`C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe`, "Adobe Inc.", "NVIDIA Corporation", `C:\Program Files\NVIDIA Corporation\NVIDIA app\CEF\NVIDIA app.exe`,
		"Intel(R) pGFX", "Intel Corporation", "Realtek Semiconductor Corp.", "Advanced Micro Devices, Inc.", "Dropbox, Inc", `C:\Program Files\Microsoft OneDrive\OneDrive.exe`,
		`C:\Program Files\JustSystems\ATOK\ATOK.exe`, "JustSystems Corporation", "Google Japanese Input", "Rakuten Group, Inc.", "Sony Corporation",
		"NEC Personal Computers, Ltd.", "FUJITSU CLIENT COMPUTING LIMITED", "Dynabook Inc.", "Panasonic Connect Co., Ltd.", "Canon Inc.", "SEIKO EPSON Corporation",
		"Brother Industries, Ltd.", "Lenovo", "Lenovo (Beijing) Limited", "HP Inc.", "Dell Inc", "ASUSTeK Computer Inc.", "Huawei Device Co., Ltd.",
		"Logitech", "Apple Inc.", `C:\Program Files\Apple Software Update\SoftwareUpdate.exe`, "Spotify AB", "Python Software Foundation",
		`C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0\WindowsTerminal.exe`, "Kingsoft Office Software", "Baidu Online Network Technology (Beijing) Co., Ltd",
		"Alibaba (China) Network Technology Co.,Ltd.", "ByteDance Ltd.", "Beijing Feishu Technology Co., Ltd.", "Kakao Corp.", "NAVER Corp.",
		"Cloudflare, Inc.", "Tailscale Inc.", "OpenVPN Inc.", "WireGuard LLC", "Anthropic, PBC", "OpenAI OpCo, LLC",
	} {
		if v, ok := match(s); ok {
			t.Errorf("%q is taken for %s", s, v.name)
		}
	}
}

// TestPluginRoots: a Korean banking plugin's root is told apart from
// HTTPS inspection.
func TestPluginRoots(t *testing.T) {
	if !pluginRoot("WIZVERA-CA-SHA2 WIZVERA") || pluginRoot("ESET SSL Filter CA") {
		t.Fatal("plugin roots")
	}
	if known, _ := interceptor("WIZVERA-CA-SHA2"); known {
		t.Fatal("a plugin root taken for HTTPS inspection")
	}
	if known, av := interceptor("ESET SSL Filter CA"); !known || !av {
		t.Fatal("ESET is antivirus HTTPS scanning")
	}
}
