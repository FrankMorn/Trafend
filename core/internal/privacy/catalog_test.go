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

// TestMacMarksMissOrdinarySoftware: the same for Mac apps, their bundle
// IDs and code signatures, including harmless apps from vendors whose
// monitoring products are listed.
func TestMacMarksMissOrdinarySoftware(t *testing.T) {
	for _, s := range []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "com.google.Chrome", "Developer ID Application: Google LLC (EQHXZ8M8AV)",
		"/Applications/Microsoft Word.app/Contents/MacOS/Microsoft Word", "com.microsoft.Word", "Developer ID Application: Microsoft Corporation (UBF8T346G9)",
		"/Applications/zoom.us.app/Contents/MacOS/zoom.us", "us.zoom.xos", "/Applications/Slack.app/Contents/MacOS/Slack", "com.tinyspeck.slackmacgap",
		"/Applications/Visual Studio Code.app/Contents/MacOS/Electron", "com.microsoft.VSCode", "/Applications/iTerm.app/Contents/MacOS/iTerm2", "com.googlecode.iterm2",
		"/Applications/Docker.app/Contents/MacOS/Docker Desktop.app", "com.docker.docker", "/Applications/1Password.app/Contents/MacOS/1Password", "com.1password.1password",
		"/Applications/Tailscale.app/Contents/MacOS/Tailscale", "io.tailscale.ipn.macsys", "/Applications/Little Snitch.app/Contents/MacOS/Little Snitch", "at.obdev.littlesnitch",
		"/opt/homebrew/bin/node", "/opt/homebrew/Cellar/go/1.26.0/libexec/bin/go", "/Applications/Spotify.app/Contents/MacOS/Spotify", "com.spotify.client",
		"/Applications/Dropbox.app/Contents/MacOS/Dropbox", "com.getdropbox.dropbox", "/Applications/Notion.app/Contents/MacOS/Notion", "notion.id",
		"/Applications/Figma.app/Contents/MacOS/Figma", "com.figma.Desktop", "/Applications/Raycast.app/Contents/MacOS/Raycast", "com.raycast.macos",
		"/Applications/WeChat.app/Contents/MacOS/WeChat", "com.tencent.xinWeChat", "/Applications/QQ.app/Contents/MacOS/QQ", "/Applications/DingTalk.app/Contents/MacOS/DingTalk",
		"/Applications/LINE.app/Contents/MacOS/LINE", "jp.naver.line.mac", "/Applications/Lark.app/Contents/MacOS/Lark",
		// harmless products of vendors that also make listed ones
		"/Applications/GoTo Meeting.app/Contents/MacOS/GoTo Meeting", "com.logmein.GoToMeeting", "/Applications/VNC Viewer.app/Contents/MacOS/vncviewer", "com.realvnc.vncviewer",
		"/Applications/Cisco/Cisco Secure Client.app/Contents/MacOS/Cisco Secure Client", "com.cisco.secureclient.gui",
		"/Applications/GlobalProtect.app/Contents/MacOS/GlobalProtect", "com.paloaltonetworks.GlobalProtect.client", "/Applications/Zoho Mail - Desktop.app/Contents/MacOS/Zoho Mail - Desktop", "com.zoho.mail.desktop",
		"/Applications/Splashtop Business.app/Contents/MacOS/Splashtop Business", "com.splashtop.business", "/Applications/Surfshark.app/Contents/MacOS/Surfshark", "com.surfshark.vpnclient.macos",
		"/Applications/Hamachi.app/Contents/MacOS/Hamachi", "/Library/Application Support/LogMeIn Hamachi/bin/hamachid",
	} {
		if v, ok := match(s); ok {
			t.Errorf("%q is taken for %s", s, v.name)
		}
	}
	// and the listed ones are found by their bundle ID or team ID
	for s, want := range map[string]string{
		"Developer ID Application: CrowdStrike Inc. (X9E956P446)": "CrowdStrike Falcon",
		"com.teamviewer.TeamViewer":                                "TeamViewer",
		"/Library/Application Support/JAMF/bin/jamf":              "Jamf",
		"/usr/local/teramind/agent":                                "Teramind",
	} {
		if v, ok := match(s); !ok || v.name != want {
			t.Errorf("%q: got %q, want %s", s, v.name, want)
		}
	}
}

// TestViewersAreNotRemoteControl: the program one uses to control another
// computer is not a sign that this one can be controlled.
func TestViewersAreNotRemoteControl(t *testing.T) {
	for _, s := range []string{
		`C:\Program Files\RealVNC\VNC Viewer\vncviewer.exe`, `C:\Program Files\TightVNC\tvnviewer.exe`, `C:\Program Files\uvnc bvba\UltraVNC\vncviewer.exe`,
		`C:\Program Files (x86)\Splashtop\Splashtop Remote\Client for STB\strwinclt.exe`,
	} {
		if v, ok := match(s); ok {
			t.Errorf("%q is taken for %s", s, v.name)
		}
	}
	for _, s := range []string{`C:\Program Files\RealVNC\VNC Server\vncserver.exe`, `C:\Program Files (x86)\Splashtop\Splashtop Remote\Server\SRServer.exe`} {
		if _, ok := match(s); !ok {
			t.Errorf("%q not found", s)
		}
	}
}
