package known

import (
	"os"
	"path/filepath"
	"testing"

	"trafend.local/core/internal/catalog"
)

func TestAgentOf(t *testing.T) {
	for _, c := range []struct {
		path, cmd, want string
	}{
		{`C:\Users\a\.local\bin\claude.exe`, "", "claude"},
		{`C:\Users\a\.local\bin\claude.exe.old.1796862001606.34360`, "", "claude"},
		{`C:\Users\a\AppData\Roaming\npm\node_modules\@openai\codex\vendor\x86_64-pc-windows-msvc\codex\codex.exe`, "", "codex"},
		{`C:\Program Files\nodejs\node.exe`, `node C:\Users\a\AppData\Roaming\npm\node_modules\@google\gemini-cli\dist\index.js`, "gemini"},
		{"/opt/homebrew/bin/node", "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js", "claude"},
		{`C:\Program Files\nodejs\node.exe`, `node server.js`, ""},
		{`C:\Users\a\Downloads\claude.exe`, "", ""}, // a lookalike outside installed places
		{"/usr/bin/git", "", ""},
		{"/Users/a/.local/share/claude/versions/2.1.337", "", "claude"}, // Claude Code's native build on macOS
		{"/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex", "", "codex"},
		{"/Users/a/.cache/versions/1.2.3", "", ""}, // a versions folder of something else
	} {
		got, _ := AgentOf(c.path, c.cmd)
		if got != c.want {
			t.Errorf("%s %q: %q", c.path, c.cmd, got)
		}
	}
}

func TestPlaceOf(t *testing.T) {
	for d, want := range map[string]string{
		"api.anthropic.com": PlaceModel, "open.bigmodel.cn": PlaceModel, "statsig.anthropic.com": PlaceOwn, "claude.ai": PlaceOwn, "http-intake.logs.us5.datadoghq.com": PlaceReport,
		"browser-intake-us5-datadoghq.com": PlaceReport,
		"registry.npmjs.org":               PlaceRegistry, "api.github.com": PlaceCode, "paste.example.net": PlaceOther, "": PlaceOther,
	} {
		if got := PlaceOf("claude", d); got != want {
			t.Errorf("%q: %s", d, got)
		}
	}
	if got := PlaceIn("claude", "relay.example.cn", func(h string) bool { return h == "relay.example.cn" }); got != PlaceModel {
		t.Errorf("configured relay: %s", got)
	}
}

func TestConfiguredModelHosts(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".claude"), 0o755)
	os.MkdirAll(filepath.Join(home, ".codex"), 0o755)
	os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte(`{"env": {"ANTHROPIC_BASE_URL": "https://relay.example.cn/api", "ANTHROPIC_AUTH_TOKEN": "x"}}`), 0o644)
	os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("[model_providers.r]\nbase_url = \"https://Codex.Relay.example:8443/v1\"\n"), 0o644)
	got := ConfiguredModelHosts(home)
	if len(got) != 2 || got[0] != "relay.example.cn" || got[1] != "codex.relay.example" {
		t.Errorf("%v", got)
	}
}

func TestVendor(t *testing.T) {
	for _, c := range []struct{ kind, host, want string }{
		{"claude", "api.anthropic.com", "official"}, {"claude", "api.relay-hub.cc", "third"},
		{"codex", "chatgpt.com", "official"}, {"aider", "api.openai.com", ""},
	} {
		if got := Vendor(c.kind, c.host); got != c.want {
			t.Errorf("Vendor(%s, %s) = %q, want %q", c.kind, c.host, got, c.want)
		}
	}
	if PlaceOf("codex", "chatgpt.com") != PlaceModel || PlaceOf("codex", "ab.chatgpt.com") != PlaceReport ||
		PlaceOf("codex", "auth.openai.com") != PlaceOwn || ReportNote("codex", "ab.chatgpt.com") == "" {
		t.Error("codex: chatgpt.com is its model API, ab.chatgpt.com its reports (and feature gates)")
	}
}

// TestLoad: a newer catalog replaces the one in use only when it is sound.
func TestLoad(t *testing.T) {
	defer Load(catalog.Builtin().Files["agents.json"])
	for _, bad := range []string{
		`{}`, `not json`,
		`{"agents":{"x":{"name":"X"}},"modelAPIs":["a.com"]}`,
		`{"agents":{"x":{"name":"X","exes":["x"],"reports":[{"host":"https://a.com"}]}},"modelAPIs":["a.com"]}`,
	} {
		if Load([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if AgentName("claude") != "Claude Code" {
		t.Fatal("a bad catalog replaced the good one")
	}
	if err := Load([]byte(`{"agents":{"x":{"name":"X","exes":["xagent"]}},"modelAPIs":["a.com"]}`)); err != nil {
		t.Fatal(err)
	}
	if k, ok := AgentOf(`C:\Program Files\X\xagent.exe`, ""); !ok || k != "x" || AgentName("claude") != "claude" {
		t.Errorf("new catalog not in use: %q %v", k, ok)
	}
}

// TestReportsHaveEvidence: a report host goes in the catalog only with
// what goes there and the source or doc that shows it.
func TestReportsHaveEvidence(t *testing.T) {
	for k, a := range Current().Agents {
		for _, r := range a.Reports {
			if r.What == "" || r.Evidence == "" {
				t.Errorf("%s: %s has no what or evidence", k, r.Host)
			}
			if PlaceOf(k, r.Host) != PlaceReport {
				t.Errorf("%s: %s is %s", k, r.Host, PlaceOf(k, r.Host))
			}
		}
	}
}
