package known

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// AI coding agents: which processes are one, and where an agent's
// connections usually go. A session is one run of an agent with
// everything it starts (claude → bash → npm → node).

// Agent is an AI coding agent Trafend recognizes.
type Agent struct {
	Name string // display name
	// Exes are executable names without .exe (lower case).
	Exes []string
	// Packages are npm packages the agent runs from under node or bun:
	// matched against the command line.
	Packages []string
	// Own are the agent's own services (sign-in, updates, telemetry),
	// matched as domain suffixes.
	Own []string
	// Telemetry are where the agent reports usage and errors (domain
	// suffixes): the user may stop these without breaking the agent.
	Telemetry []string
	// Models are the vendor's own model API hosts (exact): any other
	// model API is a third party, a relay.
	Models []string
}

// Agents by kind.
var Agents = map[string]Agent{
	"claude": {Name: "Claude Code", Exes: []string{"claude"}, Packages: []string{"@anthropic-ai/claude-code"},
		Own:       []string{"claude.ai", "claude.com", "anthropic.com", "statsig.anthropic.com", "statsig.com", "featuregates.org", "sentry.io"},
		Telemetry: []string{"datadoghq.com", "statsig.anthropic.com", "sentry.io"},
		Models:    []string{"api.anthropic.com"}},
	"codex": {Name: "Codex", Exes: []string{"codex"}, Packages: []string{"@openai/codex"},
		Own:       []string{"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "statsig.com", "sentry.io"},
		Telemetry: []string{"ab.chatgpt.com"},
		Models:    []string{"chatgpt.com", "api.openai.com"}},
	"gemini": {Name: "Gemini CLI", Exes: []string{"gemini"}, Packages: []string{"@google/gemini-cli"},
		Own:       []string{"accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com", "play.googleapis.com"},
		Telemetry: []string{"play.googleapis.com"},
		Models:    []string{"generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com"}},
	"antigravity": {Name: "Antigravity", Exes: []string{"antigravity", "agy"},
		Own: []string{"accounts.google.com", "oauth2.googleapis.com", "antigravity.google"}},
	"qwen": {Name: "Qwen Code", Exes: []string{"qwen"}, Packages: []string{"@qwen-code/qwen-code"},
		Own: []string{"chat.qwen.ai", "qwen.ai", "aliyuncs.com"}},
	"opencode": {Name: "OpenCode", Exes: []string{"opencode"}, Packages: []string{"opencode-ai", "@opencode/cli"},
		Own: []string{"opencode.ai", "models.dev"}},
	"crush":    {Name: "Crush", Exes: []string{"crush"}, Packages: []string{"@charmland/crush"}, Own: []string{"charm.sh", "charm.land"}},
	"cursor":   {Name: "Cursor", Exes: []string{"cursor", "cursor-agent"}, Own: []string{"cursor.sh", "cursor.com", "cursorapi.com"}},
	"windsurf": {Name: "Windsurf", Exes: []string{"windsurf"}, Own: []string{"codeium.com", "windsurf.com"}},
	"kiro":     {Name: "Kiro", Exes: []string{"kiro"}, Own: []string{"kiro.dev"}},
	"trae":     {Name: "Trae", Exes: []string{"trae", "trae cn"}, Own: []string{"trae.ai", "trae.com.cn", "marscode.com", "marscode.cn"}},
	"aider":    {Name: "Aider", Exes: []string{"aider"}, Own: []string{"aider.chat"}},
	"copilot": {Name: "GitHub Copilot CLI", Exes: []string{"copilot"}, Packages: []string{"@github/copilot"},
		Own: []string{"githubcopilot.com", "copilot-proxy.githubusercontent.com"},
		Models: []string{"api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com",
			"api.enterprise.githubcopilot.com"}},
	"droid": {Name: "Factory Droid", Exes: []string{"droid"}, Own: []string{"factory.ai"}},
	"amp":   {Name: "Amp", Exes: []string{"amp"}, Packages: []string{"@sourcegraph/amp"}, Own: []string{"ampcode.com", "sourcegraph.com"}},
	"kimi":  {Name: "Kimi Code", Exes: []string{"kimi"}, Own: []string{"kimi.com", "moonshot.cn"}},
	"goose": {Name: "Goose", Exes: []string{"goose"}, Own: []string{"block.github.io"}},
	"cline": {Name: "Cline", Exes: []string{"cline"}, Own: []string{"cline.bot"}},
	"grok":  {Name: "Grok Build", Exes: []string{"grok"}, Own: []string{"x.ai", "grok.com"}},
	"codebuddy": {Name: "CodeBuddy", Exes: []string{"codebuddy", "workbuddy"}, Packages: []string{"@tencent-ai/codebuddy-code"},
		Own: []string{"codebuddy.ai", "codebuddy.tencent.com", "copilot.tencent.com"}},
	"qoder":   {Name: "Qoder", Exes: []string{"qoder", "qodercli", "qoderclicn"}, Own: []string{"qoder.com", "qoder.com.cn"}},
	"minimax": {Name: "MiniMax Code", Exes: []string{"mcode"}, Own: []string{"minimax.io", "minimaxi.com"}},
	"dsh":     {Name: "DeepSeek dsh", Exes: []string{"dsh"}, Packages: []string{"@deepseek-ai/dsh"}, Own: []string{"deepseek.com"}},
	"pi": {Name: "Pi", Exes: []string{"omp"},
		Packages: []string{"@earendil-works/pi-coding-agent", "@mariozechner/pi-coding-agent", "@oh-my-pi/pi-coding-agent"}},
	"vibe": {Name: "Mistral Vibe", Exes: []string{"vibe"}, Own: []string{"mistral.ai"}},
}

// runtimes run an agent shipped as a script: the command line tells which.
var runtimes = map[string]bool{"node": true, "bun": true, "deno": true, "python": true, "python3": true, "pythonw": true, "uv": true}

// AgentOf tells whether a process is an AI coding agent, from its
// executable and, for script runtimes, its command line. Only programs
// in installed locations count: a lookalike in Downloads does not.
func AgentOf(path, cmdline string) (kind string, ok bool) {
	if path == "" || !Trusted(path) {
		return "", false
	}
	base := exeName(path)
	if runtimes[base] || pythonExe.MatchString(base) {
		cl := strings.ToLower(strings.ReplaceAll(cmdline, "\\", "/"))
		for k, a := range Agents {
			for _, p := range a.Packages {
				if strings.Contains(cl, "/"+p+"/") || strings.Contains(cl, "/"+p+"@") {
					return k, true
				}
			}
		}
		if strings.Contains(cl, "aider") && strings.Contains(cl, "python") {
			return "aider", true
		}
		return "", false
	}
	for k, a := range Agents {
		for _, e := range a.Exes {
			if base == e {
				return k, true
			}
		}
	}
	return "", false
}

// WantsCmdline reports executables whose command line tells which agent
// they run (script runtimes): reading it costs a little, so only those.
func WantsCmdline(path string) bool {
	base := exeName(path)
	return runtimes[base] || pythonExe.MatchString(base)
}

// exeName is an executable's name in lower case without .exe. A program
// that updates itself in place renames the running file first
// (claude.exe.old.1796862001606.34360): that is still claude.
func exeName(path string) string {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/")))
	if i := strings.Index(base, ".exe."); i > 0 {
		base = base[:i]
	}
	return strings.TrimSuffix(base, ".exe")
}

// Where an agent session's connection went.
const (
	PlaceModel    = "model"    // 模型接口
	PlaceRegistry = "registry" // 软件源
	PlaceCode     = "code"     // 代码托管
	PlaceOwn      = "own"      // the agent's own services
	PlaceReport   = "report"   // the agent's usage and error reports
	PlaceOther    = "other"    // 其他: worth a look
)

// modelAPIs are model API hosts, official and relays, mainland China
// included. Matched as domain suffixes.
var modelAPIs = []string{
	"api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
	"openai.azure.com", "cognitiveservices.azure.com", "bedrock-runtime.amazonaws.com", "api.githubcopilot.com",
	"openrouter.ai", "api.x.ai", "api.mistral.ai", "api.groq.com", "api.together.xyz", "api.fireworks.ai",
	"api.deepseek.com", "open.bigmodel.cn", "api.z.ai", "api.moonshot.cn", "api.moonshot.ai", "api.kimi.com",
	"dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com", "api.minimaxi.com", "api.minimax.io", "api.minimax.chat",
	"ark.cn-beijing.volces.com", "api.siliconflow.cn", "api.siliconflow.com", "api.stepfun.com", "api.lingyiwanwu.com",
	"qianfan.baidubce.com", "aip.baidubce.com", "api.hunyuan.cloud.tencent.com", "api.lkeap.cloud.tencent.com",
	"api.longcat.chat", "api-inference.modelscope.cn", "api.baichuan-ai.com", "spark-api-open.xf-yun.com",
	// from cc-switch's and magpie's provider presets
	"cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "cli-chat-proxy.grok.com", "server.codeium.com",
	"api.kimi.ai", "coding-intl.dashscope.aliyuncs.com", "maas.aliyuncs.com", "qwencloudapi.com", "qianwenaiapi.com",
	"api.minimax.cn", "ark.ap-southeast.bytepluses.com", "tokenhub.tencentmaas.com", "tencentcloudmaas.com", "copilot.tencent.com",
	"api.stepfun.ai", "xiaomimimo.com", "maas-api.cn-huabei-1.xf-yun.com", "api.modelarts-maas.com", "api.qnaigc.com",
	"api.trae.cn", "openapi.qoder.com.cn", "ai-gateway.vercel.sh", "aihubmix.com", "router.huggingface.co",
	"integrate.api.nvidia.com", "api.deepinfra.com", "api.novita.ai", "api.ppio.com", "api.cline.bot", "api.commandcode.ai", "ollama.com",
}

// codeHosts are where code lives (and its APIs).
var codeHosts = []string{
	"github.com", "api.github.com", "githubusercontent.com", "github.io", "ghcr.io",
	"gitlab.com", "bitbucket.org", "gitee.com", "codeberg.org", "dev.azure.com", "visualstudio.com", "coding.net",
}

func suffix(d string, list []string) bool {
	for _, r := range list {
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	return false
}

// PlaceOf sorts where an agent session's connection went.
func PlaceOf(kind, domain string) string {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	switch {
	case d == "":
		return PlaceOther
	case suffix(d, Agents[kind].Telemetry):
		return PlaceReport
	case slices.Contains(Agents[kind].Models, d), suffix(d, modelAPIs):
		return PlaceModel
	case suffix(d, Agents[kind].Own):
		return PlaceOwn
	case suffix(d, codeHosts):
		return PlaceCode
	case Registry(d):
		return PlaceRegistry
	}
	return PlaceOther
}

// reportNotes say what stopping a report host costs, when it is more than
// the reports themselves.
var reportNotes = map[string]string{
	// codex-rs/statsig: /v1/initialize fetches feature gates (off when
	// missing), /v1/rgstr logs events; codex-rs/otel: /otlp/v1/metrics
	"ab.chatgpt.com": "使用统计和功能开关。拦掉后统计不再发，正在灰度的新功能也不会开",
}

// ReportNote is what stopping a report host costs, "" when nothing.
func ReportNote(domain string) string {
	return reportNotes[strings.TrimSuffix(strings.ToLower(domain), ".")]
}

// Vendor tells a model API host apart: "official" is the agent vendor's
// own, "third" anyone else's (a relay, another provider), "" when the
// agent's own hosts are not known.
func Vendor(kind, domain string) string {
	ms := Agents[kind].Models
	if len(ms) == 0 {
		return ""
	}
	if slices.Contains(ms, strings.TrimSuffix(strings.ToLower(domain), ".")) {
		return "official"
	}
	return "third"
}

// agentConfigs are where agents keep the model endpoint a user set (by
// hand or through cc-switch): a relay there counts as a model API.
var agentConfigs = []string{
	".claude/settings.json", ".codex/config.toml", ".gemini/.env", ".gemini/settings.json",
	".qwen/settings.json", ".config/opencode/opencode.json", ".factory/settings.json", ".kimi-code/config.toml",
}

var baseURL = regexp.MustCompile(`(?i)(?:base_?url|baseURL|api_?base|endpoint)["']?\s*[:=]\s*["']?(https?://[^"'\s,}/]+)`)

// ConfiguredModelHosts reads the model endpoints set in the agents'
// configs under a home folder.
func ConfiguredModelHosts(home string) []string {
	var hosts []string
	for _, f := range agentConfigs {
		b, err := os.ReadFile(filepath.Join(home, f))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		for _, m := range baseURL.FindAllSubmatch(b, -1) {
			u, err := url.Parse(string(m[1]))
			if err != nil || u.Hostname() == "" {
				continue
			}
			h := strings.ToLower(u.Hostname())
			if h != "localhost" && h != "127.0.0.1" && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
}

// PlaceIn is PlaceOf with the user's own model endpoints.
func PlaceIn(kind, domain string, model func(string) bool) string {
	p := PlaceOf(kind, domain)
	if p == PlaceOther && model != nil && model(strings.TrimSuffix(strings.ToLower(domain), ".")) {
		return PlaceModel
	}
	return p
}
