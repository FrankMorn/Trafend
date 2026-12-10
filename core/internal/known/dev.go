package known

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Tool is a developer toolchain: its versions and the programs it builds
// and runs count as one app.
type Tool struct {
	Key  string // go, python, …: the app is "dev:" + Key
	Name string
}

// toolExes maps executable names (without .exe, lower case) to their
// toolchain.
var toolExes = map[string]Tool{}

// pythonExe matches python, python3, python3.12, pythonw.
var pythonExe = regexp.MustCompile(`^pythonw?(\d+(\.\d+)*)?$`)

func init() {
	for _, t := range []struct {
		tool Tool
		exes string
	}{
		{Tool{"go", "Go"}, "go gopls dlv"},
		{Tool{"rust", "Rust（cargo）"}, "cargo rustc rustup rust-analyzer"},
		{Tool{"python", "Python"}, "py pip pip3 uv uvx poetry pipx conda mamba micromamba"},
		{Tool{"node", "Node.js"}, "node npm pnpm yarn npx corepack"},
		{Tool{"bun", "Bun"}, "bun bunx"},
		{Tool{"deno", "Deno"}, "deno"},
		{Tool{"dotnet", ".NET"}, "dotnet nuget"},
		{Tool{"java", "Java"}, "java javaw gradle mvn"},
		{Tool{"ruby", "Ruby"}, "ruby gem bundle bundler"},
		{Tool{"php", "PHP"}, "php composer"},
		{Tool{"zig", "Zig"}, "zig"},
		{Tool{"swift", "Swift"}, "swift swift-build swift-frontend"},
		{Tool{"flutter", "Flutter / Dart"}, "dart dartaotruntime flutter"},
	} {
		for _, e := range strings.Fields(t.exes) {
			toolExes[e] = t.tool
		}
	}
}

// Toolchain says which developer toolchain an executable belongs to, by
// its name, so every installed version (Python312, Python313, the Go
// versions GOTOOLCHAIN downloads, nvm's node versions) is one app. Not
// for a copy in a temporary or download folder, where an impostor would
// sit.
func Toolchain(path string) (Tool, bool) {
	if path == "" || !Trusted(path) {
		return Tool{}, false
	}
	n := strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/")))
	n = strings.TrimSuffix(n, ".exe")
	if t, ok := toolExes[n]; ok {
		return t, true
	}
	if pythonExe.MatchString(n) {
		return toolExes["py"], true
	}
	return Tool{}, false
}

// DevBuild reports programs a toolchain builds and runs on the spot:
// go run's temporary binaries, cargo's target folder, .NET's bin folder,
// tools inside node_modules or a Python virtual environment. Such a
// program counts as the toolchain that started it, when one did.
func DevBuild(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	for _, m := range []string{"/go-build", "/target/debug/", "/target/release/", "/bin/debug/", "/bin/release/",
		"/node_modules/", "/.venv/", "/venv/", "/__debug_bin", "/.cargo/bin/", "/go/bin/"} {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

// registries are where toolchains download packages and toolchains,
// mirrors in mainland China included. Matched as domain suffixes.
var registries = []string{
	// Go
	"proxy.golang.org", "sum.golang.org", "index.golang.org", "storage.googleapis.com", "go.dev", "golang.org", "dl.google.com",
	"goproxy.cn", "goproxy.io", "goproxy.bj.bcebos.com", "sum.golang.google.cn", "golang.google.cn",
	// Python
	"pypi.org", "files.pythonhosted.org", "pythonhosted.org", "python.org", "astral.sh", "anaconda.org", "anaconda.com", "conda.anaconda.org", "prefix.dev",
	"pypi.tuna.tsinghua.edu.cn", "mirrors.tuna.tsinghua.edu.cn", "mirrors.aliyun.com", "mirrors.cloud.tencent.com", "mirrors.ustc.edu.cn", "repo.huaweicloud.com", "mirrors.bfsu.edu.cn", "pypi.douban.com",
	// Node
	"registry.npmjs.org", "npmjs.org", "npmjs.com", "nodejs.org", "registry.yarnpkg.com", "yarnpkg.com", "repo.yarnpkg.com",
	"registry.npmmirror.com", "npmmirror.com", "cdn.npmmirror.com", "jsr.io", "deno.land", "bun.sh",
	// Rust
	"crates.io", "index.crates.io", "static.crates.io", "static.rust-lang.org", "rust-lang.org", "rsproxy.cn",
	// .NET, Java, Ruby, PHP, Dart
	"nuget.org", "api.nuget.org", "repo.maven.apache.org", "repo1.maven.org", "maven.org", "plugins.gradle.org", "services.gradle.org", "gradle.org",
	"maven.aliyun.com", "rubygems.org", "gems.ruby-china.com", "packagist.org", "repo.packagist.org", "pub.dev", "pub.flutter-io.cn", "storage.flutter-io.cn",
	// source hosts packages come from
	"github.com", "codeload.github.com", "objects.githubusercontent.com", "raw.githubusercontent.com", "release-assets.githubusercontent.com",
	"gitlab.com", "bitbucket.org", "gitee.com",
}

// Registry reports whether a domain is a package registry or mirror.
func Registry(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	for _, r := range registries {
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	return false
}
