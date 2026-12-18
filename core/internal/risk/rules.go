package risk

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"trafend.local/core/internal/catalog"
	"trafend.local/core/pkg/apitypes"
)

// rules is risk.json in the catalog bundle: what the analysis recognises
// by name (tools that fetch and run code, public services that carry data
// out, ports with a meaning, login services). Only for telling, never for
// blocking.
type rules struct {
	Scripts  []string `json:"scripts"`
	Lures    []string `json:"lures"`
	CmdHints []string `json:"cmdHints"`
	Benign   []string `json:"benign"`
	Services []struct {
		Site   string   `json:"site"`
		Kind   string   `json:"kind"`
		Label  string   `json:"label"`
		Owners []string `json:"owners,omitempty"`
	} `json:"services"`
	Ports []struct {
		Ports  []int    `json:"ports"`
		Kind   string   `json:"kind"`
		Label  string   `json:"label"`
		Owners []string `json:"owners,omitempty"`
	} `json:"ports"`
	LoginPorts map[string]string `json:"loginPorts"`

	scripts, lures map[string]bool
	login          map[int]string
}

var cur atomic.Pointer[rules]

func init() {
	if err := LoadCatalog(catalog.Builtin().Files["risk.json"]); err != nil {
		panic("risk: risk.json: " + err.Error())
	}
}

// LoadCatalog checks the analysis's rules and, when they are sound, puts
// them in use.
func LoadCatalog(data []byte) error {
	var r rules
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	if len(r.Scripts) == 0 || len(r.Services) == 0 || len(r.Ports) == 0 || len(r.LoginPorts) == 0 {
		return errors.New("rules missing")
	}
	r.scripts, r.lures, r.login = map[string]bool{}, map[string]bool{}, map[int]string{}
	for _, s := range r.Scripts {
		r.scripts[s] = true
	}
	for _, s := range r.Lures {
		r.lures[s] = true
	}
	for p, name := range r.LoginPorts {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return errors.New("bad login port " + p)
		}
		r.login[n] = name
	}
	cur.Store(&r)
	return nil
}

func rs() *rules { return cur.Load() }

// exeBase is a program's file name in lower case, without .exe.
func exeBase(path string) string {
	b := strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/")))
	return strings.TrimSuffix(b, ".exe")
}

// ScriptTool reports a system tool that fetches and runs code
// (PowerShell, mshta, certutil…).
func ScriptTool(path string) bool { return path != "" && rs().scripts[exeBase(path)] }

// LoginService names the login service usually behind a local port.
func LoginService(port int) string { return rs().login[port] }

// owned reports a program that is one of owners: its file name is one,
// starts with one, or it sits in a folder named after one.
func owned(path, name string, owners []string) bool {
	base := exeBase(path)
	p := "/" + strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	n := strings.ToLower(name)
	for _, o := range owners {
		if base == o || n == o || len(o) >= 3 && strings.HasPrefix(base, o) || len(o) >= 4 && (strings.Contains(p, "/"+o) || strings.Contains(n, o)) {
			return true
		}
	}
	return false
}

// under reports a host that is site or one of its names.
func under(host, site string) bool {
	return host == site || strings.HasSuffix(host, "."+site)
}

func benign(host string) bool {
	if strings.HasPrefix(host, "ocsp.") || strings.HasPrefix(host, "crl.") || strings.HasPrefix(host, "crl3.") || strings.HasPrefix(host, "crl4.") {
		return true
	}
	for _, s := range rs().Benign {
		if under(host, s) {
			return true
		}
	}
	return false
}

// CmdHint is the first piece of cmd that is common in malicious scripts
// (an encoded command, a download), or "".
func CmdHint(cmd string) string {
	c := strings.ToLower(cmd) + " "
	for _, h := range rs().CmdHints {
		if strings.Contains(c, h) {
			return strings.TrimSpace(h)
		}
	}
	return ""
}

// Location says where a program file is when that is not where
// installed software lives (下载文件夹, 临时文件夹, AppData), with how
// much that matters.
func Location(path string) (where, level string) { return location(apitypes.App{Path: path}) }
