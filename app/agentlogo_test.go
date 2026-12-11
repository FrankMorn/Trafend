package main

import (
	"encoding/json"
	"os"
	"testing"
)

// TestAgentLogos: every bundled logo parses, and the agents users run most
// have one.
func TestAgentLogos(t *testing.T) {
	entries, err := agentLogoFS.ReadDir("agentlogos")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		kind := e.Name()[:len(e.Name())-len(".svg")]
		if agentLogo(kind) == nil {
			t.Errorf("%s: does not parse", e.Name())
		}
	}
	for _, k := range []string{"claude", "codex", "gemini", "cursor", "qwen", "copilot"} {
		if agentLogo(k) == nil {
			t.Errorf("no logo for %s", k)
		}
	}
}

// TestDevLogos: every toolchain in the core's catalog has a mark that
// parses, for its app and for its projects' apps.
func TestDevLogos(t *testing.T) {
	b, err := os.ReadFile("../core/internal/catalog/data/apps.json")
	if err != nil {
		t.Fatal(err)
	}
	var cat struct {
		Toolchains []struct{ Key string } `json:"toolchains"`
	}
	if err := json.Unmarshal(b, &cat); err != nil || len(cat.Toolchains) == 0 {
		t.Fatal("apps.json:", err)
	}
	for _, tc := range cat.Toolchains {
		if devLogo("dev:"+tc.Key) == nil || devLogo("dev:"+tc.Key+":/w/proj") == nil {
			t.Errorf("no mark for %s", tc.Key)
		}
	}
	if devLogo("sig:x:y") != nil {
		t.Error("a mark for an app that is not a toolchain")
	}
}
