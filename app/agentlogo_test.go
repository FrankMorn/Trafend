package main

import "testing"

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
