package config

import (
	"path/filepath"
	"testing"
)

func TestPresetsAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	c, err := Load(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Bool(ListAds, nil) || c.String(NewApps, nil) != "verified" {
		t.Fatal("standard defaults wrong")
	}
	if err := c.Set(Preset, Relaxed); err != nil {
		t.Fatal(err)
	}
	if c.Bool(ListAds, nil) || c.String(NewApps, nil) != "allow" {
		t.Fatal("relaxed preset not applied")
	}
	if err := c.Set(ListAds, true); err != nil {
		t.Fatal(err)
	}
	if !c.Bool(ListAds, map[string]any{}) {
		t.Fatal("user change lost")
	}
	if c.Bool(ListAds, map[string]any{ListAds: false}) {
		t.Fatal("per-app override ignored")
	}
	if err := c.Set(HistoryKeepDays, float64(90)); err != nil || c.Int(HistoryKeepDays) != 90 {
		t.Fatal("enum int", err, c.Int(HistoryKeepDays))
	}
	if err := c.Set(HistoryKeepDays, 8); err == nil {
		t.Fatal("bad enum accepted")
	}
	c2, err := Load(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c2.String(Preset, nil) != Relaxed || !c2.Bool(ListAds, nil) || c2.Int(HistoryKeepDays) != 90 {
		t.Fatal("not persisted")
	}
	// choosing a preset again resets the settings it governs
	c2.Set(Preset, Strict)
	if !c2.Bool(ListAds, nil) || c2.String(UnknownProcess, nil) != "deny" {
		t.Fatal("strict preset")
	}
}

func TestRangesAndValidators(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []any{0, 4, 121, 15.5, "15"} {
		if c.Set(PromptTimeout, bad) == nil {
			t.Errorf("prompt timeout %v accepted", bad)
		}
	}
	if err := c.Set(PromptTimeout, 30.0); err != nil || c.Int(PromptTimeout) != 30 {
		t.Fatalf("30 s: %v", err)
	}
	Validators[DNSCustom] = func(s string) error {
		if s != "ok" {
			return errBad
		}
		return nil
	}
	defer delete(Validators, DNSCustom)
	if c.Set(DNSCustom, "bad") == nil || c.Set(DNSCustom, " ok ") != nil || c.String(DNSCustom, nil) != "ok" {
		t.Fatal("custom DNS validation")
	}
	if c.Set(DNSCustom, "") != nil {
		t.Fatal("empty custom DNS must be allowed")
	}
	for _, s := range c.List(nil, false) {
		if s.Type == "int" && (s.Max == 0 || s.Unit == "") {
			t.Errorf("%s has no range or unit", s.Key)
		}
		if s.Advanced && s.Help == "" {
			t.Errorf("%s has no help text", s.Key)
		}
	}
	if c.Bool(BlockInbound, nil) {
		t.Fatal("inbound blocked by default in standard")
	}
	c.Set(Preset, Strict)
	if !c.Bool(BlockInbound, nil) {
		t.Fatal("strict should block inbound")
	}
}

var errBad = errorString("bad")

type errorString string

func (e errorString) Error() string { return string(e) }
