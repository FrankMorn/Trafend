package catalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestBuiltin: the built-in files match their manifest (run catalogtool
// manifest after editing them).
func TestBuiltin(t *testing.T) {
	b := Builtin()
	if b.Version < 1 || len(b.Files["agents.json"]) == 0 {
		t.Fatalf("built-in catalog: version %d, files %d", b.Version, len(b.Files))
	}
}

// bundle writes the built-in files to a folder as version v, signed with
// priv (nil: unsigned).
func bundle(t *testing.T, v int, priv ed25519.PrivateKey) string {
	dir := t.TempDir()
	for n, data := range Builtin().Files {
		os.WriteFile(filepath.Join(dir, n), data, 0o644)
	}
	m, err := MakeManifest(dir, v)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "manifest.json"), m, 0o644)
	if priv != nil {
		os.WriteFile(filepath.Join(dir, "manifest.sig"), ed25519.Sign(priv, m), 0o644)
	}
	return dir
}

func TestOpen(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	newer := Builtin().Version + 1

	if b, err := Open(t.TempDir(), pub, false); err != nil || b.Source != "builtin" {
		t.Errorf("no bundle: %s %v", b.Source, err)
	}
	if b, err := Open(bundle(t, newer, priv), pub, false); err != nil || b.Source == "builtin" || b.Version != newer {
		t.Errorf("signed and newer: %s %v", b.Source, err)
	}
	for name, dir := range map[string]string{
		"signed by another key": bundle(t, newer, other),
		"unsigned":              bundle(t, newer, nil),
		"not newer":             bundle(t, Builtin().Version, priv),
	} {
		if b, err := Open(dir, pub, false); err == nil || b.Source != "builtin" {
			t.Errorf("%s: used (%s)", name, b.Source)
		}
	}
	// a file changed after signing
	dir := bundle(t, newer, priv)
	os.WriteFile(filepath.Join(dir, "agents.json"), []byte(`{"agents":{}}`), 0o644)
	if b, err := Open(dir, pub, false); err == nil || b.Source != "builtin" {
		t.Errorf("tampered file: used")
	}
	// no release key yet: only the built-in one
	if b, err := Open(bundle(t, newer, priv), nil, false); err == nil || b.Source != "builtin" {
		t.Errorf("no key: used")
	}
	// development: unsigned allowed
	if b, err := Open(bundle(t, newer, nil), nil, true); err != nil || b.Source == "builtin" {
		t.Errorf("unsigned for development: %s %v", b.Source, err)
	}
}

// TestManifestNames: a manifest may not reach outside its folder.
func TestManifestNames(t *testing.T) {
	dir := t.TempDir()
	m, _ := json.Marshal(Manifest{Version: 99, Files: map[string]string{"../x.json": "00"}})
	os.WriteFile(filepath.Join(dir, "manifest.json"), m, 0o644)
	if b, err := Open(dir, nil, true); err == nil || b.Source != "builtin" {
		t.Error("a name outside the folder was read")
	}
}
