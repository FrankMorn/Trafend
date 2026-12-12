// Package catalog is the data Trafend knows the world by and that changes
// with it: AI agents and where they report, list sources, the software
// the privacy check looks for. It is kept as JSON files (data/) so every
// change shows in review, built into the program, and later served by the
// website as a signed bundle that replaces the built-in one when it is
// newer and checks out.
//
// A bundle is a folder: manifest.json names each file with its SHA-256,
// manifest.sig is the Ed25519 signature of manifest.json. Besides the data
// files, a downloaded bundle may carry translations of its texts,
// l10n-<lang>.json (en, ja; as in package l10n), which the engine adds to
// the built-in ones.
package catalog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
)

//go:embed data/*.json
var builtinFS embed.FS

// Manifest lists a bundle's files.
type Manifest struct {
	Version int               `json:"version"`
	Files   map[string]string `json:"files"` // name → SHA-256, hex
}

// Bundle is a checked catalog: its version and its files by name.
type Bundle struct {
	Version int
	Files   map[string][]byte
	Source  string // "builtin", or the folder it came from
}

// PublicKey checks downloaded bundles. Empty until the release key is
// made: then only the built-in catalog is used.
var PublicKey ed25519.PublicKey

// Builtin is the catalog built into the program.
func Builtin() Bundle {
	b, err := read(fs.FS(builtinFS), "data")
	if err != nil {
		panic("catalog: built-in: " + err.Error())
	}
	b.Source = "builtin"
	return b
}

// Open is the catalog to use: the bundle in dir when it is signed with
// key (or unsigned is allowed, for development), every file matches the
// manifest and it is newer than the built-in one; the built-in one
// otherwise. The error says why dir's bundle was not used (nil when
// there is none).
func Open(dir string, key ed25519.PublicKey, unsigned bool) (Bundle, error) {
	builtin := Builtin()
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); errors.Is(err, fs.ErrNotExist) {
		return builtin, nil
	}
	fsys := os.DirFS(dir)
	if !unsigned {
		if len(key) != ed25519.PublicKeySize {
			return builtin, errors.New("no key to check a downloaded catalog")
		}
		m, err := fs.ReadFile(fsys, "manifest.json")
		if err != nil {
			return builtin, err
		}
		sig, err := fs.ReadFile(fsys, "manifest.sig")
		if err != nil {
			return builtin, err
		}
		if !ed25519.Verify(key, m, sig) {
			return builtin, errors.New("bad signature")
		}
	}
	b, err := read(fsys, ".")
	if err != nil {
		return builtin, err
	}
	if b.Version <= builtin.Version {
		return builtin, fmt.Errorf("version %d is not newer than the built-in %d", b.Version, builtin.Version)
	}
	for name := range builtin.Files {
		if _, ok := b.Files[name]; !ok {
			return builtin, fmt.Errorf("%s is missing", name)
		}
	}
	b.Source = dir
	return b, nil
}

// read loads a bundle and checks its files against its manifest.
func read(fsys fs.FS, dir string) (Bundle, error) {
	raw, err := fs.ReadFile(fsys, path.Join(dir, "manifest.json"))
	if err != nil {
		return Bundle{}, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Bundle{}, fmt.Errorf("manifest: %w", err)
	}
	if len(m.Files) == 0 {
		return Bundle{}, errors.New("manifest lists no files")
	}
	b := Bundle{Version: m.Version, Files: map[string][]byte{}}
	for name, sum := range m.Files {
		if name != filepath.Base(name) || filepath.Ext(name) != ".json" || name == "manifest.json" {
			return Bundle{}, fmt.Errorf("bad file name %q", name)
		}
		data, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return Bundle{}, err
		}
		if h := sha256.Sum256(data); hex.EncodeToString(h[:]) != sum {
			return Bundle{}, fmt.Errorf("%s does not match the manifest", name)
		}
		b.Files[name] = data
	}
	return b, nil
}

// MakeManifest is the manifest of the .json files in dir (the tool that
// prepares a release runs it).
func MakeManifest(dir string, version int) ([]byte, error) {
	m := Manifest{Version: version, Files: map[string]string{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if n := e.Name(); !e.IsDir() && filepath.Ext(n) == ".json" && n != "manifest.json" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(data)
		m.Files[n] = hex.EncodeToString(h[:])
	}
	out, err := json.MarshalIndent(m, "", "  ")
	return append(out, '\n'), err
}
