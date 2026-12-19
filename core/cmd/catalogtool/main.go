// catalogtool keeps the catalog bundle (internal/catalog/data):
//
//	catalogtool manifest [-dir D]          rewrite manifest.json after editing the files
//	                                       (the version goes up by one when they changed)
//	catalogtool keygen -key F              make a signing key pair: F (private, keep it
//	                                       offline) and F.pub (goes into the program)
//	catalogtool sign -key F [-dir D]       write manifest.sig for a release
//	catalogtool telemetry -db F [-days N] [-min N]
//	                                       list hosts in a copy of history.db that look like
//	                                       telemetry and are not listed yet: leads to check
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"trafend.local/core/internal/catalog"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: catalogtool manifest|keygen|sign|telemetry [flags]")
	}
	fl := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fl.String("dir", "internal/catalog/data", "bundle folder")
	keyFile := fl.String("key", "", "private key file")
	db := fl.String("db", "", "a copy of history.db")
	days := fl.Int("days", 7, "days of history to look at")
	min := fl.Int("min", 3, "connections a host needs to be listed")
	fl.Parse(os.Args[2:])
	switch os.Args[1] {
	case "manifest":
		path := filepath.Join(*dir, "manifest.json")
		var old catalog.Manifest
		oldRaw, _ := os.ReadFile(path)
		json.Unmarshal(oldRaw, &old)
		next, err := catalog.MakeManifest(*dir, old.Version)
		check(err)
		var m catalog.Manifest
		json.Unmarshal(next, &m)
		if !sameFiles(old.Files, m.Files) {
			next, err = catalog.MakeManifest(*dir, old.Version+1)
			check(err)
		}
		if bytes.Equal(next, oldRaw) {
			fmt.Println("manifest unchanged")
			return
		}
		check(os.WriteFile(path, next, 0o644))
		json.Unmarshal(next, &m)
		fmt.Printf("manifest version %d, %d files\n", m.Version, len(m.Files))
	case "keygen":
		if *keyFile == "" {
			fail("-key is required")
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		check(err)
		check(os.WriteFile(*keyFile, []byte(hex.EncodeToString(priv.Seed())), 0o600))
		check(os.WriteFile(*keyFile+".pub", []byte(hex.EncodeToString(pub)), 0o644))
		fmt.Println("public key:", hex.EncodeToString(pub))
	case "sign":
		seed, err := os.ReadFile(*keyFile)
		check(err)
		raw, err := hex.DecodeString(string(bytes.TrimSpace(seed)))
		if err != nil || len(raw) != ed25519.SeedSize {
			fail("bad key file")
		}
		m, err := os.ReadFile(filepath.Join(*dir, "manifest.json"))
		check(err)
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(raw), m)
		check(os.WriteFile(filepath.Join(*dir, "manifest.sig"), sig, 0o644))
		fmt.Println("signed")
	case "telemetry":
		telemetryLeads(*dir, *db, *days, *min)
	default:
		fail("unknown command " + os.Args[1])
	}
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
