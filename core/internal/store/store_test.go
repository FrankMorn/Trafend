package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func version(t *testing.T, path string, migrations []string) int {
	t.Helper()
	db, err := Open(path, migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v int
	db.QueryRow("PRAGMA user_version").Scan(&v)
	return v
}

func TestMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "x.db")
	v1 := []string{"CREATE TABLE a (x INTEGER)"}
	if v := version(t, path, v1); v != 1 {
		t.Fatalf("version %d", v)
	}
	// a newer program applies only what is new, keeping the data
	db, _ := Open(path, v1)
	db.Exec("INSERT INTO a VALUES (7)")
	db.Close()
	v2 := append(v1, "ALTER TABLE a ADD COLUMN y TEXT DEFAULT 'z'")
	db, err := Open(path, v2)
	if err != nil {
		t.Fatal(err)
	}
	var x int
	var y string
	if err := db.QueryRow("SELECT x, y FROM a").Scan(&x, &y); err != nil || x != 7 || y != "z" {
		t.Errorf("after migration: %d %q %v", x, y, err)
	}
	db.Close()

	// an older program refuses a newer database instead of damaging it
	if _, err := Open(path, v1); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("older program: %v", err)
	}

	// a failing migration leaves the version where it was
	bad := append(v2, "CREATE TABLE a (x INTEGER)")
	if _, err := Open(path, bad); err == nil || !strings.Contains(err.Error(), "migration 3") {
		t.Errorf("bad migration: %v", err)
	}
	if v := version(t, path, v2); v != 2 {
		t.Errorf("version after a failed migration: %d", v)
	}
}

func TestMemory(t *testing.T) {
	if v := version(t, "", []string{"CREATE TABLE a (x)"}); v != 1 {
		t.Errorf("in-memory version %d", v)
	}
}

// Queries over a long history must not spill to temporary files: that
// wrote over 100 GB a day to the disk. Every connection needs the setting,
// one opened again later too.
func TestTemporaryDataInMemory(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "x.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for range 2 {
		var v int
		if err := db.QueryRow("PRAGMA temp_store").Scan(&v); err != nil || v != 2 {
			t.Fatalf("temp_store = %d (%v), want 2 (MEMORY)", v, err)
		}
		db.SetMaxIdleConns(0) // drops the connection: the next one is new
	}
}
