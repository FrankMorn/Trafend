package engine

import (
	"testing"
	"time"
)

func TestFailOpens(t *testing.T) {
	e := &Engine{opts: Options{DataDir: t.TempDir()}}
	now := time.Now()
	if n := e.failOpens(now); n != 0 {
		t.Fatalf("none recorded: %d", n)
	}
	e.noteFailOpen(now.Add(-30 * time.Hour)) // a day and more ago
	e.noteFailOpen(now.Add(-2 * time.Hour))
	e.noteFailOpen(now.Add(-time.Minute))
	if n := e.failOpens(now); n != 2 {
		t.Errorf("in the past day: %d, want 2", n)
	}
	e.noteFailOpen(now.Add(8 * 24 * time.Hour)) // a week later the old ones are dropped
	if got := len(readFailOpens(e.path(failOpenFile))); got != 1 {
		t.Errorf("kept %d records, want 1", got)
	}
}
