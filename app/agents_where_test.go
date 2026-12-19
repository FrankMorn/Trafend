package main

import (
	"testing"
	"time"
)

// TestGroupRuns: three or more throwaway folders of one name and launcher
// are one row; two are left alone, as is an ordinary project.
func TestGroupRuns(t *testing.T) {
	at := time.Now()
	p := func(dir, via string) agentProject {
		return agentProject{dir: dir, via: via, kinds: []string{"claude"}, names: []string{"Claude Code"}, first: at, last: at, conns: 1}
	}
	got := groupRuns([]agentProject{
		p(`C:\t\claude-run-1236213726`, "magpie"), p(`C:\t\claude-run-1855172713`, "magpie"), p(`C:\t\claude-run-777277563`, "magpie"),
		p(`C:\t\job-20261218`, "x"), p(`C:\t\job-20261217`, "x"),
		p(`C:\code\Trafend`, ""),
	})
	if len(got) != 4 {
		t.Fatalf("%d rows: %+v", len(got), got)
	}
	if got[0].runs != 3 || projectName(got[0].dir) != "claude-run-*" || got[0].conns != 3 {
		t.Fatalf("group: %+v", got[0])
	}
}
