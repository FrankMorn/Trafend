package engine

import (
	"testing"

	"trafend.local/core/internal/persist"
)

// TestOwnLogin: the app's own 开机时启动 is not told, from any folder; a
// look-alike is.
func TestOwnLogin(t *testing.T) {
	run := persist.Entry{Kind: persist.KindRun, Name: "app.otosan.trafend"}
	if !ownLogin(run, `C:\playground\Trafend\dist-wfp27\windows-amd64\Trafend.exe`) {
		t.Fatal("own login item told")
	}
	if ownLogin(run, `C:\Users\x\AppData\Local\Temp\evil.exe`) {
		t.Fatal("another program under Trafend's name skipped")
	}
	if ownLogin(persist.Entry{Kind: persist.KindRun, Name: "Updater"}, `C:\Temp\Trafend.exe`) {
		t.Fatal("a look-alike file name skipped")
	}
}
