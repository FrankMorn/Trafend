package windivert

import (
	"encoding/hex"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// TestETWLive prints the kernel network events around one curl: as
// administrator, with TRAFEND_WFP_LIVE=1.
func TestETWLive(t *testing.T) {
	if os.Getenv("TRAFEND_WFP_LIVE") != "1" {
		t.Skip("set TRAFEND_WFP_LIVE=1 and run as administrator")
	}
	curlPID := 0
	var mu sync.Mutex
	var lines []string
	s, err := startETW(func(e etwEvent) {
		if e.process {
			return
		}
		id, data := e.id, e.data
		mu.Lock()
		defer mu.Unlock()
		pid := 0
		if len(data) >= 4 {
			pid = int(data[0]) | int(data[1])<<8 | int(data[2])<<16 | int(data[3])<<24
		}
		if (pid == curlPID || id == 12 || id == 15) && len(lines) < 400 {
			lines = append(lines, string(rune('0'+id/10))+string(rune('0'+id%10))+" "+hex.EncodeToString(data))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	cmd := exec.Command("curl.exe", "-s", "-o", "NUL", "--max-time", "4", "http://1.1.1.1/")
	cmd.Start()
	mu.Lock()
	curlPID = cmd.Process.Pid
	mu.Unlock()
	cmd.Wait()
	time.Sleep(3 * time.Second)
	s.stop()
	mu.Lock()
	defer mu.Unlock()
	t.Logf("curl pid %d (%08x little-endian), %d events, %d raw, ProcessTrace=%d", curlPID, curlPID, len(lines), etwRaw.Load(), etwProcessResult.Load())
	for _, l := range lines {
		if len(l) > 3+8 {
			t.Log(l)
		}
	}
}
