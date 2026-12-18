package winfw

import (
	"os"
	"testing"
)

// TestLiveSockets lists this computer's open TCP and UDP sockets (no
// admin needed): TRAFEND_LIVE_EXPOSURE=1 go test -run LiveSockets -v ./internal/platform/winfw
func TestLiveSockets(t *testing.T) {
	if os.Getenv("TRAFEND_LIVE_EXPOSURE") == "" {
		t.Skip("set TRAFEND_LIVE_EXPOSURE=1")
	}
	tcp, udp := listeners(), udpSockets()
	if len(tcp) == 0 {
		t.Fatal("no listening TCP socket at all")
	}
	for _, s := range tcp {
		t.Logf("tcp %v pid %d", s.local, s.pid)
	}
	for _, s := range udp {
		t.Logf("udp %v pid %d", s.local, s.pid)
	}
}
