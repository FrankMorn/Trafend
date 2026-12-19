package exposure

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// TestLiveRouter reads this network's router over UPnP (read only):
// TRAFEND_LIVE_EXPOSURE=1 go test -run LiveRouter -v ./internal/exposure
func TestLiveRouter(t *testing.T) {
	if os.Getenv("TRAFEND_LIVE_EXPOSURE") == "" {
		t.Skip("set TRAFEND_LIVE_EXPOSURE=1")
	}
	var local []netip.Addr
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			local = append(local, p.Addr().Unmap())
		}
	}
	start := time.Now()
	r := Router(context.Background(), local, 2*time.Second)
	t.Logf("took %v: state %q name %q external %q mine %d others %d err %q",
		time.Since(start).Round(time.Millisecond), r.State, r.Name, r.ExternalIP, len(r.Mappings), r.Others, r.Error)
	for _, m := range r.Mappings {
		t.Logf("mapping %+v", m)
	}
}
