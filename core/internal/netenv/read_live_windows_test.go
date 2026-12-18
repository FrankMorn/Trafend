package netenv

import "testing"

// TestReadLive reads this computer's network (read only; needs no admin).
func TestReadLive(t *testing.T) {
	s, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if !s.Online() {
		t.Skip("offline")
	}
	t.Logf("iface=%q wifi=%v ssid=%q local=%v gw=%v gwmac=%q dns=%v cat=%q name=%q neighbors=%d",
		s.Interface, s.Wireless, s.SSID, s.Local, s.Gateway, s.GatewayMAC, s.DNS, s.Category, s.Name, len(s.Neighbors))
	for _, n := range s.Neighbors {
		t.Logf("  %v %s reachable=%v random=%v", n.IP, n.MAC, n.Reachable, RandomMAC(n.MAC))
	}
	if s.GatewayMAC == "" {
		t.Log("the gateway has no neighbour entry yet")
	}
}
