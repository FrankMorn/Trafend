//go:build windows

package metered

import "testing"

// TestDetectLive reads this computer's network: it must not fail or hang,
// whatever the network is.
func TestDetectLive(t *testing.T) {
	cost, ok := systemCost()
	t.Logf("system cost %#x (read: %v), adapters %+v, state %+v", cost, ok, adapters(), Detect())
	if !ok {
		t.Log("the system cost could not be read; the hotspot check still works")
	}
}
