//go:build darwin && cgo

package quiet

import "testing"

// TestReason: someone is at this Mac while the test runs (or it is a
// headless runner, where any answer is fine): it must not crash.
func TestReason(t *testing.T) {
	t.Logf("quiet.Reason() = %q, idle %v", Reason(), Idle())
}
