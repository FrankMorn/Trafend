package windivert

import (
	"testing"
	"unsafe"
)

// The net event structs must match Windows' x64 layout.
func TestNetEventLayout(t *testing.T) {
	var h netEventHeader
	if got := unsafe.Offsetof(h.AppID); got != 64 {
		t.Errorf("appId at %d, want 64", got)
	}
	if got := unsafe.Sizeof(h); got != 104 {
		t.Errorf("FWPM_NET_EVENT_HEADER2 is %d bytes, want 104", got)
	}
	var e netEvent3
	if got := unsafe.Offsetof(e.Type); got != 104 {
		t.Errorf("type at %d, want 104", got)
	}
	if got := unsafe.Offsetof(e.Detail); got != 112 {
		t.Errorf("detail at %d, want 112", got)
	}
	var d classifyDetail
	if got := unsafe.Offsetof(d.Direction); got != 24 {
		t.Errorf("msFwpDirection at %d, want 24", got)
	}
}

func TestAddr4(t *testing.T) {
	var b [16]byte
	b[0], b[1], b[2], b[3] = 4, 3, 2, 1 // 0x01020304 little-endian
	if got := addr4(b).String(); got != "1.2.3.4" {
		t.Errorf("addr4 = %s", got)
	}
}

func TestImageName(t *testing.T) {
	b := []byte{1, 0, 0, 0, 9, 9}
	for _, r := range `\Device\HarddiskVolume3\x\curl.exe` {
		b = append(b, byte(r), 0)
	}
	b = append(b, 0, 0, 7, 7)
	if got := imageName(b); got != `\Device\HarddiskVolume3\x\curl.exe` {
		t.Errorf("imageName = %q", got)
	}
}
