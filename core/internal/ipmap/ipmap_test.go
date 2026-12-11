package ipmap

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func clock(m *Map) *time.Time {
	t := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return t }
	return &t
}

var ip = netip.MustParseAddr("93.184.216.34")

// An app's own lookup wins; another app's lookup shows only through the
// global scope, so one app's domain is not pinned on another.
func TestScopes(t *testing.T) {
	m := New()
	clock(m)
	m.Add("chrome", ip, "a.example", nil, time.Minute)
	m.Add("edge", ip, "b.example", nil, time.Minute)
	if e, _ := m.Lookup("chrome", ip); e.Domain != "a.example" {
		t.Errorf("chrome sees %q", e.Domain)
	}
	if e, _ := m.Lookup("edge", ip); e.Domain != "b.example" {
		t.Errorf("edge sees %q", e.Domain)
	}
	// an app that never looked the address up falls back to the latest
	if e, ok := m.Lookup("curl", ip); !ok || e.Domain != "b.example" {
		t.Errorf("curl sees %q %v", e.Domain, ok)
	}
	// system lookups fill only the global scope
	other := netip.MustParseAddr("1.1.1.1")
	m.Add(Global, other, "sys.example", []string{"cdn.example"}, time.Minute)
	if e, ok := m.Lookup("chrome", other); !ok || e.Domain != "sys.example" || e.CNAMEs[0] != "cdn.example" {
		t.Errorf("global: %+v %v", e, ok)
	}
}

// IPv4-mapped IPv6 addresses are the same address.
func TestUnmap(t *testing.T) {
	m := New()
	clock(m)
	m.Add("app", netip.MustParseAddr("::ffff:93.184.216.34"), "a.example", nil, time.Minute)
	if _, ok := m.Lookup("app", ip); !ok {
		t.Error("mapped address not found as IPv4")
	}
}

// Entries live for TTL+Keep, then lookups miss and Clean drops them.
func TestExpiry(t *testing.T) {
	m := New()
	now := clock(m)
	m.Keep = 10 * time.Minute
	m.Add("app", ip, "a.example", nil, time.Minute)
	*now = now.Add(10*time.Minute + 59*time.Second)
	if _, ok := m.Lookup("app", ip); !ok {
		t.Error("expired before TTL+Keep")
	}
	*now = now.Add(time.Second)
	if _, ok := m.Lookup("app", ip); ok {
		t.Error("still there after TTL+Keep")
	}
	if n := m.Clean(); n != 2 || m.Len() != 0 { // app scope and global
		t.Errorf("Clean dropped %d, %d left", n, m.Len())
	}
}

func TestConcurrent(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
			for range 1000 {
				m.Add("app", a, "x.example", nil, time.Minute)
				m.Lookup("app", a)
				m.Clean()
			}
		}()
	}
	wg.Wait()
}
