// Package ipmap remembers which domain an IP address was resolved from, per
// app, so connections can be shown and judged by domain (design §4.4).
package ipmap

import (
	"net/netip"
	"sync"
	"time"
)

// Global is the scope of queries made on behalf of others (system services).
const Global = ""

// Entry is what a resolved IP maps back to.
type Entry struct {
	Domain  string
	CNAMEs  []string
	Expires time.Time
}

type key struct {
	app string
	ip  netip.Addr
}

// Map is safe for concurrent use; lookups are O(1).
type Map struct {
	mu  sync.RWMutex
	m   map[key]Entry
	now func() time.Time
	// Keep is how long an entry outlives its DNS TTL: apps connect a while
	// after resolving.
	Keep time.Duration
}

// New makes an empty map.
func New() *Map { return &Map{m: map[key]Entry{}, now: time.Now, Keep: 10 * time.Minute} }

// Add records that app resolved domain to ip. It also fills the global scope.
func (m *Map) Add(app string, ip netip.Addr, domain string, cnames []string, ttl time.Duration) {
	e := Entry{Domain: domain, CNAMEs: cnames, Expires: m.now().Add(ttl + m.Keep)}
	ip = ip.Unmap()
	m.mu.Lock()
	m.m[key{app, ip}] = e
	if app != Global {
		m.m[key{Global, ip}] = e
	}
	m.mu.Unlock()
}

// Lookup finds the domain app resolved ip from, falling back to the global
// scope.
func (m *Map) Lookup(app string, ip netip.Addr) (Entry, bool) {
	ip = ip.Unmap()
	now := m.now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	if e, ok := m.m[key{app, ip}]; ok && now.Before(e.Expires) {
		return e, true
	}
	if e, ok := m.m[key{Global, ip}]; ok && now.Before(e.Expires) {
		return e, true
	}
	return Entry{}, false
}

// Clean drops expired entries.
func (m *Map) Clean() int {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, e := range m.m {
		if !now.Before(e.Expires) {
			delete(m.m, k)
			n++
		}
	}
	return n
}

// Len is the number of entries.
func (m *Map) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.m)
}
