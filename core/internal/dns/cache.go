package dns

import (
	"container/list"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

type cacheKey struct {
	name  string
	qtype uint16
}

type cacheEntry struct {
	key     cacheKey
	msg     *mdns.Msg
	stored  time.Time
	expires time.Time
}

// Cache is an LRU cache with TTL expiry.
type Cache struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[cacheKey]*list.Element
	now   func() time.Time
}

// NewCache makes a cache of capacity entries.
func NewCache(capacity int) *Cache {
	return &Cache{cap: capacity, ll: list.New(), items: map[cacheKey]*list.Element{}, now: time.Now}
}

func keyOf(name string, qtype uint16) cacheKey {
	return cacheKey{strings.ToLower(mdns.Fqdn(name)), qtype}
}

// Get returns a copy of a fresh answer with TTLs counted down.
func (c *Cache) Get(name string, qtype uint16) (*mdns.Msg, bool) {
	k := keyOf(name, qtype)
	now := c.now()
	c.mu.Lock()
	el, ok := c.items[k]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	e := el.Value.(*cacheEntry)
	if !now.Before(e.expires) {
		c.ll.Remove(el)
		delete(c.items, k)
		c.mu.Unlock()
		return nil, false
	}
	c.ll.MoveToFront(el)
	m := e.msg.Copy()
	age := uint32(now.Sub(e.stored) / time.Second)
	c.mu.Unlock()
	for _, rrs := range [][]mdns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == mdns.TypeOPT {
				continue
			}
			if h.Ttl > age {
				h.Ttl -= age
			} else {
				h.Ttl = 1
			}
		}
	}
	return m, true
}

// Put stores an answer for its minimum TTL (negative answers: SOA minimum,
// capped at 5 minutes).
func (c *Cache) Put(name string, qtype uint16, m *mdns.Msg) {
	ttl := minTTL(m)
	if ttl <= 0 {
		return
	}
	k := keyOf(name, qtype)
	now := c.now()
	e := &cacheEntry{key: k, msg: m.Copy(), stored: now, expires: now.Add(ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		el.Value = e
		c.ll.MoveToFront(el)
		return
	}
	c.items[k] = c.ll.PushFront(e)
	for c.ll.Len() > c.cap {
		last := c.ll.Back()
		c.ll.Remove(last)
		delete(c.items, last.Value.(*cacheEntry).key)
	}
}

// Delete removes one entry.
func (c *Cache) Delete(name string, qtype uint16) {
	k := keyOf(name, qtype)
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.ll.Remove(el)
		delete(c.items, k)
	}
}

// Flush empties the cache.
func (c *Cache) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.items = map[cacheKey]*list.Element{}
}

// Len is the number of entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

func minTTL(m *mdns.Msg) time.Duration {
	if m.Rcode != mdns.RcodeSuccess && m.Rcode != mdns.RcodeNameError {
		return 0
	}
	min := uint32(0)
	set := false
	for _, rr := range m.Answer {
		if t := rr.Header().Ttl; !set || t < min {
			min, set = t, true
		}
	}
	if !set {
		for _, rr := range m.Ns {
			if soa, ok := rr.(*mdns.SOA); ok {
				min, set = soa.Minttl, true
				if soa.Hdr.Ttl < min {
					min = soa.Hdr.Ttl
				}
			}
		}
		if !set {
			min = 30
		}
		if min > 300 {
			min = 300
		}
	}
	return time.Duration(min) * time.Second
}
