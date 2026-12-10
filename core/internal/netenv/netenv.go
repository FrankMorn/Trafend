// Package netenv watches the network: address changes and captive portals
// (design §4.10, §7.4).
package netenv

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Fingerprint summarises the interfaces that are up and their addresses;
// it changes when the network changes.
func Fingerprint() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			parts = append(parts, i.Name+"="+a.String())
		}
	}
	slices.Sort(parts)
	h := sha256.Sum256([]byte(strings.Join(parts, ",")))
	return string(h[:8])
}

// Watcher polls for network changes.
type Watcher struct {
	Interval time.Duration
	OnChange func()
	last     string
}

// Run polls until ctx ends.
func (w *Watcher) Run(ctx context.Context) error {
	if w.Interval == 0 {
		w.Interval = 5 * time.Second
	}
	w.last = Fingerprint()
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			fp := Fingerprint()
			if fp != w.last {
				w.last = fp
				if w.OnChange != nil {
					w.OnChange()
				}
			}
		}
	}
}

// Portal is the result of a captive portal check.
type Portal struct {
	Captive bool
	Domains []string // the login page's host, to let through
	Checked time.Time
	Online  bool
}

// CheckURL answers "Success" when the network is open.
var CheckURL = "http://captive.apple.com/hotspot-detect.html"

// Detector checks for captive portals.
type Detector struct {
	mu   sync.Mutex
	last Portal
	// Client must not use Trafend's own filtering; the default dials
	// directly.
	Client *http.Client
}

// Check fetches the check page without following redirects: anything but
// the expected page means a portal sits in between.
func (d *Detector) Check(ctx context.Context) Portal {
	c := d.Client
	if c == nil {
		c = &http.Client{Timeout: 6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	p := Portal{Checked: time.Now()}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, CheckURL, nil)
	resp, err := c.Do(req)
	if err != nil {
		d.set(p)
		return p // offline: not a portal
	}
	defer resp.Body.Close()
	p.Online = true
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK && strings.Contains(string(body), "Success") {
		d.set(p)
		return p
	}
	p.Captive = true
	if loc := resp.Header.Get("Location"); loc != "" {
		if u, err := url.Parse(loc); err == nil && u.Hostname() != "" {
			p.Domains = append(p.Domains, strings.ToLower(u.Hostname()))
		}
	}
	d.set(p)
	return p
}

func (d *Detector) set(p Portal) {
	d.mu.Lock()
	d.last = p
	d.mu.Unlock()
}

// Last returns the latest result.
func (d *Detector) Last() Portal {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.last
}
