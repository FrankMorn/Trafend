// Package lists downloads, compiles and matches the block lists
// (design §4.5).
package lists

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

	"trafend.local/core/pkg/apitypes"
)

// Source is one list to download. Licences are recorded in
// docs/licenses/lists.md; only permissive sources are used (no GPL lists).
type Source struct {
	Category string
	Name     string
	URL      string
	License  string
	// Mirrors are tried in turn when URL fails: GitHub and GitLab are
	// often unreachable from mainland China.
	Mirrors []string
}

// DefaultSources are the built-in lists.
var DefaultSources = []Source{
	// abuse.ch retired its keyless exports (2026-10-21); this mirror republishes
	// the URLhaus data every 12 hours.
	{Category: apitypes.ListMalware, Name: "URLhaus (malware-filter)", License: "CC0",
		URL: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
		Mirrors: []string{"https://malware-filter.pages.dev/urlhaus-filter-hosts.txt",
			"https://curbengh.github.io/malware-filter/urlhaus-filter-hosts.txt"}},
	{Category: apitypes.ListAds, Name: "StevenBlack hosts", License: "MIT",
		URL:     "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		Mirrors: jsdelivr("StevenBlack/hosts@master/hosts")},
	// Chinese ad, tracking and analytics domains, which the lists above
	// hardly cover; its own mirror is reachable from mainland China.
	{Category: apitypes.ListAds, Name: "anti-AD", License: "MIT",
		URL: "https://anti-ad.net/domains.txt",
		Mirrors: append([]string{"https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-domains.txt"},
			jsdelivr("privacy-protection-tools/anti-AD@master/anti-ad-domains.txt")...)},
	{Category: apitypes.ListAdult, Name: "StevenBlack porn-only", License: "MIT",
		URL:     "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
		Mirrors: jsdelivr("StevenBlack/hosts@master/alternates/porn-only/hosts")},
}

// jsdelivr is a GitHub file on jsDelivr's CDNs.
func jsdelivr(path string) []string {
	var out []string
	for _, host := range []string{"cdn.jsdelivr.net", "fastly.jsdelivr.net", "gcore.jsdelivr.net"} {
		out = append(out, "https://"+host+"/gh/"+path)
	}
	return out
}

// Fixes are domains Trafend itself keeps unblocked ("修正误拦"): lists are
// known to catch them and blocking them breaks common sites.
var Fixes = []string{
	"s.youtube.com", "www.googleadservices.com.cn",
	"clients4.google.com", "clients2.google.com",
	"login.microsoftonline.com", "msftconnecttest.com",
	"captive.apple.com", "connectivitycheck.gstatic.com",
	"dl.google.com", "itunes.apple.com", "apps.apple.com",
	"cdn.jsdelivr.net", "github.com", "raw.githubusercontent.com",
}

type set struct {
	domains map[string]uint8 // bit per category
}

const (
	bitMalware = 1 << iota
	bitAds
	bitAdult
)

func bitOf(cat string) uint8 {
	switch cat {
	case apitypes.ListMalware:
		return bitMalware
	case apitypes.ListAds:
		return bitAds
	case apitypes.ListAdult:
		return bitAdult
	}
	return 0
}

// order of precedence when a domain is on several lists.
var catOrder = []string{apitypes.ListMalware, apitypes.ListAdult, apitypes.ListAds}

// Lists holds the compiled lists; matching is lock-free.
type Lists struct {
	cur     atomic.Pointer[set]
	fixes   map[string]bool
	ready   atomic.Bool
	dir     string
	sources []Source
	client  *http.Client
	log     *slog.Logger

	mu   sync.Mutex
	info map[string]apitypes.ListInfo
	user map[string]bool // domains the user allowed ("这个网站坏了？")
}

// New makes empty lists that keep downloads in dir.
func New(dir string, sources []Source, client *http.Client, log *slog.Logger) *Lists {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	if log == nil {
		log = slog.Default()
	}
	l := &Lists{dir: dir, sources: sources, client: client, log: log,
		fixes: map[string]bool{}, info: map[string]apitypes.ListInfo{}, user: map[string]bool{}}
	for _, d := range Fixes {
		l.fixes[d] = true
	}
	l.cur.Store(&set{domains: map[string]uint8{}})
	return l
}

// Ready reports whether lists have been loaded once. Until then nothing is
// blocked by lists (design: "保护尚未就绪").
func (l *Lists) Ready() bool { return l.ready.Load() }

// Match reports the category of the first list domain matches: the domain
// itself or a parent, up to the registrable domain. Fixes and user-allowed
// domains are never matched.
func (l *Lists) Match(domain string, enabled func(cat string) bool) (cat, matched string, ok bool) {
	s := l.cur.Load()
	for _, d := range parents(domain) {
		if l.fixes[d] || l.isUserAllowed(d) {
			return "", "", false
		}
	}
	for _, d := range parents(domain) {
		bits := s.domains[d]
		if bits == 0 {
			continue
		}
		for _, c := range catOrder {
			if bits&bitOf(c) != 0 && enabled(c) {
				return c, d, true
			}
		}
	}
	return "", "", false
}

func (l *Lists) isUserAllowed(d string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.user[d]
}

// AllowDomain adds domain to the user's allow list.
func (l *Lists) AllowDomain(domain string, allow bool) {
	domain = Normalize(domain)
	l.mu.Lock()
	if allow {
		l.user[domain] = true
	} else {
		delete(l.user, domain)
	}
	l.mu.Unlock()
}

// UserAllowed lists the user's allowed domains.
func (l *Lists) UserAllowed() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for d := range l.user {
		out = append(out, d)
	}
	return out
}

// SetUserAllowed replaces the user's allow list (when loading).
func (l *Lists) SetUserAllowed(ds []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.user = map[string]bool{}
	for _, d := range ds {
		l.user[Normalize(d)] = true
	}
}

// Normalize lowercases and strips the trailing dot.
func Normalize(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// parents returns domain and its parents down to the registrable domain:
// a.b.example.co.uk → a.b.example.co.uk, b.example.co.uk, example.co.uk.
func parents(domain string) []string {
	domain = Normalize(domain)
	if domain == "" {
		return nil
	}
	stop, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return []string{domain}
	}
	out := []string{domain}
	for d := domain; d != stop; {
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
		out = append(out, d)
	}
	return out
}

// Info describes the loaded lists.
func (l *Lists) Info() []apitypes.ListInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []apitypes.ListInfo
	for _, s := range l.sources {
		out = append(out, l.info[s.Name])
	}
	return out
}

// LoadCached compiles the lists already on disk (fast start).
func (l *Lists) LoadCached() error {
	return l.compile(false, context.Background())
}

// Update downloads every list and recompiles. A list that fails to
// download keeps its previous copy.
func (l *Lists) Update(ctx context.Context) error {
	return l.compile(true, ctx)
}

func (l *Lists) compile(download bool, ctx context.Context) error {
	next := &set{domains: make(map[string]uint8, 200_000)}
	var errs []error
	loaded := 0
	for _, src := range l.sources {
		path := filepath.Join(l.dir, fileName(src))
		info := apitypes.ListInfo{Category: src.Category, Source: src.Name}
		if download {
			if err := l.fetch(ctx, src, path); err != nil {
				info.Error = err.Error()
				errs = append(errs, fmt.Errorf("%s: %w", src.Name, err))
			}
		}
		f, err := os.Open(path)
		if err != nil {
			if info.Error == "" && download {
				info.Error = err.Error()
			}
			l.setInfo(src.Name, info)
			continue
		}
		n, err := Parse(f, func(d string) { next.domains[d] |= bitOf(src.Category) })
		f.Close()
		if err != nil {
			info.Error = err.Error()
		}
		if st, err := os.Stat(path); err == nil {
			info.Updated = st.ModTime()
		}
		info.Domains = n
		l.setInfo(src.Name, info)
		loaded++
	}
	if loaded > 0 {
		l.cur.Store(next)
		l.ready.Store(true)
	}
	return errors.Join(errs...)
}

func (l *Lists) setInfo(name string, info apitypes.ListInfo) {
	l.mu.Lock()
	l.info[name] = info
	l.mu.Unlock()
}

// Load compiles lists from readers (tests, bundled lists).
func (l *Lists) Load(lists map[string]io.Reader) error {
	next := &set{domains: map[string]uint8{}}
	for cat, r := range lists {
		if _, err := Parse(r, func(d string) { next.domains[d] |= bitOf(cat) }); err != nil {
			return err
		}
	}
	l.cur.Store(next)
	l.ready.Store(true)
	return nil
}

func fileName(s Source) string {
	h := sha256.Sum256([]byte(s.URL))
	return s.Category + "-" + hex.EncodeToString(h[:4]) + ".txt"
}

// fetch downloads a list from its URL or, failing that, its mirrors.
func (l *Lists) fetch(ctx context.Context, src Source, path string) error {
	var errs []error
	for _, u := range append([]string{src.URL}, src.Mirrors...) {
		cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		err := l.fetchURL(cctx, u, path)
		cancel()
		if err == nil {
			return nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) > 1 {
		l.log.Warn("lists: every mirror failed", "list", src.Name, "err", errors.Join(errs...))
	}
	return errs[0]
}

func (l *Lists) fetchURL(ctx context.Context, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Trafend")
	if st, err := os.Stat(path); err == nil {
		req.Header.Set("If-Modified-Since", st.ModTime().UTC().Format(http.TimeFormat))
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		now := time.Now()
		return os.Chtimes(path, now, now)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := os.MkdirAll(l.dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(l.dir, "dl-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Check it parses into something before replacing the old copy.
	n, err := Parse(io.TeeReader(io.LimitReader(resp.Body, 64<<20), tmp), func(string) {})
	tmp.Close()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("list is empty")
	}
	return os.Rename(tmp.Name(), path)
}

// Parse reads hosts files ("0.0.0.0 example.com"), plain domain lists and
// simple adblock rules ("||example.com^"), calling add for every domain.
func Parse(r io.Reader, add func(domain string)) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '!' || line[0] == '[' {
			continue
		}
		var d string
		if strings.HasPrefix(line, "||") {
			end := strings.IndexAny(line, "^$/")
			if end < 0 || line[end] != '^' || strings.Contains(line[end:], "$") {
				continue // only plain domain rules
			}
			d = line[2:end]
		} else {
			f := strings.Fields(line)
			switch len(f) {
			case 1:
				d = f[0]
			default:
				if f[0] != "0.0.0.0" && f[0] != "127.0.0.1" && f[0] != "::" && f[0] != "::1" {
					continue
				}
				d = f[1]
			}
		}
		d = Normalize(d)
		if !validDomain(d) {
			continue
		}
		add(d)
		n++
	}
	return n, sc.Err()
}

func validDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	switch d {
	case "localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0", "ip6-localhost", "ip6-loopback":
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	// bare IPs are not domains
	allDigits := true
	for i := 0; i < len(d); i++ {
		if d[i] != '.' && (d[i] < '0' || d[i] > '9') {
			allDigits = false
			break
		}
	}
	return !allDigits
}

// Sample returns one domain on the category's list ("" when the list is
// empty), for trying the block out in dev mode.
func (l *Lists) Sample(cat string) string {
	bit := bitOf(cat)
	for d, bits := range l.cur.Load().domains {
		if bits&bit != 0 && !l.fixes[d] && !l.isUserAllowed(d) {
			return d
		}
	}
	return ""
}
