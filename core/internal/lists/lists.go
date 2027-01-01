// Package lists downloads, compiles and matches the block lists
// (design §4.5).
package lists

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"log/slog"
	"math/bits"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

	"trafend.local/core/internal/catalog"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Source is one list to download. Licences are recorded in
// docs/licenses/lists.md; only permissive sources are used (no GPL lists).
type Source struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	License  string `json:"license"`
	// Mirrors are tried in turn when URL fails: GitHub and GitLab are
	// often unreachable from mainland China.
	Mirrors []string `json:"mirrors,omitempty"`
	// Guard drops entries that are popular sites (popular.txt), for lists
	// known to catch some by mistake.
	Guard bool   `json:"guard,omitempty"`
	Note  string `json:"note,omitempty"` // why this list, for whoever edits the catalog
}

// Fix is a domain Trafend itself keeps unblocked ("修正误拦"): lists are
// known to catch it and blocking it breaks common sites.
type Fix struct {
	Domain string `json:"domain"`
	Why    string `json:"why,omitempty"`
}

// listCatalog is lists.json in the catalog bundle.
type listCatalog struct {
	Sources []Source `json:"sources"`
	Fixes   []Fix    `json:"fixes"`
}

var listCat atomic.Pointer[listCatalog]

func init() {
	if err := LoadCatalog(catalog.Builtin().Files["lists.json"]); err != nil {
		panic("lists: lists.json: " + err.Error())
	}
}

// LoadCatalog checks the list sources and fixes of a catalog and, when
// they are sound, puts them in use for lists made from now on.
func LoadCatalog(data []byte) error {
	var c listCatalog
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	if len(c.Sources) == 0 {
		return errors.New("no list sources")
	}
	if len(c.Sources) > 32 {
		return errors.New("more than 32 list sources") // a bit each in set.domains
	}
	names := map[string]bool{}
	for _, s := range c.Sources {
		if bitOf(s.Category) == 0 || s.Name == "" || names[s.Name] || s.License == "" {
			return fmt.Errorf("list %q: bad category, name or licence", s.Name)
		}
		names[s.Name] = true
		for _, u := range append([]string{s.URL}, s.Mirrors...) {
			if !strings.HasPrefix(u, "https://") {
				return fmt.Errorf("list %q: %q is not https", s.Name, u)
			}
		}
	}
	for _, f := range c.Fixes {
		if f.Domain == "" || f.Domain != strings.ToLower(f.Domain) || strings.ContainsAny(f.Domain, ":/ *") {
			return fmt.Errorf("bad fix %q", f.Domain)
		}
	}
	listCat.Store(&c)
	return nil
}

// DefaultSources are the lists the catalog names.
func DefaultSources() []Source { return slices.Clone(listCat.Load().Sources) }

// Fixes are the domains kept unblocked.
func Fixes() []string {
	var out []string
	for _, f := range listCat.Load().Fixes {
		out = append(out, f.Domain)
	}
	return out
}

// set holds the list domains by a 64-bit hash, not the names: half a
// million names would take 45 MB, their hashes a third of that. A
// collision (about 1 in 10^8 for this many) at worst blocks an unlisted
// domain, which the user can let through.
type set struct {
	domains map[uint64]uint32 // bit per source; a map slot holds a uint32 as cheaply as a uint8
	cats    []uint8           // source → its category bit
	names   []string          // source → its name
	samples map[uint8][]string
}

var seed = maphash.MakeSeed()

func newSet(n int) *set {
	return &set{domains: make(map[uint64]uint32, n), samples: map[uint8][]string{}}
}

// source adds a source and returns its index for add.
func (s *set) source(name, cat string) int {
	s.cats = append(s.cats, bitOf(cat))
	s.names = append(s.names, name)
	return len(s.cats) - 1
}

func (s *set) add(d string, src int) {
	s.domains[maphash.String(seed, d)] |= 1 << src
	if bit := s.cats[src]; len(s.samples[bit]) < 8 {
		s.samples[bit] = append(s.samples[bit], d)
	}
}

// get is the category bits of the lists d is on.
func (s *set) get(d string) uint8 {
	var cats uint8
	for src := s.domains[maphash.String(seed, d)]; src != 0; src &= src - 1 {
		cats |= s.cats[bits.TrailingZeros32(src)]
	}
	return cats
}

// sources names the lists of category bit cat that d is on.
func (s *set) sources(d string, cat uint8) []string {
	var out []string
	src := s.domains[maphash.String(seed, d)]
	for i := range s.cats {
		if src&(1<<i) != 0 && s.cats[i] == cat {
			out = append(out, s.names[i])
		}
	}
	return out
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
	updated atomic.Bool // an Update ran since start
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
		client = &http.Client{} // fetch limits each download
	}
	if log == nil {
		log = slog.Default()
	}
	l := &Lists{dir: dir, sources: sources, client: client, log: log,
		fixes: map[string]bool{}, info: map[string]apitypes.ListInfo{}, user: map[string]bool{}}
	for _, d := range Fixes() {
		l.fixes[d] = true
	}
	l.cur.Store(newSet(0))
	return l
}

// Ready reports whether lists have been loaded once. Until then nothing is
// blocked by lists (design: "保护尚未就绪").
func (l *Lists) Ready() bool { return l.ready.Load() }

// Match reports the category of the first list domain matches: the domain
// itself or a parent, up to the registrable domain. Fixes and user-allowed
// domains are never matched.
func (l *Lists) Match(domain string, enabled func(cat string) bool) (cat, matched string, ok bool) {
	cat, matched, _, ok = l.MatchSources(domain, enabled)
	return
}

// MatchSources is Match that also names the lists the match is on
// (URLhaus, anti-AD…).
func (l *Lists) MatchSources(domain string, enabled func(cat string) bool) (cat, matched string, sources []string, ok bool) {
	s := l.cur.Load()
	for _, d := range parents(domain) {
		if l.fixes[d] || l.isUserAllowed(d) {
			return "", "", nil, false
		}
	}
	for _, d := range parents(domain) {
		bits := s.get(d)
		if bits == 0 || shared(d) {
			continue
		}
		for _, c := range catOrder {
			if bits&bitOf(c) != 0 && enabled(c) {
				return c, d, s.sources(d, bitOf(c)), true
			}
		}
	}
	return "", "", nil, false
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
// shared reports a host whose subdomains belong to different owners: it is
// on the public suffix list (s3-ap-northeast-1.amazonaws.com, github.io).
// Lists built from malware URLs name such a host when one bucket on it
// served malware, which would block everyone's; an entry for the bucket's
// own subdomain still blocks.
func shared(d string) bool {
	suffix, _ := publicsuffix.PublicSuffix(d)
	return suffix == d
}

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
	l.adopt()
	return l.compile(nil)
}

// adopt gives a source that moved to a new address the copy from its old
// one, so its sites stay blocked until the new download is in. Only where
// there is no doubt: one source of the category without a file, one file
// of the category without a source.
func (l *Lists) adopt() {
	names := map[string]bool{}
	missing, spare := map[string][]string{}, map[string][]string{}
	for _, src := range l.sources {
		name := fileName(src)
		names[name] = true
		if _, err := os.Stat(filepath.Join(l.dir, name)); errors.Is(err, os.ErrNotExist) {
			missing[src.Category] = append(missing[src.Category], name)
		}
	}
	entries, _ := os.ReadDir(l.dir)
	for _, e := range entries {
		if name := e.Name(); listFile.MatchString(name) && strings.HasSuffix(name, ".txt") && !names[name] {
			cat, _, _ := strings.Cut(name, "-")
			spare[cat] = append(spare[cat], name)
		}
	}
	for cat, m := range missing {
		if s := spare[cat]; len(m) == 1 && len(s) == 1 {
			if os.Rename(filepath.Join(l.dir, s[0]), filepath.Join(l.dir, m[0])) == nil {
				l.log.Info("list moved: using the copy from its old address until the new one is in", "file", m[0])
			}
		}
	}
}

// Update downloads every list and recompiles. A list that fails to
// download keeps its previous copy. They download side by side, and the
// very first time each is in use as soon as it is in: a large one on a
// slow connection holds up no other.
func (l *Lists) Update(ctx context.Context) error {
	defer l.updated.Store(true)
	first := !l.Ready()
	failed := make(map[string]error, len(l.sources))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, src := range l.sources {
		l.mu.Lock()
		prev := l.info[src.Name].Domains
		l.mu.Unlock()
		wg.Go(func() {
			err := l.fetch(ctx, src, filepath.Join(l.dir, fileName(src)), prev)
			mu.Lock()
			defer mu.Unlock()
			failed[src.Name] = err
			if first && err == nil {
				l.compile(nil)
			}
		})
	}
	wg.Wait()
	err := l.compile(failed)
	l.prune()
	return err
}

// listFile is a downloaded list or its ETag: malware-593f9b8e.txt,
// malware-593f9b8e.txt.593f9b8e.etag.
var listFile = regexp.MustCompile(`^[a-z]+-[0-9a-f]{8}\.txt(\.[0-9a-f]{8}\.etag)?$`)

// prune removes lists no source downloads any more (a source dropped, or
// moved to a new address): nothing reads them, they only take room.
func (l *Lists) prune() {
	keep := map[string]bool{}
	for _, src := range l.sources {
		keep[fileName(src)] = true
	}
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !listFile.MatchString(name) {
			continue
		}
		if list, _, _ := strings.Cut(name, ".txt"); keep[list+".txt"] {
			continue
		}
		if err := os.Remove(filepath.Join(l.dir, name)); err == nil {
			l.log.Info("removed an unused list", "file", name)
		}
	}
}

// StaleAfter is how long a list may go without a successful update
// before the status turns yellow.
const StaleAfter = 7 * 24 * time.Hour

// Problem describes, in plain words, what is wrong with the lists that
// the user should know ("" when nothing): a list that has not been
// updated for a week, one that never arrived while others did, or a
// download that was refused for shrinking.
// Before the first update since start nothing counts as stale: the
// computer may just have been off.
func (l *Lists) Problem(now time.Time) string {
	var oldest time.Time
	missing := ""
	for _, i := range l.Info() {
		if errors.Is(errorOf(i.Error), errShrank) {
			return l10n.Tf("「%s」本次下载的内容大幅减少，可能已损坏，继续使用上一版", i.Source)
		}
		if i.Domains == 0 && i.Error != "" && missing == "" {
			missing = i.Source
		}
		if i.Domains > 0 && !i.Updated.IsZero() && (oldest.IsZero() || i.Updated.Before(oldest)) {
			oldest = i.Updated
		}
	}
	if l.updated.Load() && missing != "" && !oldest.IsZero() {
		// others came through: not the network, this list's address
		return l10n.Tf("「%s」下载失败，它包含的网站暂时不会被拦截", missing)
	}
	if l.updated.Load() && !oldest.IsZero() && now.Sub(oldest) > StaleAfter {
		days := int(now.Sub(oldest).Hours() / 24)
		return l10n.Tn(days, "拦截列表已 %d 天未能更新，可能无法拦截新出现的恶意网站", days)
	}
	return ""
}

// errShrank: a download had far fewer domains than the copy in use.
var errShrank = errors.New("list shrank")

func errorOf(s string) error {
	if strings.HasPrefix(s, errShrank.Error()) {
		return errShrank
	}
	return nil
}

// compile reads the lists on disk and puts them in use. failed is how
// each download just went, nil when none was tried.
func (l *Lists) compile(failed map[string]error) error {
	next := newSet(700_000)
	var errs []error
	loaded := 0
	for _, src := range l.sources {
		path := filepath.Join(l.dir, fileName(src))
		info := apitypes.ListInfo{Category: src.Category, Source: src.Name}
		if err := failed[src.Name]; err != nil {
			info.Error = err.Error()
			errs = append(errs, fmt.Errorf("%s: %w", src.Name, err))
		}
		f, err := os.Open(path)
		if err != nil {
			if info.Error == "" && failed != nil {
				info.Error = err.Error()
			}
			l.setInfo(src.Name, info)
			continue
		}
		idx := next.source(src.Name, src.Category)
		n, err := Parse(f, func(d string) {
			if !src.Guard || !popular(d) {
				next.add(d, idx)
			}
		})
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
	next := newSet(0)
	for cat, r := range lists {
		idx := next.source(cat, cat)
		if _, err := Parse(r, func(d string) { next.add(d, idx) }); err != nil {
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
// prev is how many domains the copy in use has (0: none): a download with
// less than half as many is refused, keeping that copy, as a list broken
// upstream or cut short on the way would otherwise quietly replace it.
func (l *Lists) fetch(ctx context.Context, src Source, path string, prev int) error {
	var errs []error
	for _, u := range append([]string{src.URL}, src.Mirrors...) {
		cctx, cancel := context.WithTimeout(ctx, fetchMax)
		err := l.fetchURL(cctx, u, path, prev)
		cancel()
		if err == nil || errors.Is(err, errShrank) {
			return err // a mirror would serve the same shrunken list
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

// A download may take long on a slow connection (the largest list is
// 11 MB) as long as it moves: one that stalls gives way to a mirror.
const fetchMax = 10 * time.Minute

var fetchStall = 30 * time.Second

// stallReader cancels the request when nothing arrives for fetchStall.
type stallReader struct {
	r io.Reader
	t *time.Timer
}

func (s stallReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if n > 0 {
		s.t.Reset(fetchStall)
	}
	return n, err
}

func (l *Lists) fetchURL(ctx context.Context, url, path string, prev int) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(fetchStall, cancel)
	defer stall.Stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Trafend")
	// The ETag is kept per URL: mirrors make their own.
	h := sha256.Sum256([]byte(url))
	etagPath := path + "." + hex.EncodeToString(h[:4]) + ".etag"
	if st, err := os.Stat(path); err == nil {
		req.Header.Set("If-Modified-Since", st.ModTime().UTC().Format(http.TimeFormat))
		if tag, err := os.ReadFile(etagPath); err == nil && len(tag) > 0 {
			req.Header.Set("If-None-Match", string(tag))
		}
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
	n, err := Parse(io.TeeReader(io.LimitReader(stallReader{resp.Body, stall}, 64<<20), tmp), func(string) {})
	tmp.Close()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("list is empty")
	}
	if prev > 0 && n < prev/2 {
		return fmt.Errorf("%w from %d to %d domains: keeping the copy in use", errShrank, prev, n)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if tag := resp.Header.Get("ETag"); tag != "" {
		os.WriteFile(etagPath, []byte(tag), 0o644)
	} else {
		os.Remove(etagPath)
	}
	return nil
}

// Parse reads hosts files ("0.0.0.0 example.com"), plain domain lists and
// simple adblock rules ("||example.com^"), calling add for every domain.
func Parse(r io.Reader, add func(domain string)) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			line, first = strings.TrimPrefix(line, "\xef\xbb\xbf"), false // a byte order mark
		}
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
	for _, d := range l.cur.Load().samples[bitOf(cat)] {
		if !l.fixes[d] && !l.isUserAllowed(d) {
			return d
		}
	}
	return ""
}
