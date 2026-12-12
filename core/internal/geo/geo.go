// Package geo tells which country an IP address is in, from the free
// DB-IP "IP to Country Lite" database (CC BY 4.0: "IP Geolocation by
// DB-IP", https://db-ip.com). The database is not shipped: it is
// downloaded once a month into the data folder, like the block lists.
package geo

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
	"trafend.local/core/pkg/l10n"
)

// Attribution must be shown where countries are (the licence asks it).
const Attribution = "IP Geolocation by DB-IP"

const file = "dbip-country-lite.mmdb"

// DB looks up countries; with no database yet it knows none.
type DB struct {
	dir    string
	client *http.Client
	log    *slog.Logger
	now    func() time.Time

	mu    sync.RWMutex
	r     *maxminddb.Reader
	cache map[netip.Addr]Country
	lang  string // the language of the names in cache
}

// Country is where an address is.
type Country struct {
	Code string `maxminddb:"iso_code"`
	Name string // in the language in use when the database has it
}

// New returns a DB keeping its file in dir.
func New(dir string, client *http.Client, log *slog.Logger) *DB {
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &DB{dir: dir, client: client, log: log, now: time.Now}
}

// Load opens the downloaded database, if there is one.
func (d *DB) Load() error {
	b, err := os.ReadFile(filepath.Join(d.dir, file))
	if err != nil {
		return err
	}
	r, err := maxminddb.OpenBytes(b)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.r, d.cache = r, map[netip.Addr]Country{}
	d.mu.Unlock()
	return nil
}

// Ready reports whether countries can be looked up.
func (d *DB) Ready() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.r != nil
}

// Lookup returns the country of ip; zero when unknown or private.
func (d *DB) Lookup(ip string) Country {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return Country{}
	}
	a = a.Unmap()
	lang := l10n.Lang()
	d.mu.RLock()
	r := d.r
	c, ok := d.cache[a]
	ok = ok && d.lang == lang
	d.mu.RUnlock()
	if r == nil || ok {
		return c
	}
	var rec struct {
		Country struct {
			Code  string            `maxminddb:"iso_code"`
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"country"`
	}
	if err := r.Lookup(a).Decode(&rec); err == nil && rec.Country.Code != "" {
		c = Country{Code: rec.Country.Code, Name: nameOf(rec.Country.Code, rec.Country.Names)}
	}
	d.mu.Lock()
	if len(d.cache) > 50000 || d.lang != lang {
		clear(d.cache)
		d.lang = lang
	}
	d.cache[a] = c
	d.mu.Unlock()
	return c
}

// Short Chinese names people use, where the database's are long.
var short = map[string]string{
	"US": l10n.N("美国"), "GB": l10n.N("英国"), "KR": l10n.N("韩国"), "KP": l10n.N("朝鲜"), "RU": l10n.N("俄罗斯"), "HK": l10n.N("中国香港"), "MO": l10n.N("中国澳门"), "TW": l10n.N("中国台湾"),
	"CN": l10n.N("中国大陆"), "JP": l10n.N("日本"), "SG": l10n.N("新加坡"), "DE": l10n.N("德国"), "FR": l10n.N("法国"), "NL": l10n.N("荷兰"), "IE": l10n.N("爱尔兰"), "CA": l10n.N("加拿大"), "AU": l10n.N("澳大利亚"),
}

func nameOf(code string, names map[string]string) string {
	if n, ok := short[code]; ok {
		return l10n.T(n)
	}
	key := "en"
	switch l10n.Lang() {
	case l10n.Chinese:
		key = "zh-CN"
	case l10n.Japanese:
		key = "ja"
	}
	if n := names[key]; n != "" {
		return n
	}
	if n := names["en"]; n != "" {
		return n
	}
	return code
}

// Update downloads this month's database when the copy is older than 30
// days (DB-IP publishes one a month; last month's is tried when this
// month's is not out yet).
func (d *DB) Update(ctx context.Context) error {
	path := filepath.Join(d.dir, file)
	if st, err := os.Stat(path); err == nil && d.now().Sub(st.ModTime()) < 30*24*time.Hour {
		if !d.Ready() {
			return d.Load()
		}
		return nil
	}
	if err := os.MkdirAll(d.dir, 0o755); err != nil {
		return err
	}
	now := d.now().UTC()
	var err error
	for _, m := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz", m.Format("2006-01"))
		if err = d.fetch(ctx, url, path); err == nil {
			d.log.Info("geo: country database updated", "month", m.Format("2006-01"))
			return d.Load()
		}
	}
	return err
}

func (d *DB) fetch(ctx context.Context, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("geo: %s: %s", url, resp.Status)
	}
	z, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(z, 64<<20))
	if err != nil {
		return err
	}
	if _, err := maxminddb.OpenBytes(b); err != nil { // check before keeping it
		return fmt.Errorf("geo: bad database: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
