package netlog

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"trafend.local/core/pkg/apitypes"
)

// How many apps and destinations the flow picture shows by name.
const (
	flowApps  = 6
	flowDests = 7
)

// GeoLookup gives the country of an IP address: ISO code and name ("" when
// unknown).
type GeoLookup func(ip string) (code, name string)

// SetGeo lets the flow picture say where destinations are; attribution is
// shown with them.
func (l *Log) SetGeo(lookup GeoLookup, attribution func() string) {
	l.mu.Lock()
	l.geo, l.geoNote = lookup, attribution
	l.mu.Unlock()
}

type flowRow struct {
	app, name, domain, ip, reason string
	blocked                       bool
	hour, n, plain                int
	in, out                       int64
}

// Flow groups connections into app → destination traffic (see FlowMap);
// replay adds today hour by hour.
func (l *Log) Flow(live, replay bool) (apitypes.FlowMap, error) {
	m := apitypes.FlowMap{Live: live}
	if err := l.prepare(); err != nil {
		return m, err
	}
	now := l.now()
	day := dayStart(now)
	where, arg := `start >= ?`, day.UnixMilli()
	if live {
		// by the end index (an OR here reads the whole log)
		where = `id IN (SELECT id FROM connections WHERE end = 0
			UNION ALL SELECT id FROM connections WHERE end >= ?)`
		arg = now.Add(-time.Minute).UnixMilli()
		replay = false
	}
	rows, err := l.db.Query(`SELECT app_id, app_name, domain, remote_ip, verdict = 'block',
		CASE WHEN verdict != 'block' THEN '' WHEN list != '' THEN list ELSE decider END,
		MAX(0, (start - ?) / 3600000), COUNT(*), SUM(bytes_in), SUM(bytes_out),
		SUM(CASE WHEN kind = 'flow' AND remote_port = 80 THEN 1 ELSE 0 END)
		FROM connections WHERE `+where+` GROUP BY 1, 3, 4, 5, 6, 7`, day.UnixMilli(), arg)
	if err != nil {
		return m, err
	}
	var all []flowRow
	for rows.Next() {
		var r flowRow
		if err := rows.Scan(&r.app, &r.name, &r.domain, &r.ip, &r.blocked, &r.reason, &r.hour, &r.n, &r.in, &r.out, &r.plain); err != nil {
			rows.Close()
			return m, err
		}
		// plain HTTP to a website; apps' own protocols on port 80 to bare
		// IPs (VPN relays, say) carry their own encryption
		if r.plain > 0 && (r.domain == "" || harmlessPlain(r.domain)) {
			r.plain = 0
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return m, err
	}
	seen, history := l.seenBefore(day)
	l.mu.Lock()
	geo, note := l.geo, l.geoNote
	l.mu.Unlock()

	apps := map[string]*apitypes.FlowNode{}
	dests := map[string]*apitypes.FlowNode{}
	links := map[[2]string]*apitypes.FlowLink{}
	reasons := map[string]int{}
	countries := map[string]map[string]int{}
	destKeys := make([]string, len(all))
	for i, r := range all {
		a := apps[r.app]
		if a == nil {
			app := l.appName(r.app, r.name)
			a = &apitypes.FlowNode{Key: r.app, Name: app.Name, App: &app}
			apps[r.app] = a
		}
		if r.blocked {
			a.Blocked += r.n
			m.Blocked += r.n
			reasons[r.reason] += r.n
			continue
		}
		key, label := destOf(r.domain, r.ip)
		destKeys[i] = key
		d := dests[key]
		if d == nil {
			d = &apitypes.FlowNode{Key: key, Name: label}
			dests[key] = d
		}
		if r.domain != "" && len(d.Domains) < 3 && !slices.Contains(d.Domains, r.domain) {
			d.Domains = append(d.Domains, r.domain)
		}
		if geo != nil && r.ip != "" {
			if code, name := geo(r.ip); code != "" {
				if countries[key] == nil {
					countries[key] = map[string]int{}
				}
				countries[key][code+"|"+name] += r.n
			}
		}
		for _, n := range []*apitypes.FlowNode{a, d} {
			n.Bytes += r.in + r.out
			n.BytesIn += r.in
			n.BytesOut += r.out
			n.Conns += r.n
			n.Plain += r.plain
		}
		m.Bytes += r.in + r.out
		m.Conns += r.n
		k := [2]string{r.app, key}
		lk := links[k]
		if lk == nil {
			lk = &apitypes.FlowLink{App: r.app, Dest: key, New: history && !seen[r.app+"\x00"+key] && key[0] != '@'}
			links[k] = lk
		}
		addLink(lk, r)
	}
	for key, cs := range countries {
		best, n := "", 0
		for c, k := range cs {
			if k > n || (k == n && c < best) {
				best, n = c, k
			}
		}
		dests[key].CountryCode, dests[key].Country, _ = strings.Cut(best, "|")
	}
	for _, lk := range links {
		if lk.New {
			dests[lk.Dest].New = true
		}
	}
	appKey := top(apps, flowApps, "其他 %d 个应用", &m.Apps)
	destKey := top(dests, flowDests, "其他 %d 处", &m.Dests)
	m.Links = mergeLinks(links, appKey, destKey)
	for k, n := range reasons {
		m.BlockedBy = append(m.BlockedBy, apitypes.ReasonCount{Key: k, Count: n})
	}
	slices.SortFunc(m.BlockedBy, func(a, b apitypes.ReasonCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Key, b.Key))
	})
	if replay {
		m.Hours = make([]apitypes.FlowHour, 24)
		hours := make([]map[[2]string]*apitypes.FlowLink, 24)
		for i, r := range all {
			h := min(max(r.hour, 0), 23)
			if r.blocked {
				if m.Hours[h].Blocked == nil {
					m.Hours[h].Blocked = map[string]int{}
				}
				m.Hours[h].Blocked[appKey[r.app]] += r.n
				continue
			}
			if hours[h] == nil {
				hours[h] = map[[2]string]*apitypes.FlowLink{}
			}
			k := [2]string{appKey[r.app], destKey[destKeys[i]]}
			lk := hours[h][k]
			if lk == nil {
				lk = &apitypes.FlowLink{App: k[0], Dest: k[1]}
				hours[h][k] = lk
			}
			addLink(lk, r)
		}
		for h, hl := range hours {
			for _, lk := range hl {
				m.Hours[h].Links = append(m.Hours[h].Links, *lk)
			}
			sortLinks(m.Hours[h].Links)
		}
	}
	if len(countries) > 0 && note != nil {
		m.Geo = note()
	}
	return m, nil
}

// harmlessPlain is plain HTTP that carries nothing private: certificate
// checks, "am I online" probes, and signed updates.
func harmlessPlain(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, s := range []string{"ocsp", "crl", "msftconnecttest.com", "msftncsi.com", "connectivitycheck", "captive.apple.com",
		"detectportal.firefox.com", "windowsupdate.com", "download.microsoft.com", "delivery.mp.microsoft.com", "gstatic.com/generate_204",
		"digicert.com", "sectigo.com", "letsencrypt.org", "lencr.org", "globalsign.com", "entrust.net", "pki.goog", "apple.com/appleca"} {
		if strings.Contains(d, s) {
			return true
		}
	}
	return false
}

func addLink(lk *apitypes.FlowLink, r flowRow) {
	lk.Bytes += r.in + r.out
	lk.BytesIn += r.in
	lk.BytesOut += r.out
	lk.Conns += r.n
	lk.Plain += r.plain
}

func mergeLinks(links map[[2]string]*apitypes.FlowLink, appKey, destKey map[string]string) []apitypes.FlowLink {
	merged := map[[2]string]*apitypes.FlowLink{}
	for _, lk := range links {
		k := [2]string{appKey[lk.App], destKey[lk.Dest]}
		x := merged[k]
		if x == nil {
			x = &apitypes.FlowLink{App: k[0], Dest: k[1]}
			merged[k] = x
		}
		x.Bytes += lk.Bytes
		x.BytesIn += lk.BytesIn
		x.BytesOut += lk.BytesOut
		x.Conns += lk.Conns
		x.Plain += lk.Plain
		x.New = x.New || lk.New
	}
	out := make([]apitypes.FlowLink, 0, len(merged))
	for _, lk := range merged {
		out = append(out, *lk)
	}
	sortLinks(out)
	return out
}

func sortLinks(ls []apitypes.FlowLink) {
	slices.SortFunc(ls, func(a, b apitypes.FlowLink) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.App, b.App), cmp.Compare(a.Dest, b.Dest))
	})
}

// seenBefore is which app went to which destination before day (cached
// for the day), and whether there is any history before it at all: on the
// first day everything would be "new".
func (l *Log) seenBefore(day time.Time) (map[string]bool, bool) {
	l.mu.Lock()
	if l.seenDay.Equal(day) {
		s, h := l.seen, l.seenHistory
		l.mu.Unlock()
		return s, h
	}
	l.mu.Unlock()
	seen := map[string]bool{}
	history := false
	rows, err := l.db.Query(`SELECT DISTINCT app_id, domain FROM connections WHERE start < ? AND verdict != 'block'`, day.UnixMilli())
	if err == nil {
		for rows.Next() {
			var app, domain string
			if rows.Scan(&app, &domain) == nil {
				history = true
				key, _ := destOf(domain, "")
				seen[app+"\x00"+key] = true
			}
		}
		rows.Close()
	}
	l.mu.Lock()
	l.seenDay, l.seen, l.seenHistory = day, seen, history
	l.mu.Unlock()
	return seen, history
}

// weight orders nodes: traffic, then connections and blocks.
func weight(n *apitypes.FlowNode) int64 { return n.Bytes + int64(n.Conns+n.Blocked)*1024 }

// top puts the n biggest nodes in out and merges the rest into one "*"
// node; it returns where each key went.
func top(nodes map[string]*apitypes.FlowNode, n int, others string, out *[]apitypes.FlowNode) map[string]string {
	all := make([]*apitypes.FlowNode, 0, len(nodes))
	for _, x := range nodes {
		all = append(all, x)
	}
	slices.SortFunc(all, func(a, b *apitypes.FlowNode) int {
		return cmp.Or(cmp.Compare(weight(b), weight(a)), strings.Compare(a.Name, b.Name))
	})
	to := map[string]string{}
	if len(all) > n+1 { // merging just one node hides it for nothing
		rest := &apitypes.FlowNode{Key: "*"}
		for _, x := range all[n:] {
			rest.Bytes += x.Bytes
			rest.BytesIn += x.BytesIn
			rest.BytesOut += x.BytesOut
			rest.Conns += x.Conns
			rest.Blocked += x.Blocked
			rest.Plain += x.Plain
			rest.New = rest.New || x.New
			rest.Others++
			to[x.Key] = "*"
		}
		rest.Name = strings.Replace(others, "%d", itoa(rest.Others), 1)
		all = append(all[:n], rest)
	}
	for _, x := range all {
		if _, ok := to[x.Key]; !ok {
			to[x.Key] = x.Key
		}
		*out = append(*out, *x)
	}
	return to
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// destOf names where a connection goes, the way a person would: the
// company behind the address when it is a known one, else the site.
func destOf(domain, ip string) (key, name string) {
	if domain == "" {
		if a, err := netip.ParseAddr(ip); err == nil && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast()) {
			return "@lan", "家里或公司的局域网"
		}
		return "@ip", "没有网址的连接"
	}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	site, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		site = domain
	}
	// a platform's customer names (xyz.supabase.co, me.github.io) count
	// as the platform
	if suffix, icann := publicsuffix.PublicSuffix(domain); !icann && strings.Contains(suffix, ".") {
		site = suffix
	}
	if org, ok := orgs[site]; ok {
		return "org:" + org, org
	}
	label, _, _ := strings.Cut(site, ".")
	if label != "" {
		label = strings.ToUpper(label[:1]) + label[1:]
	}
	return site, label
}
