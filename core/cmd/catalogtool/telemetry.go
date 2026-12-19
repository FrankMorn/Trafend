package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	_ "modernc.org/sqlite"
)

// telemetryLeads lists hosts in a connection log (a copy of history.db)
// whose names look like telemetry and are not on telemetry.json yet, with
// the apps that reached them: leads to check by hand against the
// vendor's documentation before anything goes on the list.
func telemetryLeads(dir, db string, days, min int) {
	listed := loadListed(filepath.Join(dir, "telemetry.json"))
	if db == "" {
		fail("-db is required (a copy of history.db)")
	}
	abs, err := filepath.Abs(db)
	check(err)
	conn, err := sql.Open("sqlite", "file:"+filepath.ToSlash(abs)+"?mode=ro&_pragma=busy_timeout(5000)")
	check(err)
	defer conn.Close()
	from := time.Now().AddDate(0, 0, -days).UnixMilli()
	rows, err := conn.Query(`SELECT lower(CASE WHEN domain != '' THEN domain ELSE sni END), app_name,
		COUNT(*), SUM(bytes_out) FROM connections
		WHERE start >= ? AND direction != 'in' AND (domain != '' OR sni != '')
		GROUP BY 1, 2`, from)
	check(err)
	defer rows.Close()
	type lead struct {
		host  string
		conns int
		out   int64
		apps  map[string]int
	}
	leads := map[string]*lead{}
	for rows.Next() {
		var host, app string
		var n int
		var out sql.NullInt64
		check(rows.Scan(&host, &app, &n, &out))
		if listed(host) || !Lead(host) {
			continue
		}
		l := leads[host]
		if l == nil {
			l = &lead{host: host, apps: map[string]int{}}
			leads[host] = l
		}
		l.conns += n
		l.out += out.Int64
		l.apps[app] += n
	}
	check(rows.Err())
	var list []*lead
	for _, l := range leads {
		if l.conns >= min {
			list = append(list, l)
		}
	}
	slices.SortFunc(list, func(a, b *lead) int { return b.conns - a.conns })
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "HOST\tCONNS\tSENT\tAPPS")
	for _, l := range list {
		var apps []string
		for a := range l.apps {
			apps = append(apps, a)
		}
		slices.SortFunc(apps, func(a, b string) int { return l.apps[b] - l.apps[a] })
		if len(apps) > 4 {
			apps = append(apps[:4], fmt.Sprintf("+%d", len(apps)-4))
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", l.host, l.conns, size(l.out), strings.Join(apps, ", "))
	}
	w.Flush()
	fmt.Fprintf(os.Stderr, "%d hosts over %d days (at least %d connections each); not on telemetry.json yet\n", len(list), days, min)
}

// leadWords are words in a host's labels that hint at telemetry: wider
// than the app's own guesses, since a person checks each lead.
var leadWords = []string{
	"telemetry", "metrics", "metric", "analytics", "collector", "collect", "beacon", "stats", "stat",
	"crash", "crashes", "crashreport", "crashreports", "sentry", "bugsnag", "diag", "diagnostics",
	"census", "watson", "events", "event", "log", "logs", "logging", "applog", "track", "tracking",
	"tracker", "insights", "measurement", "report", "reports", "ping", "heartbeat", "rum", "apm",
	"ingest", "intake", "feedback", "usage", "dc", "trace", "dtrace",
}

// leadSites are services whose every host takes reports.
var leadSites = []string{"sentry.io", "bugsnag.com", "appcenter.ms", "mixpanel.com", "amplitude.com",
	"segment.io", "google-analytics.com", "app-measurement.com", "umeng.com", "datadoghq.com", "rollbar.com"}

// Lead reports whether a host's name hints at telemetry.
func Lead(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 3 || strings.Trim(host, "0123456789.") == "" || strings.Contains(host, ":") {
		return false
	}
	for _, s := range leadSites {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	for _, l := range labels[:len(labels)-2] {
		for _, part := range strings.FieldsFunc(l, func(r rune) bool { return r == '-' || r == '_' || (r >= '0' && r <= '9') }) {
			if slices.Contains(leadWords, part) {
				return true
			}
		}
	}
	return false
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// loadListed reads telemetry.json (not the telemetry package: that checks
// the built-in manifest, which is stale while the list is being edited).
func loadListed(path string) func(host string) bool {
	raw, err := os.ReadFile(path)
	check(err)
	var c struct {
		Vendors []struct {
			Domains []struct {
				Domain string `json:"domain"`
				Suffix bool   `json:"suffix"`
			} `json:"domains"`
		} `json:"vendors"`
	}
	check(json.Unmarshal(raw, &c))
	return func(host string) bool {
		for _, v := range c.Vendors {
			for _, d := range v.Domains {
				if host == d.Domain || d.Suffix && strings.HasSuffix(host, "."+d.Domain) {
					return true
				}
			}
		}
		return false
	}
}
