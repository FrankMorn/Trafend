package netlog

import (
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// Flags are kept in one column as ",new,beat,": easy to add to in SQL and
// to test with instr().

func joinFlags(fs []string) string {
	if len(fs) == 0 {
		return ""
	}
	return "," + strings.Join(fs, ",") + ","
}

func splitFlags(s string) []string {
	var out []string
	for f := range strings.SplitSeq(strings.Trim(s, ","), ",") {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// mergeFlags is an SQL expression: the flags of a and b together. b is
// one flag or flags a has none of (a live flow's own: only nodns), so a
// flag already there is not added again.
func mergeFlags(a, b string) string {
	return `CASE WHEN ` + b + ` = '' OR instr(` + a + `, ` + b + `) > 0 THEN ` + a + ` WHEN ` + a + ` = '' THEN ` + b +
		` ELSE ` + a + ` || substr(` + b + `, 2) END`
}

// sync writes everything, the byte counts of live flows included, so the
// analysis reads the latest.
func (l *Log) sync() error {
	l.snapshot()
	return l.Flush()
}

// SetTLS records what a flow's TLS handshake said. A name in the handshake
// that no DNS lookup gave means the app found the address another way (its
// own encrypted DNS, an address built in); the analysis decides whether
// that is worth a tag (FlagNoDNS).
func (l *Log) SetTLS(flowID uint64, sni, ja4 string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lv, ok := l.active[flowID]
	if !ok {
		return
	}
	lv.c.SNI, lv.c.JA4 = sni, ja4
	l.pending = append(l.pending, lv.c)
}

// Place is where an app connected on one day.
type Place struct {
	App   string
	Dest  string // domain, the TLS name, or the address
	Day   int    // days after from's day
	Conns int
}

// Places lists where each app connected each day since from (allowed
// flows), days counted from from's local day.
func (l *Log) Places(from time.Time) ([]Place, error) {
	if err := l.sync(); err != nil {
		return nil, err
	}
	from = dayStart(from)
	_, off := from.Zone()
	rows, err := l.db.Query(`SELECT app_id, CASE WHEN domain != '' THEN domain WHEN sni != '' THEN sni ELSE remote_ip END,
		(start + ?) / 86400000, COUNT(*) FROM connections
		WHERE start >= ? AND kind = 'flow' AND verdict != 'block' GROUP BY 1, 2, 3`, int64(off)*1000, from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	base := (from.UnixMilli() + int64(off)*1000) / 86400000
	var out []Place
	for rows.Next() {
		var p Place
		var day int64
		if err := rows.Scan(&p.App, &p.Dest, &day, &p.Conns); err != nil {
			return nil, err
		}
		p.Day = int(day - base)
		out = append(out, p)
	}
	return out, rows.Err()
}

// DailyOut sums each app's bytes up per local day since from, oldest day
// first; days is how many days the slices cover.
func (l *Log) DailyOut(from time.Time, days int) (map[string][]int64, error) {
	if err := l.sync(); err != nil {
		return nil, err
	}
	from = dayStart(from)
	rows, err := l.db.Query(`SELECT hour, app_id, bytes_out FROM hourly_stats WHERE hour >= ?`, from.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]int64{}
	for rows.Next() {
		var hour, b int64
		var app string
		if err := rows.Scan(&hour, &app, &b); err != nil {
			return nil, err
		}
		i := dayIndex(from, time.Unix(hour, 0))
		if i < 0 || i >= days {
			continue
		}
		if out[app] == nil {
			out[app] = make([]int64, days)
		}
		out[app][i] += b
	}
	return out, rows.Err()
}

// Fingerprints counts each app's TLS fingerprints since from.
func (l *Log) Fingerprints(from time.Time) (map[string]map[string]int, error) {
	if err := l.sync(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT app_id, ja4, COUNT(*) FROM connections WHERE start >= ? AND ja4 != '' GROUP BY 1, 2`, from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var app, ja4 string
		var n int
		if err := rows.Scan(&app, &ja4, &n); err != nil {
			return nil, err
		}
		if out[app] == nil {
			out[app] = map[string]int{}
		}
		out[app][ja4] = n
	}
	return out, rows.Err()
}

// NoDNS counts, per app, connections since from that were named in TLS
// but not looked up, with a few of the names.
func (l *Log) NoDNS(from time.Time) (map[string]int, map[string][]string, error) {
	if err := l.sync(); err != nil {
		return nil, nil, err
	}
	rows, err := l.db.Query(`SELECT app_id, sni, COUNT(*) FROM connections WHERE start >= ? AND kind = 'flow' AND domain = '' AND sni != ''
		GROUP BY 1, 2 ORDER BY 3 DESC`, from.UnixMilli())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	n, names := map[string]int{}, map[string][]string{}
	for rows.Next() {
		var app, sni string
		var c int
		if err := rows.Scan(&app, &sni, &c); err != nil {
			return nil, nil, err
		}
		n[app] += c
		if len(names[app]) < 5 {
			names[app] = append(names[app], sni)
		}
	}
	return n, names, rows.Err()
}

// AddFlag flags an app's connections since from to the given places (all
// of them when dests is nil), returning how many changed.
func (l *Log) AddFlag(app string, dests []string, flag string, from time.Time) (int, error) {
	if err := l.sync(); err != nil {
		return 0, err
	}
	cond := `app_id = ? AND start >= ? AND kind = 'flow' AND instr(flags, ?) = 0`
	args := []any{app, from.UnixMilli(), "," + flag + ","}
	if dests != nil {
		if len(dests) == 0 {
			return 0, nil
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(dests)), ",")
		cond += ` AND CASE WHEN domain != '' THEN domain WHEN sni != '' THEN sni ELSE remote_ip END IN (` + ph + `)`
		for _, d := range dests {
			args = append(args, d)
		}
	}
	return l.flag(cond, args, flag)
}

// FlagNoDNS flags an app's connections since from that skipped the DNS.
func (l *Log) FlagNoDNS(app string, from time.Time) (int, error) {
	if err := l.sync(); err != nil {
		return 0, err
	}
	return l.flag(`app_id = ? AND start >= ? AND kind = 'flow' AND domain = '' AND sni != '' AND instr(flags, ?) = 0`,
		[]any{app, from.UnixMilli(), ",nodns,"}, apitypes.FlagNoDNS)
}

// FlagFingerprints flags an app's connections since from made with the
// given TLS fingerprints.
func (l *Log) FlagFingerprints(app string, ja4s []string, flag string, from time.Time) (int, error) {
	if len(ja4s) == 0 {
		return 0, nil
	}
	if err := l.sync(); err != nil {
		return 0, err
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ja4s)), ",")
	args := []any{app, from.UnixMilli(), "," + flag + ","}
	for _, j := range ja4s {
		args = append(args, j)
	}
	return l.flag(`app_id = ? AND start >= ? AND instr(flags, ?) = 0 AND ja4 IN (`+ph+`)`, args, flag)
}

// FlagUploads flags connections since from that sent at least min bytes
// and four times what they received.
func (l *Log) FlagUploads(from time.Time, min int64) (int, error) {
	if err := l.sync(); err != nil {
		return 0, err
	}
	return l.flag(`start >= ? AND kind = 'flow' AND bytes_out >= ? AND bytes_out >= 4 * bytes_in AND instr(flags, ',upload,') = 0`,
		[]any{from.UnixMilli(), min}, apitypes.FlagUpload)
}

func (l *Log) flag(cond string, args []any, flag string) (int, error) {
	res, err := l.db.Exec(`UPDATE connections SET flags = `+mergeFlags("flags", "'"+joinFlags([]string{flag})+"'")+` WHERE `+cond, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// dayIndex counts calendar days from from's day to t's (DST-safe).
func dayIndex(from, t time.Time) int {
	a, b := dayStart(from), dayStart(t)
	return int((b.Sub(a) + 12*time.Hour) / (24 * time.Hour))
}

// Summary is an app's outgoing connections to one place over a while.
type Summary struct {
	App       string
	Dest      string // domain, the TLS name, or the address
	IP        string // one of its addresses
	Port      int
	Protocol  string
	Conns     int
	Blocked   int
	Out, In   int64
	StartedBy string // the program that started the app, when known
	Cmdline   string
}

// Summaries sums each app's outgoing connections since from by place,
// address and port.
func (l *Log) Summaries(from time.Time) ([]Summary, error) {
	if err := l.sync(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT app_id, CASE WHEN domain != '' THEN domain WHEN sni != '' THEN sni ELSE remote_ip END,
		remote_ip, remote_port, protocol, COUNT(*), SUM(verdict = 'block'), SUM(bytes_out), SUM(bytes_in),
		MAX(started_by), MAX(cmdline) FROM connections
		WHERE start >= ? AND kind = 'flow' AND direction != 'in'
		GROUP BY 1, 2, 3, 4, 5 LIMIT 200000`, from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Summary
	for rows.Next() {
		var s Summary
		if err := rows.Scan(&s.App, &s.Dest, &s.IP, &s.Port, &s.Protocol, &s.Conns, &s.Blocked, &s.Out, &s.In, &s.StartedBy, &s.Cmdline); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// AppIPs lists the addresses each app reached (allowed, outgoing) between
// from and to.
func (l *Log) AppIPs(from, to time.Time) (map[string][]string, error) {
	if err := l.sync(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT DISTINCT app_id, remote_ip FROM connections
		WHERE start >= ? AND start < ? AND kind = 'flow' AND direction != 'in' AND verdict != 'block' AND remote_ip != ''
		LIMIT 500000`, from.UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var app, ip string
		if err := rows.Scan(&app, &ip); err != nil {
			return nil, err
		}
		out[app] = append(out[app], ip)
	}
	return out, rows.Err()
}

// FlagRemote flags the connections that came in from ip since from.
func (l *Log) FlagRemote(ip, flag string, from time.Time) (int, error) {
	if err := l.sync(); err != nil {
		return 0, err
	}
	return l.flag(`remote_ip = ? AND start >= ? AND kind = 'flow' AND direction = 'in' AND instr(flags, ?) = 0`,
		[]any{ip, from.UnixMilli(), "," + flag + ","}, flag)
}
