// Package netlog records connections and blocked DNS queries and keeps the
// statistics (design §4.9).
//
// Counting rule: every record in the log counts as one connection, and
// every blocked record as one block. Blocked records of the same app and
// domain are kept once per minute, so "今日拦截" equals the rows of the
// "仅拦截" log. Allowed DNS queries are not recorded.
package netlog

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"trafend.local/core/internal/runtime"
	"trafend.local/core/internal/verdict"
	"trafend.local/core/pkg/apitypes"
)

// Migrations of history.db.
var Migrations = []string{
	`CREATE TABLE connections (
		id INTEGER PRIMARY KEY,
		kind TEXT NOT NULL,
		app_id TEXT NOT NULL,
		app_name TEXT NOT NULL,
		domain TEXT NOT NULL DEFAULT '',
		remote_ip TEXT NOT NULL DEFAULT '',
		remote_port INTEGER NOT NULL DEFAULT 0,
		protocol TEXT NOT NULL DEFAULT '',
		direction TEXT NOT NULL DEFAULT '',
		verdict TEXT NOT NULL,
		decider TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		list TEXT NOT NULL DEFAULT '',
		matched TEXT NOT NULL DEFAULT '',
		start INTEGER NOT NULL,
		end INTEGER NOT NULL DEFAULT 0,
		bytes_in INTEGER NOT NULL DEFAULT 0,
		bytes_out INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX connections_start ON connections(start, id);
	CREATE INDEX connections_app ON connections(app_id, start);
	CREATE TABLE hourly_stats (
		hour INTEGER NOT NULL,
		app_id TEXT NOT NULL,
		bytes_in INTEGER NOT NULL DEFAULT 0,
		bytes_out INTEGER NOT NULL DEFAULT 0,
		conns INTEGER NOT NULL DEFAULT 0,
		blocked INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (hour, app_id)
	);`,
	// TLS details and the behaviour analysis's flags (",new,beat,").
	`ALTER TABLE connections ADD COLUMN sni TEXT NOT NULL DEFAULT '';
	ALTER TABLE connections ADD COLUMN ja4 TEXT NOT NULL DEFAULT '';
	ALTER TABLE connections ADD COLUMN flags TEXT NOT NULL DEFAULT '';`,
	// nodns and browserlike were tagged too widely at first (signed apps,
	// browsers' own secure DNS): the analysis tags them again where due
	`UPDATE connections SET flags = replace(replace(flags, ',nodns,', ','), ',browserlike,', ',') WHERE flags != '';
	UPDATE connections SET flags = '' WHERE flags = ',';`,
	`ALTER TABLE connections ADD COLUMN agent TEXT NOT NULL DEFAULT '';
	ALTER TABLE connections ADD COLUMN session TEXT NOT NULL DEFAULT '';
	CREATE INDEX connections_session ON connections(session) WHERE session != '';`,
	`ALTER TABLE connections ADD COLUMN agent_dir TEXT NOT NULL DEFAULT '';
	ALTER TABLE connections ADD COLUMN agent_via TEXT NOT NULL DEFAULT '';`,
	`ALTER TABLE connections ADD COLUMN cmdline TEXT NOT NULL DEFAULT '';
	ALTER TABLE connections ADD COLUMN dir TEXT NOT NULL DEFAULT '';
	ALTER TABLE connections ADD COLUMN started_by TEXT NOT NULL DEFAULT '';`,
	// "正在联网" looks connections up by their end: without an index that
	// read the whole log every two seconds
	`CREATE INDEX connections_end ON connections(end);`,
}

// AppLookup resolves an app ID to its profile (names for the summary).
type AppLookup func(id string) (apitypes.App, bool)

type live struct {
	c       apitypes.Connection
	lastIn  int64
	lastOut int64
	ended   time.Time
	dirty   bool
}

type hourKey struct {
	hour int64
	app  string
}

type acc struct{ in, out, conns, blocked int64 }

type second struct {
	t       int64
	in, out int64
}

// Log is the connection log.
type Log struct {
	db     *sql.DB
	bus    *runtime.Bus
	apps   AppLookup
	logger *slog.Logger
	now    func() time.Time
	nextID atomic.Int64

	// the flow picture: countries, and who went where before today
	geo         GeoLookup
	geoNote     func() string
	seenDay     time.Time
	seen        map[string]bool
	seenHistory bool

	mu      sync.Mutex
	active  map[uint64]*live // by platform flow ID
	hours   map[hourKey]*acc // not yet flushed
	dedupe  map[string]int64 // app|domain → minute of last kept block
	ring    [900]second
	pending []apitypes.Connection // to write
	fresh   []apitypes.Connection // to announce
	Keep    func() int            // retention in days
}

// New opens the log over db (history.db).
func New(db *sql.DB, bus *runtime.Bus, apps AppLookup, logger *slog.Logger) (*Log, error) {
	if logger == nil {
		logger = slog.Default()
	}
	l := &Log{db: db, bus: bus, apps: apps, logger: logger, now: time.Now,
		active: map[uint64]*live{}, hours: map[hourKey]*acc{}, dedupe: map[string]int64{},
		Keep: func() int { return 30 }}
	var max sql.NullInt64
	if err := db.QueryRow(`SELECT MAX(id) FROM connections`).Scan(&max); err != nil {
		return nil, err
	}
	l.nextID.Store(max.Int64)
	// connections still open when Trafend last stopped or crashed: they
	// ended then, not now, and must not show as online forever
	if _, err := db.Exec(`UPDATE connections SET end = start WHERE end = 0`); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Log) hourOf(t time.Time) int64 {
	t = t.Local()
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.Local).Unix()
}

// dayStart is local midnight of t.
func dayStart(t time.Time) time.Time {
	t = t.Local()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
}

// countLocked adds a record to the hour statistics.
func (l *Log) countLocked(c *apitypes.Connection) {
	k := hourKey{l.hourOf(c.Start), c.AppID}
	a := l.hours[k]
	if a == nil {
		a = &acc{}
		l.hours[k] = a
	}
	a.conns++
	if c.Verdict == apitypes.Block {
		a.blocked++
	}
}

// keepBlockLocked applies the once-per-minute rule to blocked records.
func (l *Log) keepBlockLocked(c *apitypes.Connection) bool {
	if c.Verdict != apitypes.Block {
		return true
	}
	target := c.Domain
	if target == "" {
		target = c.RemoteIP
	}
	k := c.AppID + "|" + target
	min := c.Start.Unix() / 60
	if last, ok := l.dedupe[k]; ok && last == min {
		return false
	}
	l.dedupe[k] = min
	return true
}

// Add records a finished-at-once event (a blocked DNS query). It reports
// whether the record was kept.
func (l *Log) Add(c apitypes.Connection) (apitypes.Connection, bool) {
	if c.Start.IsZero() {
		c.Start = l.now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.keepBlockLocked(&c) {
		return c, false
	}
	c.ID = l.nextID.Add(1)
	if c.End.IsZero() {
		c.End = c.Start
	}
	l.countLocked(&c)
	l.pending = append(l.pending, c)
	l.fresh = append(l.fresh, c)
	return c, true
}

// Start records a new connection under the platform's flow ID. A blocked
// flow repeating within the same minute is not recorded (ok=false).
func (l *Log) Start(flowID uint64, c apitypes.Connection) (apitypes.Connection, bool) {
	if c.Start.IsZero() {
		c.Start = l.now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.keepBlockLocked(&c) {
		return c, false
	}
	c.ID = l.nextID.Add(1)
	l.countLocked(&c)
	if c.Verdict == apitypes.Block {
		c.End = c.Start
	} else {
		l.active[flowID] = &live{c: c}
	}
	l.pending = append(l.pending, c)
	l.fresh = append(l.fresh, c)
	return c, true
}

// SetVerdict changes the verdict of a live flow (after a prompt or a switch).
func (l *Log) SetVerdict(flowID uint64, v apitypes.Verdict, r apitypes.Reason) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lv, ok := l.active[flowID]
	if !ok || lv.c.Verdict == v {
		return
	}
	k := hourKey{l.hourOf(lv.c.Start), lv.c.AppID}
	a := l.hours[k]
	if a == nil {
		a = &acc{}
		l.hours[k] = a
	}
	if v == apitypes.Block && lv.c.Verdict != apitypes.Block {
		a.blocked++
	} else if lv.c.Verdict == apitypes.Block {
		a.blocked--
	}
	lv.c.Verdict, lv.c.Reason = v, r
	if v == apitypes.Block && lv.ended.IsZero() {
		lv.c.End = l.now()
		lv.ended = lv.c.End
	}
	l.pending = append(l.pending, lv.c)
}

// Bytes reports cumulative counters of a flow; increments go to the
// statistics.
func (l *Log) Bytes(flowID uint64, in, out int64) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	lv, ok := l.active[flowID]
	if !ok {
		return
	}
	din, dout := in-lv.lastIn, out-lv.lastOut
	if din < 0 {
		din = 0
	}
	if dout < 0 {
		dout = 0
	}
	if din == 0 && dout == 0 {
		return
	}
	lv.lastIn, lv.lastOut = max(in, lv.lastIn), max(out, lv.lastOut)
	lv.c.BytesIn += din
	lv.c.BytesOut += dout
	lv.dirty = true
	k := hourKey{l.hourOf(now), lv.c.AppID}
	a := l.hours[k]
	if a == nil {
		a = &acc{}
		l.hours[k] = a
	}
	a.in += din
	a.out += dout
	sec := now.Unix()
	b := &l.ring[sec%int64(len(l.ring))]
	if b.t != sec {
		*b = second{t: sec}
	}
	b.in += din
	b.out += dout
}

// End marks a flow closed; it stays in the live list for five minutes.
func (l *Log) End(flowID uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lv, ok := l.active[flowID]
	if !ok || !lv.ended.IsZero() {
		return
	}
	lv.ended = l.now()
	lv.c.End = lv.ended
	lv.dirty = false
	l.pending = append(l.pending, lv.c)
}

// Active lists the live connections, newest first.
func (l *Log) Active() []apitypes.Connection {
	l.mu.Lock()
	out := make([]apitypes.Connection, 0, len(l.active))
	for _, lv := range l.active {
		out = append(out, lv.c)
	}
	l.mu.Unlock()
	slices.SortFunc(out, func(a, b apitypes.Connection) int { return b.Start.Compare(a.Start) })
	return out
}

// ActiveOf returns the flow IDs of an app's open connections.
func (l *Log) ActiveOf(appID string) map[uint64]apitypes.Connection {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[uint64]apitypes.Connection{}
	for id, lv := range l.active {
		if lv.c.AppID == appID && lv.ended.IsZero() {
			out[id] = lv.c
		}
	}
	return out
}

// Live is the rate of the last second.
func (l *Log) Live() apitypes.LiveStats {
	now := l.now()
	sec := now.Unix() - 1
	l.mu.Lock()
	defer l.mu.Unlock()
	st := apitypes.LiveStats{Time: now}
	if b := l.ring[sec%int64(len(l.ring))]; b.t == sec {
		st.BytesIn, st.BytesOut = b.in, b.out
	}
	for _, lv := range l.active {
		if lv.ended.IsZero() {
			st.Active++
		}
	}
	return st
}

// Rate returns the last n seconds of traffic, oldest first.
func (l *Log) Rate(n int) []apitypes.LiveStats {
	n = min(n, len(l.ring))
	now := l.now().Unix()
	out := make([]apitypes.LiveStats, 0, n)
	l.mu.Lock()
	defer l.mu.Unlock()
	for s := now - int64(n); s < now; s++ {
		b := l.ring[s%int64(len(l.ring))]
		st := apitypes.LiveStats{Time: time.Unix(s, 0)}
		if b.t == s {
			st.BytesIn, st.BytesOut = b.in, b.out
		}
		out = append(out, st)
	}
	return out
}

// Run writes pending records every second, flushes statistics and long
// connection snapshots every minute, and cleans up every hour.
func (l *Log) Run(ctx context.Context) error {
	sec := time.NewTicker(time.Second)
	minute := time.NewTicker(time.Minute)
	hour := time.NewTicker(time.Hour)
	defer sec.Stop()
	defer minute.Stop()
	defer hour.Stop()
	// who went where before today: read once a day ahead of the flow
	// picture asking, a scan of the whole log
	warm := func() { go l.seenBefore(dayStart(l.now())) }
	warm()
	for {
		select {
		case <-ctx.Done():
			l.snapshot()
			return l.Flush()
		case <-sec.C:
			if err := l.write(); err != nil {
				l.logger.Error("netlog write", "err", err)
			}
			l.announce()
		case <-minute.C:
			l.snapshot()
			if err := l.Flush(); err != nil {
				l.logger.Error("netlog flush", "err", err)
			}
			l.expire()
			warm()
		case <-hour.C:
			if err := l.Cleanup(); err != nil {
				l.logger.Error("netlog cleanup", "err", err)
			}
		}
	}
}

func (l *Log) announce() {
	l.mu.Lock()
	fresh := l.fresh
	l.fresh = nil
	l.mu.Unlock()
	if len(fresh) > 0 && l.bus != nil {
		l.bus.Publish(apitypes.TLog, "added", fresh)
	}
}

// snapshot queues the byte counts of long connections.
func (l *Log) snapshot() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, lv := range l.active {
		if lv.dirty {
			lv.dirty = false
			l.pending = append(l.pending, lv.c)
		}
	}
}

// expire drops ended connections from the live list after five minutes,
// and old dedupe keys.
func (l *Log) expire() {
	cut := l.now().Add(-5 * time.Minute)
	min := l.now().Unix()/60 - 1
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, lv := range l.active {
		if !lv.ended.IsZero() && lv.ended.Before(cut) {
			delete(l.active, id)
		}
	}
	for k, m := range l.dedupe {
		if m < min {
			delete(l.dedupe, k)
		}
	}
}

func (l *Log) write() error {
	l.mu.Lock()
	rows := l.pending
	l.pending = nil
	l.mu.Unlock()
	if len(rows) == 0 {
		return nil
	}
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO connections (id, kind, app_id, app_name, domain, remote_ip, remote_port, protocol, direction,
		verdict, decider, reason, list, matched, start, end, bytes_in, bytes_out, sni, ja4, flags, agent, session, agent_dir, agent_via,
		cmdline, dir, started_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET verdict = excluded.verdict, decider = excluded.decider, reason = excluded.reason,
		list = excluded.list, matched = excluded.matched, end = excluded.end,
		bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, domain = excluded.domain,
		sni = excluded.sni, ja4 = excluded.ja4, flags = ` + mergeFlags("flags", "excluded.flags"))
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, c := range rows {
		if _, err := st.Exec(c.ID, c.Kind, c.AppID, c.AppName, c.Domain, c.RemoteIP, c.RemotePort, c.Protocol, c.Direction,
			string(c.Verdict), c.Reason.Decider, c.Reason.Text, c.Reason.List, c.Reason.Domain,
			c.Start.UnixMilli(), ms(c.End), c.BytesIn, c.BytesOut, c.SNI, c.JA4, joinFlags(c.Flags), c.Agent, c.Session, c.AgentDir, c.AgentVia,
			c.Cmdline, c.Dir, c.StartedBy); err != nil {
			st.Close()
			tx.Rollback()
			return err
		}
	}
	st.Close()
	return tx.Commit()
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// Flush writes pending records and merges the statistics into the database.
func (l *Log) Flush() error {
	if err := l.write(); err != nil {
		return err
	}
	l.mu.Lock()
	hours := l.hours
	l.hours = map[hourKey]*acc{}
	l.mu.Unlock()
	if len(hours) == 0 {
		return nil
	}
	tx, err := l.db.Begin()
	if err != nil {
		l.restore(hours)
		return err
	}
	for k, a := range hours {
		if _, err := tx.Exec(`INSERT INTO hourly_stats (hour, app_id, bytes_in, bytes_out, conns, blocked) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(hour, app_id) DO UPDATE SET bytes_in = bytes_in + excluded.bytes_in, bytes_out = bytes_out + excluded.bytes_out,
			conns = conns + excluded.conns, blocked = blocked + excluded.blocked`,
			k.hour, k.app, a.in, a.out, a.conns, a.blocked); err != nil {
			tx.Rollback()
			l.restore(hours)
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		l.restore(hours)
		return err
	}
	return nil
}

// restore puts unflushed statistics back, never dropping counts.
func (l *Log) restore(hours map[hourKey]*acc) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, a := range hours {
		b := l.hours[k]
		if b == nil {
			l.hours[k] = a
			continue
		}
		b.in += a.in
		b.out += a.out
		b.conns += a.conns
		b.blocked += a.blocked
	}
}

// Cleanup deletes records past the retention period and statistics older
// than a year, then returns free pages.
func (l *Log) Cleanup() error {
	days := l.Keep()
	if days <= 0 {
		days = 30
	}
	cut := dayStart(l.now()).AddDate(0, 0, -days).UnixMilli()
	if _, err := l.db.Exec(`DELETE FROM connections WHERE start < ?`, cut); err != nil {
		return err
	}
	yearAgo := l.now().AddDate(-1, 0, 0).Unix()
	if _, err := l.db.Exec(`DELETE FROM hourly_stats WHERE hour < ?`, yearAgo); err != nil {
		return err
	}
	_, err := l.db.Exec(`PRAGMA incremental_vacuum`)
	return err
}

// Clear deletes the whole history.
func (l *Log) Clear() error {
	l.mu.Lock()
	l.pending = nil
	l.hours = map[hourKey]*acc{}
	l.dedupe = map[string]int64{}
	l.mu.Unlock()
	if _, err := l.db.Exec(`DELETE FROM connections; DELETE FROM hourly_stats;`); err != nil {
		return err
	}
	_, err := l.db.Exec(`VACUUM`)
	return err
}

// Redact runs hide over the command lines already in the log (its rules
// learnt something new) and writes back those it changes. Then the file is
// rebuilt: SQLite leaves what a row held in the page it was in. It returns
// how many different command lines changed.
func (l *Log) Redact(ctx context.Context, hide func(string) string) (int, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT DISTINCT cmdline FROM connections WHERE cmdline != ''`)
	if err != nil {
		return 0, err
	}
	change := map[string]string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return 0, err
		}
		if h := hide(s); h != s {
			change[s] = h
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(change) == 0 {
		return 0, err
	}
	n := 0
	for from, to := range change {
		if _, err := l.db.ExecContext(ctx, `UPDATE connections SET cmdline = ? WHERE cmdline = ?`, to, from); err != nil {
			return n, err
		}
		n++
	}
	// VACUUM copies the whole history: once through a file, not memory
	// (one connection, store.Open, so the setting holds for it)
	defer l.db.Exec(`PRAGMA temp_store = MEMORY`)
	for _, q := range []string{`PRAGMA temp_store = FILE`, `VACUUM`, `PRAGMA wal_checkpoint(TRUNCATE)`} {
		if _, err := l.db.ExecContext(ctx, q); err != nil {
			return n, err
		}
	}
	return n, nil
}

// Usage reports the disk use of the history.
func (l *Log) Usage() (apitypes.HistoryUsage, error) {
	var u apitypes.HistoryUsage
	var pages, size int64
	l.db.QueryRow(`PRAGMA page_count`).Scan(&pages)
	l.db.QueryRow(`PRAGMA page_size`).Scan(&size)
	u.Bytes = pages * size
	var oldest sql.NullInt64
	if err := l.db.QueryRow(`SELECT COUNT(*), MIN(start) FROM connections`).Scan(&u.Rows, &oldest); err != nil {
		return u, err
	}
	if oldest.Valid {
		u.Oldest = time.UnixMilli(oldest.Int64)
	}
	u.RetentionDays = l.Keep()
	return u, nil
}

// ---- queries ----

// prepare writes everything so queries see it.
func (l *Log) prepare() error {
	if err := l.Flush(); err != nil {
		return err
	}
	return nil
}

func (l *Log) appName(id, fallback string) apitypes.App {
	if l.apps != nil {
		if a, ok := l.apps(id); ok {
			return a
		}
	}
	return apitypes.App{ID: id, Name: fallback}
}

// Hourly returns the hours in [from, to), filled with zeroes; appID ""
// means all apps.
func (l *Log) Hourly(from, to time.Time, appID string) ([]apitypes.HourStat, error) {
	if err := l.prepare(); err != nil {
		return nil, err
	}
	q := `SELECT hour, SUM(conns), SUM(blocked), SUM(bytes_in), SUM(bytes_out) FROM hourly_stats WHERE hour >= ? AND hour < ?`
	args := []any{l.hourOf(from), to.Unix()}
	if appID != "" {
		q += ` AND app_id = ?`
		args = append(args, appID)
	}
	q += ` GROUP BY hour`
	rows, err := l.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	got := map[int64]apitypes.HourStat{}
	for rows.Next() {
		var h int64
		var s apitypes.HourStat
		if err := rows.Scan(&h, &s.Conns, &s.Blocked, &s.BytesIn, &s.BytesOut); err != nil {
			return nil, err
		}
		got[h] = s
	}
	var out []apitypes.HourStat
	for t := time.Unix(l.hourOf(from), 0); t.Before(to); t = t.Add(time.Hour) {
		h := l.hourOf(t)
		s := got[h]
		s.Hour = time.Unix(h, 0)
		out = append(out, s)
	}
	return out, rows.Err()
}

// AppStats returns every app with traffic since from, plus apps given in
// all (with zeroes).
func (l *Log) AppStats(from time.Time, all []apitypes.App) ([]apitypes.AppStats, error) {
	if err := l.prepare(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT app_id, SUM(bytes_in), SUM(bytes_out), SUM(conns), SUM(blocked) FROM hourly_stats
		WHERE hour >= ? GROUP BY app_id`, l.hourOf(from))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stats := map[string]*apitypes.AppStats{}
	for _, a := range all {
		stats[a.ID] = &apitypes.AppStats{App: a}
	}
	for rows.Next() {
		var s apitypes.AppStats
		if err := rows.Scan(&s.ID, &s.BytesIn, &s.BytesOut, &s.Conns, &s.Blocked); err != nil {
			return nil, err
		}
		if x, ok := stats[s.ID]; ok {
			x.BytesIn, x.BytesOut, x.Conns, x.Blocked = s.BytesIn, s.BytesOut, s.Conns, s.Blocked
			continue
		}
		s.App = l.appName(s.ID, s.ID)
		stats[s.ID] = &s
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	last, err := l.db.Query(`SELECT app_id, MAX(start) FROM connections WHERE start >= ? GROUP BY app_id`, from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer last.Close()
	for last.Next() {
		var id string
		var t int64
		if err := last.Scan(&id, &t); err != nil {
			return nil, err
		}
		if s, ok := stats[id]; ok {
			s.LastSeen = time.UnixMilli(t)
		}
	}
	out := make([]apitypes.AppStats, 0, len(stats))
	for _, s := range stats {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b apitypes.AppStats) int {
		if a.Bytes() != b.Bytes() {
			if a.Bytes() > b.Bytes() {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, last.Err()
}

// Summary feeds the home page.
func (l *Log) Summary(all []apitypes.App) (apitypes.Summary, error) {
	now := l.now()
	day := dayStart(now)
	s := apitypes.Summary{Day: day}
	stats, err := l.AppStats(day, all)
	if err != nil {
		return s, err
	}
	for _, a := range stats {
		s.ConnsToday += a.Conns
		s.BlockedToday += a.Blocked
		s.BytesToday += a.Bytes()
		if a.Conns > 0 {
			s.AppsToday++
		}
	}
	for _, a := range all {
		if a.State == apitypes.Denied {
			s.DeniedApps++
		}
	}
	s.TotalApps = len(all)
	for _, a := range stats {
		if a.Bytes() > 0 && len(s.TopApps) < 5 {
			s.TopApps = append(s.TopApps, a)
		}
	}
	byBlocked := slices.Clone(stats)
	slices.SortStableFunc(byBlocked, func(a, b apitypes.AppStats) int { return b.Blocked - a.Blocked })
	for _, a := range byBlocked {
		if a.Blocked > 0 && len(s.TopBlocked) < 5 {
			s.TopBlocked = append(s.TopBlocked, a)
		}
	}
	yest := day.AddDate(0, 0, -1)
	if err := l.db.QueryRow(`SELECT COALESCE(SUM(blocked), 0) FROM hourly_stats WHERE hour >= ? AND hour < ?`,
		yest.Unix(), day.Unix()).Scan(&s.BlockedYesterday); err != nil {
		return s, err
	}
	sites := `SELECT COUNT(DISTINCT CASE WHEN domain != '' THEN domain ELSE remote_ip END) FROM connections
		WHERE verdict = 'block' AND start >= ? AND start < ?`
	if err := l.db.QueryRow(sites, day.UnixMilli(), day.AddDate(0, 0, 1).UnixMilli()).Scan(&s.BlockedSitesToday); err != nil {
		return s, err
	}
	if err := l.db.QueryRow(sites, yest.UnixMilli(), day.UnixMilli()).Scan(&s.BlockedSitesYesterday); err != nil {
		return s, err
	}
	page, err := l.Query(apitypes.LogQuery{Filter: "blocked", Limit: 5})
	if err != nil {
		return s, err
	}
	s.RecentBlocked = page.Items
	if s.Reasons, err = l.Reasons(day, ""); err != nil {
		return s, err
	}
	s.Hourly, err = l.Hourly(day, day.AddDate(0, 0, 1), "")
	return s, err
}

// Reasons counts today's blocks by list category or decider.
func (l *Log) Reasons(from time.Time, appID string) ([]apitypes.ReasonCount, error) {
	q := `SELECT CASE WHEN list != '' THEN list ELSE decider END AS k, MIN(reason), COUNT(*),
		COUNT(DISTINCT CASE WHEN domain != '' THEN domain ELSE remote_ip END) FROM connections
		WHERE verdict = 'block' AND start >= ?`
	args := []any{from.UnixMilli()}
	if appID != "" {
		q += ` AND app_id = ?`
		args = append(args, appID)
	}
	q += ` GROUP BY k ORDER BY COUNT(*) DESC`
	rows, err := l.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []apitypes.ReasonCount
	for rows.Next() {
		var r apitypes.ReasonCount
		if err := rows.Scan(&r.Key, &r.Text, &r.Count, &r.Sites); err != nil {
			return nil, err
		}
		// a list's reason names one site it had ("… 里有 x.com"): not
		// the title for all of them
		if t, ok := verdict.ListText[r.Key]; ok {
			r.Text = t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Detail is the app page.
func (l *Log) Detail(app apitypes.App) (apitypes.AppDetail, error) {
	now := l.now()
	day := dayStart(now)
	d := apitypes.AppDetail{AppStats: apitypes.AppStats{App: app}}
	stats, err := l.AppStats(day, []apitypes.App{app})
	if err != nil {
		return d, err
	}
	for _, s := range stats {
		if s.ID == app.ID {
			d.AppStats = s
		}
	}
	if err := l.db.QueryRow(`SELECT COALESCE(SUM(bytes_in + bytes_out), 0) FROM hourly_stats WHERE app_id = ? AND hour >= ?`,
		app.ID, day.AddDate(0, 0, -6).Unix()).Scan(&d.WeekBytes); err != nil {
		return d, err
	}
	rows, err := l.db.Query(`SELECT CASE WHEN domain != '' THEN domain ELSE remote_ip END AS k, COUNT(*),
		SUM(verdict = 'block'), MAX(start) FROM connections WHERE app_id = ? AND start >= ?
		GROUP BY k ORDER BY COUNT(*) DESC, k LIMIT 200`, app.ID, day.UnixMilli())
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var s apitypes.DomainStat
		var last int64
		if err := rows.Scan(&s.Domain, &s.Count, &s.Blocked, &last); err != nil {
			return d, err
		}
		s.Last = time.UnixMilli(last)
		d.Domains = append(d.Domains, s)
	}
	if err := rows.Err(); err != nil {
		return d, err
	}
	page, err := l.Query(apitypes.LogQuery{AppID: app.ID, Limit: 20})
	if err != nil {
		return d, err
	}
	d.Recent = page.Items
	d.Hourly, err = l.Hourly(day, day.AddDate(0, 0, 1), app.ID)
	return d, err
}

// Query pages through the log, newest first unless q.Oldest, with a cursor
// of the last row's start and ID.
func (l *Log) Query(q apitypes.LogQuery) (apitypes.LogPage, error) {
	if err := l.write(); err != nil {
		return apitypes.LogPage{}, err
	}
	now := l.now()
	day := dayStart(now)
	var where []string
	var args []any
	from := day
	if q.Range == "7d" {
		from = day.AddDate(0, 0, -6)
	}
	where = append(where, "start >= ?")
	args = append(args, from.UnixMilli())
	switch q.Filter {
	case "blocked":
		where = append(where, "verdict = 'block'")
	case "allowed":
		where = append(where, "verdict != 'block'")
	}
	if q.AppID != "" {
		where = append(where, "app_id = ?")
		args = append(args, q.AppID)
	}
	if q.Domain != "" {
		where = append(where, "(domain = ? OR (domain = '' AND remote_ip = ?))")
		args = append(args, q.Domain, q.Domain)
	}
	if q.Reason != "" {
		where = append(where, "(list = ? OR (list = '' AND decider = ?))")
		args = append(args, q.Reason, q.Reason)
	}
	if q.Hour != nil {
		h := day.Add(time.Duration(*q.Hour) * time.Hour)
		where = append(where, "start >= ? AND start < ?")
		args = append(args, h.UnixMilli(), h.Add(time.Hour).UnixMilli())
	}
	if s := strings.TrimSpace(q.Search); s != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s) + "%"
		where = append(where, `(app_name LIKE ? ESCAPE '\' OR domain LIKE ? ESCAPE '\' OR remote_ip LIKE ? ESCAPE '\' OR sni LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	if q.Notable {
		where = append(where, "flags != ''")
	}
	if q.Session != "" {
		where = append(where, "session = ?")
		args = append(args, q.Session)
	}
	if q.AgentDir != "" {
		where = append(where, "agent_dir = ? AND session != ''")
		args = append(args, q.AgentDir)
	}
	var page apitypes.LogPage
	cond := strings.Join(where, " AND ")
	if q.Cursor == "" {
		s, err := l.stats(cond, args)
		if err != nil {
			return page, err
		}
		page.Stats, page.Total = s, s.Blocked+s.Allowed
	} else if err := l.db.QueryRow(`SELECT COUNT(*) FROM connections WHERE `+cond, args...).Scan(&page.Total); err != nil {
		return page, err
	}
	order, cmp := "DESC", "<"
	if q.Oldest {
		order, cmp = "ASC", ">"
	}
	if q.Cursor != "" {
		t, id, ok := parseCursor(q.Cursor)
		if !ok {
			return page, fmt.Errorf("bad cursor")
		}
		cond += fmt.Sprintf(" AND (start, id) %s (?, ?)", cmp)
		args = append(args, t, id)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 1000)
	rows, err := l.db.Query(`SELECT id, kind, app_id, app_name, domain, remote_ip, remote_port, protocol, direction,
		verdict, decider, reason, list, matched, start, end, bytes_in, bytes_out, sni, ja4, flags, agent, session,
		agent_dir, agent_via, cmdline, dir, started_by FROM connections WHERE `+cond+
		` ORDER BY start `+order+`, id `+order+` LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var c apitypes.Connection
		var v, flags string
		var start, end int64
		if err := rows.Scan(&c.ID, &c.Kind, &c.AppID, &c.AppName, &c.Domain, &c.RemoteIP, &c.RemotePort, &c.Protocol, &c.Direction,
			&v, &c.Reason.Decider, &c.Reason.Text, &c.Reason.List, &c.Reason.Domain, &start, &end, &c.BytesIn, &c.BytesOut,
			&c.SNI, &c.JA4, &flags, &c.Agent, &c.Session, &c.AgentDir, &c.AgentVia, &c.Cmdline, &c.Dir, &c.StartedBy); err != nil {
			return page, err
		}
		c.Flags = splitFlags(flags)
		c.Verdict = apitypes.Verdict(v)
		c.Start = time.UnixMilli(start)
		if end != 0 {
			c.End = time.UnixMilli(end)
		}
		page.Items = append(page.Items, c)
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		page.Next = fmt.Sprintf("%d:%d", last.Start.UnixMilli(), last.ID)
	}
	// Live byte counts are fresher than the last snapshot.
	l.mu.Lock()
	byID := map[int64]*live{}
	for _, lv := range l.active {
		byID[lv.c.ID] = lv
	}
	for i := range page.Items {
		if lv, ok := byID[page.Items[i].ID]; ok {
			page.Items[i].BytesIn, page.Items[i].BytesOut = lv.c.BytesIn, lv.c.BytesOut
		}
	}
	l.mu.Unlock()
	return page, rows.Err()
}

func parseCursor(s string) (int64, int64, bool) {
	a, b, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, false
	}
	t, err1 := strconv.ParseInt(a, 10, 64)
	id, err2 := strconv.ParseInt(b, 10, 64)
	return t, id, err1 == nil && err2 == nil
}

// stats sums up the records matching cond.
func (l *Log) stats(cond string, args []any) (*apitypes.LogStats, error) {
	// one pass: everything below is summed from these groups
	rows, err := l.db.Query(`SELECT verdict = 'block', CASE WHEN list != '' THEN list ELSE decider END,
		app_id, MAX(app_name), CASE WHEN domain != '' THEN domain ELSE remote_ip END,
		COUNT(*), COALESCE(SUM(bytes_in + bytes_out), 0), COALESCE(SUM(flags != ''), 0)
		FROM connections WHERE `+cond+` GROUP BY 1, 2, 3, 5`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type group struct {
		blocked           bool
		reason, app, site string
		name              string
		n                 int
	}
	s := &apitypes.LogStats{}
	var gs []group
	apps := map[string]bool{}
	for rows.Next() {
		var g group
		var bytes int64
		var notable int
		if err := rows.Scan(&g.blocked, &g.reason, &g.app, &g.name, &g.site, &g.n, &bytes, &notable); err != nil {
			return nil, err
		}
		if g.blocked {
			s.Blocked += g.n
		} else {
			s.Allowed += g.n
		}
		s.Bytes += bytes
		s.Notable += notable
		apps[g.app] = true
		gs = append(gs, g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.Apps = len(apps)
	sites := map[string]bool{}
	for _, g := range gs {
		if g.blocked && g.site != "" {
			sites[g.site] = true
		}
	}
	s.BlockedSites = len(sites)
	// the top three by count; blocked ones when anything was blocked
	top := func(key func(group) (string, string), only bool) []apitypes.LogCount {
		sum := map[string]*apitypes.LogCount{}
		for _, g := range gs {
			if only && !g.blocked {
				continue
			}
			k, name := key(g)
			if k == "" {
				continue
			}
			c := sum[k]
			if c == nil {
				c = &apitypes.LogCount{Key: k, Name: name}
				sum[k] = c
			}
			c.Count += g.n
		}
		out := make([]apitypes.LogCount, 0, len(sum))
		for _, c := range sum {
			out = append(out, *c)
		}
		slices.SortFunc(out, func(a, b apitypes.LogCount) int {
			if a.Count != b.Count {
				return b.Count - a.Count
			}
			return strings.Compare(a.Key, b.Key)
		})
		return out[:min(3, len(out))]
	}
	blocked := s.Blocked > 0
	s.Reasons = top(func(g group) (string, string) { return g.reason, "" }, true)
	s.TopApps = top(func(g group) (string, string) { return g.app, g.name }, blocked)
	s.TopSites = top(func(g group) (string, string) { return g.site, "" }, blocked)
	return s, nil
}

// LastSeen is when each app last connected, over the whole history.
func (l *Log) LastSeen() (map[string]time.Time, error) {
	rows, err := l.db.Query(`SELECT app_id, MAX(start) FROM connections GROUP BY app_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var t int64
		if err := rows.Scan(&id, &t); err != nil {
			return nil, err
		}
		out[id] = time.UnixMilli(t)
	}
	return out, rows.Err()
}
