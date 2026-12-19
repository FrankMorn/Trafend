package netlog

import (
	"database/sql"
	"time"

	"trafend.local/core/internal/telemetry"
	"trafend.local/core/pkg/apitypes"
)

// DestRows sums each app's traffic to each named place since from: the
// outgoing connections let through (how many, bytes sent, the last) and
// the attempts blocked, lookups included, and today's blocked by the
// telemetry switches (not by the ad lists). For finding which apps send
// telemetry.
func (l *Log) DestRows(from, today time.Time) ([]telemetry.Row, error) {
	if err := l.sync(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT app_id, CASE WHEN domain != '' THEN domain ELSE sni END,
		SUM(kind = 'flow' AND verdict != 'block'), SUM(CASE WHEN kind = 'flow' AND verdict != 'block' THEN bytes_out ELSE 0 END),
		SUM(verdict = 'block'), SUM(verdict = 'block' AND list = ? AND start >= ?), MAX(start) FROM connections
		WHERE start >= ? AND direction != 'in' AND (domain != '' OR sni != '') AND (kind = 'flow' OR verdict = 'block')
		GROUP BY 1, 2 LIMIT 200000`, apitypes.ListTelemetry, today.UnixMilli(), from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []telemetry.Row
	for rows.Next() {
		var r telemetry.Row
		var last int64
		if err := rows.Scan(&r.App, &r.Dest, &r.Conns, &r.Out, &r.Blocked, &r.BlockedToday, &last); err != nil {
			return nil, err
		}
		r.Last = time.UnixMilli(last)
		out = append(out, r)
	}
	return out, rows.Err()
}

// LastAllowed is when the app last made a connection that was let
// through (zero: never).
func (l *Log) LastAllowed(appID string) (time.Time, error) {
	if err := l.sync(); err != nil {
		return time.Time{}, err
	}
	var t sql.NullInt64
	err := l.db.QueryRow(`SELECT MAX(start) FROM connections WHERE app_id = ? AND kind = 'flow' AND verdict != 'block'`, appID).Scan(&t)
	if err != nil || !t.Valid {
		return time.Time{}, err
	}
	return time.UnixMilli(t.Int64), nil
}
