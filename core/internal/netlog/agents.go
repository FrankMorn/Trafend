package netlog

import (
	"cmp"
	"slices"
	"time"

	"trafend.local/core/internal/known"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Sessions sums up the AI coding agent sessions with connections since
// from: where each went, sorted into model APIs, package registries, code
// hosts, the agent's own services and the rest. Newest first. model tells
// the user's own model endpoints (relays) apart from the rest.
func (l *Log) Sessions(from time.Time, model func(host string) bool) ([]apitypes.AgentSession, error) {
	if err := l.sync(); err != nil {
		return nil, err
	}
	rows, err := l.db.Query(`SELECT session, agent, MAX(agent_dir), MAX(agent_via), app_name, MAX(app_id),
		CASE WHEN domain != '' THEN domain WHEN sni != '' THEN sni ELSE remote_ip END,
		COUNT(*), SUM(verdict = 'block'), SUM(bytes_in), SUM(bytes_out), MIN(start), MAX(MAX(start, end))
		FROM connections WHERE start >= ? AND session != '' AND kind = 'flow'
		GROUP BY 1, 2, 5, 7`, from.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[string]*apitypes.AgentSession{}
	places := map[string]map[string]*apitypes.AgentPlace{}
	for rows.Next() {
		var id, kind, dir, via, prog, appID, dest string
		var n, blocked int
		var in, out, first, last int64
		if err := rows.Scan(&id, &kind, &dir, &via, &prog, &appID, &dest, &n, &blocked, &in, &out, &first, &last); err != nil {
			return nil, err
		}
		s := byID[id]
		if s == nil {
			name := known.AgentName(kind)
			s = &apitypes.AgentSession{ID: id, Agent: kind, Name: name, Dir: dir, Via: via, Started: time.UnixMilli(first)}
			byID[id] = s
			places[id] = map[string]*apitypes.AgentPlace{}
		}
		s.Conns += n
		s.Blocked += blocked
		s.BytesIn += in
		s.BytesOut += out
		if t := time.UnixMilli(first); t.Before(s.Started) {
			s.Started = t
		}
		if t := time.UnixMilli(last); t.After(s.Last) {
			s.Last = t
		}
		if !slices.Contains(s.Programs, prog) {
			s.Programs = append(s.Programs, prog)
		}
		p := places[id][dest]
		if p == nil {
			p = &apitypes.AgentPlace{Dest: dest, Place: known.PlaceIn(kind, dest, model), First: time.UnixMilli(first), AppID: appID}
			switch p.Place {
			case known.PlaceModel:
				p.Vendor = known.Vendor(kind, dest)
			case known.PlaceReport:
				p.Note = l10n.T(known.ReportNote(kind, dest)) // catalog data, translated in data-catalog.json
			}
			places[id][dest] = p
		}
		p.Conns += n
		p.Blocked += blocked
		p.BytesIn += in
		p.BytesOut += out
		if t := time.UnixMilli(first); t.Before(p.First) {
			p.First = t
		}
		if !slices.Contains(p.Programs, prog) {
			p.Programs = append(p.Programs, prog)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]apitypes.AgentSession, 0, len(byID))
	for id, s := range byID {
		for _, p := range places[id] {
			if p.Place == known.PlaceOther {
				s.Other++
			}
			s.Places = append(s.Places, *p)
		}
		// the places worth a look first, then the busiest
		slices.SortFunc(s.Places, func(a, b apitypes.AgentPlace) int {
			if x := cmpBool(a.Place != known.PlaceOther, b.Place != known.PlaceOther); x != 0 {
				return x
			}
			return cmp.Or(cmp.Compare(b.Conns, a.Conns), cmp.Compare(a.Dest, b.Dest))
		})
		if len(s.Places) > 60 {
			s.Places = s.Places[:60]
		}
		slices.Sort(s.Programs)
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b apitypes.AgentSession) int { return b.Last.Compare(a.Last) })
	return out, nil
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}
