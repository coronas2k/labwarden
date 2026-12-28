package store

import (
	"context"
	"slices"
	"strings"
	"time"
)

// ScanTrends returns one point per day for one host (0 is any), some groups
// (none is any) or both, computed from the stored scans: each day counts the
// last scan of every target that still ran at its end. Scans count what they
// found, so accepted findings are included, and they record no KEV count.
//
// PruneScans removes old scans, so an early day may have a target whose count
// is no longer known. The series starts after the last such day: a sum without
// that target would show a rise that never happened.
func (s *Store) ScanTrends(ctx context.Context, hostID int64, groups []string, days int) ([]DailyStat, error) {
	if days < 1 || days > 365 {
		days = 30
	}
	where, args := []string{}, []any{}
	if hostID > 0 {
		where, args = append(where, "id = ?"), append(args, hostID)
	}
	if len(groups) > 0 {
		where = append(where, "grp IN (?"+strings.Repeat(",?", len(groups)-1)+")")
		for _, g := range groups {
			args = append(args, g)
		}
	}
	scope := "SELECT id FROM hosts"
	if len(where) > 0 {
		scope += " WHERE " + strings.Join(where, " AND ")
	}
	// SQLite takes the bare columns from the row with MAX(s.id).
	rows, err := s.r.QueryContext(ctx, `SELECT s.target_id, s.host_id, substr(s.received_at,1,10) AS day,
		substr(t.first_seen,1,10), COALESCE(substr(t.retired_at,1,10),''), MAX(s.id),
		s.critical, s.high, s.medium, s.low, s.negligible, s.unknown, s.total, s.fixable
		FROM scans s JOIN targets t ON t.id = s.target_id
		WHERE s.host_id IN (`+scope+`) GROUP BY s.target_id, day ORDER BY s.target_id, day`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type dayCount struct {
		day string
		n   Counts
	}
	type series struct {
		id        int64
		host      int64
		firstSeen string
		retired   string // the day it stopped running, empty while it runs
		scans     []dayCount
	}
	targets := []*series{}
	for rows.Next() {
		var scanID int64
		var t series
		var d dayCount
		if err := rows.Scan(&t.id, &t.host, &d.day, &t.firstSeen, &t.retired, &scanID,
			&d.n.Critical, &d.n.High, &d.n.Medium, &d.n.Low, &d.n.Negligible, &d.n.Unknown, &d.n.Total, &d.n.Fixable); err != nil {
			return nil, err
		}
		if len(targets) == 0 || targets[len(targets)-1].id != t.id {
			targets = append(targets, &t)
		}
		cur := targets[len(targets)-1]
		cur.scans = append(cur.scans, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	stops, err := s.targetStops(ctx, scope, args)
	if err != nil {
		return nil, err
	}
	out := []DailyStat{}
	if len(targets) == 0 {
		return out, nil
	}

	today := time.Now().UTC()
	first := today.AddDate(0, 0, -days).Format(time.DateOnly)
	start := "" // the first day on which anything was scanned
	for _, t := range targets {
		known := t.scans[0].day
		if start == "" || known < start {
			start = known
		}
		if t.firstSeen < known && (t.retired == "" || t.retired > first) {
			first = max(first, known)
		}
	}
	first = max(first, start)

	for n := days; n >= 0; n-- {
		p := DailyStat{Day: today.AddDate(0, 0, -n).Format(time.DateOnly)}
		if p.Day < first {
			continue
		}
		hosts := map[int64]struct{}{}
		for _, t := range targets {
			for len(t.scans) > 1 && t.scans[1].day <= p.Day {
				t.scans = t.scans[1:]
			}
			if t.scans[0].day > p.Day || (t.retired != "" && t.retired <= p.Day) ||
				slices.ContainsFunc(stops[t.id], func(s [2]string) bool { return s[0] <= p.Day && p.Day < s[1] }) {
				continue
			}
			c := t.scans[0].n
			p.Critical += c.Critical
			p.High += c.High
			p.Medium += c.Medium
			p.Low += c.Low
			p.Negligible += c.Negligible
			p.Unknown += c.Unknown
			p.Total += c.Total
			p.Fixable += c.Fixable
			if c.Total > 0 {
				hosts[t.host] = struct{}{}
			}
		}
		p.Hosts = len(hosts)
		out = append(out, p)
	}
	return out, nil
}

// targetStops returns the days on which targets stopped and came back.
func (s *Store) targetStops(ctx context.Context, hosts string, args []any) (map[int64][][2]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT p.target_id, substr(p.stopped_at,1,10), substr(p.resumed_at,1,10)
		FROM target_stops p JOIN targets t ON t.id = p.target_id WHERE t.host_id IN (`+hosts+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][][2]string{}
	for rows.Next() {
		var id int64
		var days [2]string
		if err := rows.Scan(&id, &days[0], &days[1]); err != nil {
			return nil, err
		}
		out[id] = append(out[id], days)
	}
	return out, rows.Err()
}
