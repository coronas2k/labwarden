package store

import (
	"reflect"
	"testing"
	"time"
)

// trendDay is the day n days ago, trendAt a moment in it.
func trendDay(n int) string { return time.Now().UTC().AddDate(0, 0, -n).Format(time.DateOnly) }
func trendAt(n int) string  { return trendDay(n) + "T00:00:00Z" }

func TestScanTrends(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	host := func(id int, name, grp string) {
		exec(`INSERT INTO hosts(id, name, grp, first_seen, last_seen) VALUES (?,?,?,?,?)`, id, name, grp, trendAt(300), trendAt(0))
	}
	target := func(id, host, firstSeen int, retired any) {
		exec(`INSERT INTO targets(id, host_id, name, type, first_seen, last_scanned, retired_at) VALUES (?,?,?,'image',?,?,?)`,
			id, host, "t"+string(rune('a'+id)), trendAt(firstSeen), trendAt(0), retired)
	}
	scan := func(target, host, daysAgo, critical, total int) {
		exec(`INSERT INTO scans(target_id, host_id, scanned_at, received_at, critical, total) VALUES (?,?,?,?,?,?)`,
			target, host, trendAt(daysAgo), trendAt(daysAgo), critical, total)
	}
	type point struct {
		day                    string
		critical, total, hosts int
	}
	check := func(name string, hostID int64, groups []string, days int, want []point) {
		t.Helper()
		got, err := s.ScanTrends(ctx, hostID, groups, days)
		if err != nil {
			t.Fatal(err)
		}
		points := []point{}
		for _, d := range got {
			if d.KEV != nil {
				t.Errorf("%s: %s carries a KEV count, which scans do not record", name, d.Day)
			}
			points = append(points, point{d.Day, d.Critical, d.Total, d.Hosts})
		}
		if !reflect.DeepEqual(points, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, points, want)
		}
	}

	// web: one target scanned 10 (outside a 4 day window), 3 (twice) and 1 days
	// ago, a second one that ran from 3 to 1 days ago.
	host(1, "web", "prod")
	target(1, 1, 10, nil)
	scan(1, 1, 10, 5, 50)
	scan(1, 1, 3, 4, 40)
	scan(1, 1, 3, 3, 30)
	scan(1, 1, 1, 1, 10)
	target(2, 1, 3, trendAt(1))
	scan(2, 1, 3, 2, 7)
	// db shares the group, and is new since yesterday.
	host(2, "db", "prod")
	target(3, 2, 1, nil)
	scan(3, 2, 1, 0, 100)
	// old was first seen long ago, but its scans before day 2 are pruned.
	host(3, "old", "lab")
	target(4, 3, 200, nil)
	scan(4, 3, 2, 1, 9)
	scan(4, 3, 0, 0, 8)
	target(5, 3, 200, nil)
	scan(5, 3, 100, 6, 60)
	// clean has a scan without findings.
	host(4, "clean", "lab2")
	target(6, 4, 1, nil)
	scan(6, 4, 1, 0, 0)

	check("host carries the last scan forward", 1, nil, 4, []point{
		{trendDay(4), 5, 50, 1}, {trendDay(3), 5, 37, 1}, {trendDay(2), 5, 37, 1}, {trendDay(1), 1, 10, 1}, {trendDay(0), 1, 10, 1}})
	check("group", 0, []string{"prod"}, 2, []point{
		{trendDay(2), 5, 37, 1}, {trendDay(1), 1, 110, 2}, {trendDay(0), 1, 110, 2}})
	check("host and group both apply", 1, []string{"lab"}, 30, []point{})
	check("no point before every count is known", 3, nil, 30, []point{
		{trendDay(2), 7, 69, 1}, {trendDay(1), 7, 69, 1}, {trendDay(0), 6, 68, 1}})
	check("starts with the first scan", 2, nil, 30, []point{{trendDay(1), 0, 100, 1}, {trendDay(0), 0, 100, 1}})
	check("a clean host has a history", 4, nil, 30, []point{{trendDay(1), 0, 0, 0}, {trendDay(0), 0, 0, 0}})
	check("unknown host", 99, nil, 30, []point{})
}

// A target that stopped and came back did not run in between, although its
// retired_at is empty again.
func TestScanTrendsReturningTarget(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.IngestReport(ctx, IngestMeta{Host: "h", Kind: "docker", Target: "app"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE targets SET first_seen=?, retired_at=? WHERE id=?`, trendAt(4), trendAt(3), res.TargetID)
	exec(`UPDATE scans SET received_at=? WHERE target_id=?`, trendAt(4), res.TargetID)
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "h", Kind: "docker", Target: "app"}, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}
	stops := func() (n int) {
		t.Helper()
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM target_stops`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Back the same day: no day ended without it, so there is nothing to keep.
	exec(`UPDATE targets SET retired_at=last_scanned WHERE id=?`, res.TargetID)
	exec(`UPDATE targets SET retired_at=NULL WHERE id=?`, res.TargetID)
	if n := stops(); n != 1 {
		t.Errorf("stored stops = %d, want 1", n)
	}

	got, err := s.ScanTrends(ctx, res.HostID, nil, 30)
	if err != nil || len(got) != 5 {
		t.Fatalf("trend = %+v, %v; want 5 days", got, err)
	}
	for i, runs := range []bool{true, false, false, false, true} {
		if (got[i].Total > 0) != runs {
			t.Errorf("%s: %d findings, running %v", got[i].Day, got[i].Total, runs)
		}
	}

	// Stops go with the scan history.
	if _, err := s.PruneScans(ctx, 90); err != nil || stops() != 1 {
		t.Errorf("a recent stop was removed (%v)", err)
	}
	exec(`UPDATE target_stops SET resumed_at=?`, trendAt(91))
	if _, err := s.PruneScans(ctx, 90); err != nil || stops() != 0 {
		t.Errorf("an old stop was kept (%v)", err)
	}
}

func TestPatchSummaryByGroup(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	for _, h := range []struct{ name, grp string }{{"a", "prod"}, {"b", "prod"}, {"c", "lab"}} {
		if _, err := s.IngestReport(ctx, IngestMeta{Host: h.name, Kind: "vm", Group: h.grp}, fixture(t, "app-dir.json")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "d", Kind: "vm", Group: "empty"}); err != nil {
		t.Fatal(err)
	}
	p, err := s.Patch(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	all, prod, lab := p.Summary, p.Summary.ByGroup["prod"], p.Summary.ByGroup["lab"]
	if len(all.ByGroup) != 2 {
		t.Fatalf("groups with findings = %+v", all.ByGroup)
	}
	if lab.Active == 0 || lab.Fixable == 0 || lab.Fresh7d == 0 || prod.Active != 2*lab.Active || prod.Active+lab.Active != all.Active ||
		prod.Fixable+lab.Fixable != all.Fixable || prod.Waiting+lab.Waiting != all.Waiting || prod.Fresh7d+lab.Fresh7d != all.Fresh7d {
		t.Errorf("prod %+v and lab %+v do not add up to %+v", prod, lab, all)
	}
	// The same vulnerabilities everywhere: KEV counts them once, in any scope.
	if prod.KEV != all.KEV || lab.KEV != all.KEV {
		t.Errorf("kev prod %d, lab %d, all %d", prod.KEV, lab.KEV, all.KEV)
	}
}
