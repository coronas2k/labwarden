package store

import (
	"context"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/grype"
)

// anyTime is after every pause: ListPendingAlerts then lists the whole queue.
var anyTime = time.Now().AddDate(10, 0, 0)

// routed moves the outbox to channel 0 and lists that channel's queue.
func routed(t *testing.T, s *Store, limit int) ([]PendingAlert, error) {
	t.Helper()
	if err := s.RoutePendingAlerts(t.Context(), []int64{0}); err != nil {
		t.Fatal(err)
	}
	return s.ListPendingAlerts(t.Context(), 0, anyTime, limit)
}

func TestPendingAlertsQueueListAndDrop(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Group: "prod"}, rep); err != nil {
		t.Fatal(err)
	}
	rows, err := routed(t, s, 5000)
	if err != nil || len(rows) == 0 {
		t.Fatalf("ListPendingAlerts = %d rows, %v", len(rows), err)
	}
	if rows[0].Kind != "scan" || rows[0].Group != "prod" || rows[0].Host != "vm-1" || rows[0].FixState == "" {
		t.Fatalf("row = %+v", rows[0])
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Rematch: true}, rep); err != nil {
		t.Fatal(err)
	}
	if got, _ := routed(t, s, 5000); len(got) != len(rows) {
		t.Fatalf("rematch queued duplicates: %d -> %d", len(rows), len(got))
	}
	// Attempts bump: after 2 bumps with max 2 the rows are gone.
	ids := []int64{rows[0].ID}
	if n, err := s.BumpPendingAlertAttempts(ctx, ids, time.Now(), 2); err != nil || n != 0 {
		t.Fatalf("bump = %d dropped, %v", n, err)
	}
	if n, err := s.BumpPendingAlertAttempts(ctx, ids, time.Now(), 2); err != nil || n != 1 {
		t.Fatalf("second bump = %d dropped, %v; want 1", n, err)
	}
	if err := s.DeletePendingAlerts(ctx, []int64{rows[1].ID}); err != nil {
		t.Fatal(err)
	}
}

func TestOpStateRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, ok, err := s.GetOpState(ctx, 0, "host", "vm-1"); err != nil || ok {
		t.Fatalf("empty state: ok=%v err=%v", ok, err)
	}
	if err := s.SetOpState(ctx, 0, "host", "vm-1", "stale"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOpState(ctx, 0, "host", "vm-2", "failing"); err != nil {
		t.Fatal(err)
	}
	if st, ok, _ := s.GetOpState(ctx, 0, "host", "vm-1"); !ok || st != "stale" {
		t.Fatalf("state = %q %v", st, ok)
	}
	m, err := s.ListOpState(ctx, 0, "host")
	if err != nil || len(m) != 2 {
		t.Fatalf("ListOpState = %v, %v", m, err)
	}
	if err := s.DeleteOpState(ctx, 0, "host", "vm-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.GetOpState(ctx, 0, "host", "vm-1"); ok {
		t.Fatal("state not deleted")
	}
}

func TestExpiredTriageDoesNotSuppress(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1"}, rep)
	if err != nil {
		t.Fatal(err)
	}
	vid := res.NewFindings[0].VulnID
	// Insert an already-expired ignore rule directly: the API rejects past
	// expiries, but a rule expires on its own while it sits in the table.
	if _, err := s.w.ExecContext(ctx, `INSERT INTO triage_rules(vuln_id, scope, target_id, host_id, grp, status, expires_at, created_at, updated_at)
		VALUES (?, 'target', ?, 0, '', 'ignored', '2000-01-01T00:00:00Z', '2000-01-01T00:00:00Z', '2000-01-01T00:00:00Z')`,
		vid, res.TargetID); err != nil {
		t.Fatal(err)
	}
	sup, err := s.SuppressedVulnsForTarget(ctx, res.HostID, res.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if sup[vid] {
		t.Fatal("expired rule still suppresses")
	}
}

func TestDigestAndHostStatuses(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	rep := fixture(t, "app-dir.json")
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1"}, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteRun(ctx, IngestMeta{Host: "vm-1"}, "error", nil); err != nil {
		t.Fatal(err)
	}
	hs, err := s.HostStatuses(ctx)
	if err != nil || len(hs) != 1 || hs[0].Status != "failing" {
		t.Fatalf("HostStatuses = %+v, %v", hs, err)
	}
	d, err := s.DigestSummary(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Days != 1 || d.OpenCritical < 1 || d.FailingHosts != 1 || d.StaleHosts != 0 {
		t.Fatalf("DigestSummary = %+v", d)
	}
}

func TestPendingAlertsLargeBatchExceedsSQLiteVarLimit(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	ids := make([]int64, 35000)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	if _, err := s.BumpPendingAlertAttempts(ctx, ids, time.Now(), 3); err != nil {
		t.Fatalf("BumpPendingAlertAttempts(%d ids): %v", len(ids), err)
	}
	if err := s.DeletePendingAlerts(ctx, ids); err != nil {
		t.Fatalf("DeletePendingAlerts(%d ids): %v", len(ids), err)
	}
}

func TestNotifyPendingSkippedWhenDisabled(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	s.SetNotificationsEnabled(false)

	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-off"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NewFindings) == 0 {
		t.Fatalf("expected IngestResult.NewFindings populated even when notifications are disabled")
	}
	pending, err := routed(t, s, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("notify_pending rows with notifications disabled = %d, want 0", len(pending))
	}

	// Re-enabling restores pending alert queueing.
	s.SetNotificationsEnabled(true)
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-on"}, fixture(t, "app-dir.json")); err != nil {
		t.Fatal(err)
	}
	pending, err = routed(t, s, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != len(res.NewFindings) {
		t.Fatalf("notify_pending rows with notifications enabled = %d, want %d", len(pending), len(res.NewFindings))
	}
}

func TestRoutePendingAlertsPerChannel(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	total := len(res.NewFindings)
	count := func(ch int64) int {
		t.Helper()
		rows, err := s.ListPendingAlerts(ctx, ch, anyTime, 5000)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	route := func(chs ...int64) {
		t.Helper()
		if err := s.RoutePendingAlerts(ctx, chs); err != nil {
			t.Fatal(err)
		}
	}
	route(0, 7)
	route(0, 7) // the outbox is empty now: nothing is queued twice
	if count(0) != total || count(7) != total {
		t.Fatalf("queued %d and %d, want %d each", count(0), count(7), total)
	}
	rows, err := s.ListPendingAlerts(ctx, 7, anyTime, 5000)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePendingAlerts(ctx, []int64{rows[0].ID}); err != nil {
		t.Fatal(err)
	}
	if count(0) != total || count(7) != total-1 {
		t.Fatalf("after one delivery: %d and %d, want %d and %d", count(0), count(7), total, total-1)
	}
	route(0, 9) // 7 is gone; 9 is new and gets no old alerts
	if count(0) != total || count(7) != 0 || count(9) != 0 {
		t.Fatalf("after the channel change: %d, %d, %d", count(0), count(7), count(9))
	}
	if _, err := s.w.ExecContext(ctx, `DELETE FROM hosts WHERE id = ?`, res.HostID); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_chan_pending`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d alerts left after the host was deleted, %v", left, err)
	}
}

func TestDigestSummaryGroups(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	rep, empty := fixture(t, "app-dir.json"), fixture(t, "app-dir.json")
	empty.Matches = nil
	for host, group := range map[string]string{"vm-1": "prod", "vm-2": "lab"} {
		for _, r := range []*grype.Report{empty, rep} { // a first scan counts nothing as new
			if _, err := s.IngestReport(ctx, IngestMeta{Host: host, Group: group}, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.CompleteRun(ctx, IngestMeta{Host: "vm-2", Group: "lab"}, "error", nil); err != nil {
		t.Fatal(err)
	}
	digest := func(groups ...string) *DigestStats {
		t.Helper()
		d, err := s.DigestSummary(ctx, 1, groups)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	all, prod, lab, none := digest(), digest("prod"), digest("lab"), digest("dmz")
	if prod.NewFindings == 0 || prod.OpenCritical == 0 || all.NewFindings != 2*prod.NewFindings || all.OpenCritical != 2*prod.OpenCritical {
		t.Fatalf("all %+v, prod %+v", all, prod)
	}
	if prod.FailingHosts != 0 || lab.FailingHosts != 1 || all.FailingHosts != 1 {
		t.Fatalf("failing hosts: prod %d, lab %d, all %d", prod.FailingHosts, lab.FailingHosts, all.FailingHosts)
	}
	if none.NewFindings != 0 || none.OpenCritical != 0 || none.OpenHigh != 0 || none.OpenKEV != 0 {
		t.Fatalf("unknown group: %+v", none)
	}
}

func TestRoutePendingAlertsBigBacklog(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	res, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1"}, fixture(t, "app-dir.json"))
	if err != nil {
		t.Fatal(err)
	}
	const total = 2*routeBatch + 10
	if _, err := s.w.ExecContext(ctx, `DELETE FROM notify_pending`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
		INSERT INTO notify_pending(host_id, host, target_id, target, kind, vuln_id, severity, pkg_name, pkg_version, created_at)
		SELECT ?, 'vm-1', ?, '/', 'scan', 'CVE-' || i, 'High', 'pkg', '1', '2026-01-01T00:00:00Z' FROM n`,
		total, res.HostID, res.TargetID); err != nil {
		t.Fatal(err)
	}
	// One batch is bounded and moves its alerts to every channel.
	if n, err := s.routeBatch(ctx, `[0,7]`); err != nil || n != routeBatch {
		t.Fatalf("batch = %d, %v; want %d", n, err, routeBatch)
	}
	if err := s.RoutePendingAlerts(ctx, []int64{0, 7}); err != nil {
		t.Fatal(err)
	}
	var left, zero, seven int
	if err := s.r.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM notify_pending),
		(SELECT COUNT(DISTINCT vuln_id) FROM notify_chan_pending WHERE channel_id = 0),
		(SELECT COUNT(*) FROM notify_chan_pending WHERE channel_id = 7)`).Scan(&left, &zero, &seven); err != nil {
		t.Fatal(err)
	}
	if left != 0 || zero != total || seven != total {
		t.Fatalf("outbox %d, channels %d and %d; want 0, %d, %d", left, zero, seven, total, total)
	}
}

// One channel delivered the alerts and one could not. When the image gets
// another name, only the second still has to tell them, for a week at most.
func TestCarriedAlertsPerChannel(t *testing.T) {
	const own = "app:1@aaaaaaaaaaaa"
	ctx := t.Context()
	setup := func(t *testing.T) (s *Store, in func(string, *grype.Report), waiting func(int64) map[string]int, a, fixed *grype.Report) {
		s = openTest(t)
		in = func(target string, r *grype.Report) {
			t.Helper()
			if _, err := s.IngestReport(ctx, IngestMeta{Host: "h", Kind: "docker", Target: target, Source: "server"}, r); err != nil {
				t.Fatal(err)
			}
			if err := s.RoutePendingAlerts(ctx, []int64{1, 7}); err != nil {
				t.Fatal(err)
			}
		}
		waiting = func(channel int64) map[string]int {
			t.Helper()
			rows, err := s.ListPendingAlerts(ctx, channel, anyTime, 5000)
			if err != nil {
				t.Fatal(err)
			}
			n := map[string]int{}
			var resolved []int64
			for _, r := range rows {
				if r.Resolved {
					resolved = append(resolved, r.ID)
				} else {
					n[r.Target]++
				}
			}
			if err := s.ResolvePendingAlerts(ctx, resolved); err != nil { // as a flush does
				t.Fatal(err)
			}
			return n
		}
		rep := *fixture(t, "alpine312.json")
		a, fixed = withImage(rep, "sha256:aaaaaaaaaaaa"), withImage(rep, "sha256:b")
		fixed.Matches = nil
		in("app:1", a)
		for _, q := range []string{`DELETE FROM notify_chan_pending WHERE channel_id = 1`, `UPDATE notify_chan_pending SET attempts = 3`} {
			if _, err := s.w.ExecContext(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		return s, in, waiting, a, fixed
	}
	want := func(t *testing.T, what string, got map[string]int, target string, n int) {
		t.Helper()
		if n == 0 && len(got) > 0 || n > 0 && (len(got) != 1 || got[target] != n) {
			t.Errorf("%s: %v waiting, want %d for %q", what, got, n, target)
		}
	}

	t.Run("renamed", func(t *testing.T) {
		_, in, waiting, a, fixed := setup(t)
		n := waiting(7)["app:1"]
		if n == 0 {
			t.Fatal("nothing waits")
		}
		in("app:1", fixed)
		want(t, "fixed under the old name", waiting(7), "", 0)
		in(own, a)
		want(t, "the channel that failed", waiting(7), own, n)
		want(t, "the channel that delivered", waiting(1), "", 0)
		in("app:1", a) // back, while the target of the other name is still there
		if got := waiting(7); got["app:1"]+got[own] != n || len(got) != 1 {
			t.Errorf("shown under both names: %v waiting, want %d under one", got, n)
		}
	})
	t.Run("the tag moves back before the next try", func(t *testing.T) {
		_, in, waiting, a, fixed := setup(t)
		n := waiting(7)["app:1"]
		in("app:1", fixed)
		in("app:1", a)
		want(t, "back", waiting(7), "app:1", n)
	})
	t.Run("the other image has the findings too", func(t *testing.T) {
		_, in, waiting, a, _ := setup(t)
		n := waiting(7)["app:1"]
		in("app:1", withImage(*a, "sha256:b"))
		want(t, "before its own result", waiting(7), "app:1", n)
		in(own, a)
		want(t, "after it", waiting(7), own, n)
	})
	t.Run("the image was deleted", func(t *testing.T) {
		_, in, waiting, a, fixed := setup(t)
		n := waiting(7)["app:1"]
		in("app:1", fixed)
		waiting(7)
		in(own, withImage(*a, ""))
		want(t, "its container", waiting(7), own, n)
	})
	t.Run("another engine", func(t *testing.T) {
		s, in, waiting, a, fixed := setup(t)
		in("app:1 (alice)", a)
		if _, err := s.w.ExecContext(ctx, `DELETE FROM notify_chan_pending WHERE target <> 'app:1'`); err != nil { // delivered
			t.Fatal(err)
		}
		in("app:1", fixed)
		want(t, "fixed on this one", waiting(7), "", 0)
	})
	t.Run("the old name was retired", func(t *testing.T) {
		s, in, waiting, a, _ := setup(t)
		n := waiting(7)["app:1"]
		in(own, a)
		if _, err := s.w.ExecContext(ctx, `UPDATE targets SET retired_at = ? WHERE name = 'app:1'`, now()); err != nil {
			t.Fatal(err)
		}
		want(t, "retired", waiting(7), own, n)
	})
	t.Run("registry images", func(t *testing.T) {
		s, _, waiting, a, fixed := setup(t)
		in := func(target string, r *grype.Report) {
			t.Helper()
			if _, err := s.IngestReport(ctx, IngestMeta{Host: "reg", Kind: "central", Target: target, Source: "server"}, r); err != nil {
				t.Fatal(err)
			}
		}
		in("db:1", a)
		if err := s.RoutePendingAlerts(ctx, []int64{1, 7}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.w.ExecContext(ctx, `DELETE FROM notify_chan_pending WHERE target = 'app:1'`); err != nil {
			t.Fatal(err)
		}
		if _, err := s.w.ExecContext(ctx, `UPDATE notify_chan_pending SET attempts = 3`); err != nil {
			t.Fatal(err)
		}
		in("db:2", a) // alerts on its own, so not for db:1 as well
		in("db:1", fixed)
		want(t, "fixed", waiting(7), "", 0)
	})
	t.Run("fixed and back", func(t *testing.T) {
		_, in, waiting, a, fixed := setup(t)
		n := waiting(7)["app:1"]
		gone := withImage(*fixed, "sha256:aaaaaaaaaaaa")
		for range 2 { // twice, as findings of the last two scans are kept
			in("app:1", gone)
		}
		want(t, "fixed", waiting(7), "", 0)
		in("app:1", a)
		want(t, "back", waiting(7), "app:1", n)
	})
	t.Run("a failed try starts the week again", func(t *testing.T) {
		s, in, waiting, a, fixed := setup(t)
		in("app:1", fixed)
		waiting(7)
		in(own, a)
		rows, err := s.ListPendingAlerts(ctx, 7, anyTime, 1)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%v, %v", rows, err)
		}
		if _, err := s.BumpPendingAlertAttempts(ctx, []int64{rows[0].ID}, time.Now(), 30); err != nil {
			t.Fatal(err)
		}
		var at string
		if err := s.r.QueryRowContext(ctx, `SELECT resolved_at FROM notify_chan_pending WHERE id = ?`, rows[0].ID).Scan(&at); err != nil || at != "" {
			t.Errorf("resolved at %q, %v", at, err)
		}
	})
	t.Run("after a week", func(t *testing.T) {
		s, in, waiting, a, fixed := setup(t)
		in("app:1", fixed)
		waiting(7)
		if _, err := s.w.ExecContext(ctx, `UPDATE notify_chan_pending SET resolved_at = ?`, stamp(time.Now().AddDate(0, 0, -8))); err != nil {
			t.Fatal(err)
		}
		in("app:1", fixed)
		in(own, a)
		want(t, "after a week", waiting(7), "", 0)
	})
}
