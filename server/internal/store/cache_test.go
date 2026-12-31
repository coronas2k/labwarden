package store

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/registry"
)

func TestDataVersionAndCoalescedCache(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)

	v0 := st.DataVersion()
	if v0 == 0 {
		t.Fatal("initial DataVersion = 0, want >= 1")
	}

	// Coalesced cache builds once across concurrent callers and invalidates on bumpGen.
	var c cached[int]
	var calls atomic.Int32
	gate := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]int, 4)
	etags := make([]string, 4)
	for i := range results {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			v, tag, err := c.get(ctx, st, "t", time.Minute, func(context.Context) (int, error) {
				n := int(calls.Add(1))
				if n == 1 {
					<-gate
				}
				return n, nil
			})
			if err != nil {
				t.Errorf("cache get[%d]: %v", idx, err)
				return
			}
			results[idx] = v
			etags[idx] = tag
		}(i)
	}
	time.Sleep(10 * time.Millisecond)
	close(gate)
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("concurrent cold cache builds = %d, want 1", got)
	}
	for i, r := range results {
		if r != 1 || etags[i] == "" || etags[i] != etags[0] {
			t.Fatalf("results[%d] = %d (etag=%q), want 1 (etag=%q)", i, r, etags[i], etags[0])
		}
	}

	// Mutations advance DataVersion and invalidate the cache.
	rep := fixture(t, "alpine312.json")
	res, err := st.IngestReport(ctx, IngestMeta{Host: "cache-host", Kind: "vm", Group: "prod", Target: "/", RunID: "r1", Source: "agent"}, rep)
	if err != nil {
		t.Fatal(err)
	}
	if st.DataVersion() <= v0 {
		t.Fatalf("DataVersion did not increment after IngestReport: %d <= %d", st.DataVersion(), v0)
	}
	vAfterIngest := st.DataVersion()

	got, tag2, err := c.get(ctx, st, "t", time.Minute, func(context.Context) (int, error) {
		return int(calls.Add(1)), nil
	})
	if err != nil || got != 2 || tag2 == "" || tag2 == etags[0] {
		t.Fatalf("after bumpGen: got=%d tag=%q (old=%q) err=%v, want 2", got, tag2, etags[0], err)
	}

	// Verify other mutating methods bump DataVersion.
	if _, err := st.Heartbeat(ctx, IngestMeta{Host: "cache-host", Kind: "vm", Group: "prod"}); err != nil {
		t.Fatal(err)
	}
	if st.DataVersion() <= vAfterIngest {
		t.Fatal("Heartbeat did not bump DataVersion")
	}

	v := st.DataVersion()
	grp := "staging"
	if err := st.UpdateHost(ctx, res.HostID, &grp, nil); err != nil {
		t.Fatal(err)
	}
	if st.DataVersion() <= v {
		t.Fatal("UpdateHost did not bump DataVersion")
	}

	v = st.DataVersion()
	if err := st.UpsertEOLCycles(ctx, []eol.Cycle{{Product: "debian", Cycle: "12", FetchedAt: now()}}); err != nil {
		t.Fatal(err)
	}
	if st.DataVersion() <= v {
		t.Fatal("UpsertEOLCycles did not bump DataVersion")
	}

	v = st.DataVersion()
	if err := st.SaveImageCheck(ctx, "nginx", "1.25", registry.Result{Outcome: registry.OK, Digest: "sha256:abc", Newest: "1.27"}); err != nil {
		t.Fatal(err)
	}
	if st.DataVersion() <= v {
		t.Fatal("SaveImageCheck did not bump DataVersion")
	}

	v = st.DataVersion()
	if err := st.SetTriageRule(ctx, "CVE-2024-0001", TriageScope{Scope: "global"}, "ignored", "test", ""); err != nil {
		t.Fatal(err)
	}
	if st.DataVersion() <= v {
		t.Fatal("SetTriageRule did not bump DataVersion")
	}

	// Cache TTL clamps to the earliest active triage expiry.
	soon := time.Now().UTC().Add(2 * time.Second).Format(time.RFC3339)
	if err := st.SetTriageRule(ctx, "CVE-2024-0002", TriageScope{Scope: "global"}, "ignored", "short", soon); err != nil {
		t.Fatal(err)
	}
	var expCache cached[int]
	if _, _, err := expCache.get(ctx, st, "e", 5*time.Minute, func(context.Context) (int, error) { return 10, nil }); err != nil {
		t.Fatal(err)
	}
	wantExp, _ := time.Parse(time.RFC3339, soon)
	if !expCache.expiresAt.Equal(wantExp) {
		t.Fatalf("cache expiresAt = %v, want %v (clamped to triage expiry)", expCache.expiresAt, wantExp)
	}
}

func TestIsCurrentPruneRetiredAndHostKEV(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	rep := fixture(t, "alpine312.json")
	rep.Matches[0].Vulnerability.KnownExploited = []grype.KEV{{}}

	r1, err := st.IngestReport(ctx, IngestMeta{Host: "alpha", Kind: "vm", Group: "prod", Target: "/", RunID: "r1", Source: "agent"}, rep)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.IngestReport(ctx, IngestMeta{Host: "alpha", Kind: "vm", Group: "prod", Target: "nginx:1.25", RunID: "r1", Source: "agent"}, rep)
	if err != nil {
		t.Fatal(err)
	}

	// Re-scanning "/" marks the first scan's findings non-current.
	r3, err := st.IngestReport(ctx, IngestMeta{Host: "alpha", Kind: "vm", Group: "prod", Target: "/", RunID: "r2", Source: "agent"}, rep)
	if err != nil {
		t.Fatal(err)
	}
	var prevCur, newCur int
	if err := st.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE scan_id=? AND is_current=1`, r1.ScanID).Scan(&prevCur); err != nil || prevCur != 0 {
		t.Fatalf("previous scan current findings = %d (%v), want 0", prevCur, err)
	}
	if err := st.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE scan_id=? AND is_current=1`, r3.ScanID).Scan(&newCur); err != nil || newCur != r3.Findings {
		t.Fatalf("new scan current findings = %d (%v), want %d", newCur, err, r3.Findings)
	}

	// Default unfiltered ListFindings uses findings_current_sort with no temp B-tree sort.
	rows, err := st.r.QueryContext(ctx, `EXPLAIN QUERY PLAN `+findingFastSelect+` LIMIT 100 OFFSET 0`)
	if err != nil {
		t.Fatal(err)
	}
	var plan []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	rows.Close()
	joined := strings.Join(plan, " | ")
	if !strings.Contains(joined, "findings_current_sort") {
		t.Fatalf("expected findings_current_sort in query plan, got: %s", joined)
	}
	if strings.Contains(joined, "TEMP B-TREE") {
		t.Fatalf("unexpected TEMP B-TREE in default ListFindings plan: %s", joined)
	}

	// HostRow.KEV counts distinct active KEV vulnerabilities on the host.
	h, err := st.GetHost(ctx, r1.HostID)
	if err != nil {
		t.Fatal(err)
	}
	if h.KEV == 0 {
		t.Fatalf("expected non-zero HostRow.KEV for fixture with KEV findings, got %d", h.KEV)
	}
	wantKEV := h.KEV
	hosts, err := st.ListHosts(ctx, HostFilter{}, Page{Size: 50})
	if err != nil || len(hosts.Items) != 1 || hosts.Items[0].KEV != wantKEV {
		t.Fatalf("ListHosts KEV = %+v (%v), want %d", hosts, err, wantKEV)
	}

	// Zero-triage fast path matches triaged path after adding and deleting a rule.
	flBefore, err := st.ListFindings(ctx, FindingFilter{Status: "all"}, Page{Size: 50})
	if err != nil {
		t.Fatal(err)
	}
	vlBefore, err := st.ListVulns(ctx, FindingFilter{Status: "all"}, Page{Size: 50})
	if err != nil {
		t.Fatal(err)
	}

	// Ignoring the KEV vuln reduces HostRow.KEV.
	kevVulns, err := st.ListVulns(ctx, FindingFilter{KEV: true}, Page{Size: 50})
	if err != nil || len(kevVulns.Items) == 0 {
		t.Fatalf("expected KEV vulns in fixture: %+v (%v)", kevVulns, err)
	}
	if err := st.SetTriageRule(ctx, kevVulns.Items[0].ID, TriageScope{Scope: "global"}, "ignored", "accepted", ""); err != nil {
		t.Fatal(err)
	}
	hTriaged, err := st.GetHost(ctx, r1.HostID)
	if err != nil {
		t.Fatal(err)
	}
	if hTriaged.KEV != wantKEV-1 {
		t.Fatalf("HostRow.KEV after ignoring one KEV = %d, want %d", hTriaged.KEV, wantKEV-1)
	}
	flTriaged, err := st.ListFindings(ctx, FindingFilter{Status: "all"}, Page{Size: 50})
	if err != nil || flTriaged.Total != flBefore.Total {
		t.Fatalf("ListFindings(status=all) total mismatch: fast=%d triaged=%d (%v)", flBefore.Total, flTriaged.Total, err)
	}
	vlTriaged, err := st.ListVulns(ctx, FindingFilter{Status: "all"}, Page{Size: 50})
	if err != nil || vlTriaged.Total != vlBefore.Total {
		t.Fatalf("ListVulns(status=all) total mismatch: fast=%d triaged=%d (%v)", vlBefore.Total, vlTriaged.Total, err)
	}

	// Retiring "nginx:1.25" takes its findings out of every count, but keeps them.
	retired, err := st.CompleteRunWithImages(ctx, IngestMeta{Host: "alpha", Kind: "vm", Group: "prod", RunID: "r2"}, "ok", []string{"/"}, nil, nil)
	if err != nil || retired != 1 {
		t.Fatalf("CompleteRunWithImages retired = %d (%v), want 1", retired, err)
	}
	var kept, current int
	if err := st.r.QueryRowContext(ctx, `SELECT COUNT(*), SUM(is_current) FROM findings WHERE scan_id=?`, r2.ScanID).Scan(&kept, &current); err != nil || kept != r2.Findings || current != 0 {
		t.Fatalf("retired target findings: %d kept, %d current (%v), want %d and 0", kept, current, err, r2.Findings)
	}
}

// An image can be missing from one run, for example because its container was
// stopped. When it is back, its findings are as old as before and do not alert
// again. After 30 days they are gone, and count as new.
func TestFindingsOfMissingTargetAreKept(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	st.SetNotificationsEnabled(true)
	rep := fixture(t, "alpine312.json")
	meta := IngestMeta{Host: "dock", Kind: "docker", Target: "web:1", Source: "agent"}
	scan := func(rep *grype.Report) *IngestResult {
		t.Helper()
		res, err := st.IngestReport(ctx, meta, rep)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	exec := func(q string) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	number := func(q string) (n int) {
		t.Helper()
		if err := st.r.QueryRowContext(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	stop := func() {
		t.Helper()
		if n, err := st.CompleteRun(ctx, meta, "ok", []string{}); err != nil || n != 1 {
			t.Fatalf("retired %d, %v; want 1", n, err)
		}
		if n := number(`SELECT COUNT(*) FROM current_findings`); n != 0 {
			t.Fatalf("%d findings of a missing image count", n)
		}
	}
	const old = `SELECT COUNT(*) FROM current_findings WHERE first_seen = '2026-01-01T00:00:00Z'`

	// The first scan lacks one match, so that one is new later.
	partial := *rep
	partial.Matches = rep.Matches[1:]
	first := scan(&partial)
	exec(`UPDATE findings SET first_seen='2026-01-01T00:00:00Z'`)
	exec(`DELETE FROM notify_pending`)

	stop()
	if n, err := st.PruneRetiredFindings(ctx, 30); err != nil || n != 0 {
		t.Fatalf("pruned %d findings, %v; want none yet", n, err)
	}
	back := scan(rep)
	added := back.Findings - first.Findings
	if added < 1 || back.New != added || len(back.NewFindings) != added {
		t.Errorf("back with %d new (%d to alert), want %d", back.New, len(back.NewFindings), added)
	}
	if n := number(old); n != first.Findings {
		t.Errorf("%d findings kept their age, want %d", n, first.Findings)
	}
	if n := number(`SELECT COUNT(*) FROM notify_pending`); n != added {
		t.Errorf("%d alerts queued, want %d", n, added)
	}

	stop()
	exec(`UPDATE targets SET retired_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','-31 days')`)
	live, err := st.IngestReport(ctx, IngestMeta{Host: "dock", Kind: "docker", Target: "db:1", Source: "agent"}, withImage(*rep, "sha256:other"))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := st.PruneRetiredFindings(ctx, 30); err != nil || n == 0 {
		t.Fatalf("pruned %d findings, %v", n, err)
	}
	if n := number(`SELECT COUNT(*) FROM findings`); n != live.Findings {
		t.Errorf("%d findings left, want the %d of the other image", n, live.Findings)
	}
	if again := scan(rep); len(again.NewFindings) != again.Findings {
		t.Errorf("%d of %d findings are new after 30 days, want all", len(again.NewFindings), again.Findings)
	}
}
