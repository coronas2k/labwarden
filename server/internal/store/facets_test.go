package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openFacetsTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestFindingsFacetsAndVulnParity(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now().UTC()
	recent := now.Add(-2 * 24 * time.Hour).Format(time.RFC3339)
	old := now.Add(-20 * 24 * time.Hour).Format(time.RFC3339)

	if _, err := st.w.ExecContext(ctx, `INSERT INTO hosts(id, name, grp, kind, os, first_seen, last_seen) VALUES
		(1, 'web-01', 'prod', 'vm', 'Debian 12', ?, ?),
		(2, 'db-01', 'infra', 'vm', 'Debian 12', ?, ?)`, recent, recent, recent, recent); err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `INSERT INTO targets(id, host_id, name, type, distro, first_seen, last_scanned, latest_scan_id) VALUES
		(10, 1, '/', 'directory', 'debian 12', ?, ?, 100),
		(20, 2, '/', 'directory', 'debian 12', ?, ?, 200)`, recent, recent, recent, recent); err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `INSERT INTO scans(id, target_id, host_id, run_id, source, scanned_at, received_at) VALUES
		(100, 10, 1, 'r1', 'agent', ?, ?),
		(200, 20, 2, 'r1', 'agent', ?, ?)`, recent, recent, recent, recent); err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `INSERT INTO vulns(id, severity, description, aliases, cvss_score, epss, epss_pct, kev, risk, first_seen, updated_at) VALUES
		('CVE-2026-0001', 'Critical', 'OpenSSL remote issue. More text.', '[]', 9.8, 0.9, 0.99, 1, 95, ?, ?),
		('GHSA-1111-2222', 'High', 'Lodash prototype pollution.', '["CVE-2026-0002"]', 7.5, 0.4, 0.85, 0, 50, ?, ?),
		('CVE-2026-0003', 'Medium', 'Ignored wont-fix flaw.', '[]', 5.0, 0.1, 0.30, 0, 15, ?, ?)`,
		recent, recent, old, old, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := st.w.ExecContext(ctx, `INSERT INTO findings(id, scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current) VALUES
		(1, 100, 'CVE-2026-0001', 'Critical', 5, 'libssl3', '3.0.11-1', 'deb', 'pkg:deb/debian/libssl3@3.0.11-1?upstream=openssl', '/var/lib/dpkg/status', 'fixed', '3.0.13-1', 95, 0.9, 1, 9.8, ?, 1),
		(2, 200, 'CVE-2026-0001', 'Critical', 5, 'libssl3', '3.0.11-1', 'deb', 'pkg:deb/debian/libssl3@3.0.11-1?upstream=openssl', '/var/lib/dpkg/status', 'fixed', '3.0.13-1', 95, 0.9, 1, 9.8, ?, 1),
		(3, 100, 'GHSA-1111-2222', 'High', 4, 'lodash', '4.17.20', 'npm', 'pkg:npm/lodash@4.17.20', '/app/package-lock.json', 'not-fixed', '', 50, 0.4, 0, 7.5, ?, 1),
		(4, 200, 'CVE-2026-0003', 'Medium', 3, 'curl', '7.88.1', 'deb', 'pkg:deb/debian/curl@7.88.1', '/var/lib/dpkg/status', 'wont-fix', '', 15, 0.1, 0, 5.0, ?, 1)`,
		recent, old, old, old); err != nil {
		t.Fatal(err)
	}
	st.bumpGen()

	// Ignore CVE-2026-0003 globally.
	if err := st.SetTriageRule(ctx, "CVE-2026-0003", TriageScope{Scope: "global"}, "ignored", "accepted", ""); err != nil {
		t.Fatal(err)
	}

	// Active facets: 2 active vulns (CVE-2026-0001 fixed+KEV+fresh, GHSA-1111-2222 not-fixed).
	fActive, err := st.FindingsFacets(ctx, "active")
	if err != nil {
		t.Fatal(err)
	}
	if fActive.TotalVulns != 3 {
		t.Fatalf("TotalVulns = %d, want 3", fActive.TotalVulns)
	}
	if fActive.Queues.Needs != 2 || fActive.Queues.KEV != 1 || fActive.Queues.Fresh7d != 1 || fActive.Queues.Fixable != 1 || fActive.Queues.NoFix != 1 {
		t.Fatalf("unexpected active queues: %+v", fActive.Queues)
	}
	if fActive.Severity["critical"] != 1 || fActive.Severity["high"] != 1 || fActive.Severity["medium"] != 0 {
		t.Fatalf("unexpected active severity facets: %+v", fActive.Severity)
	}
	if fActive.FixState["fixed"] != 1 || fActive.FixState["not-fixed"] != 1 || fActive.FixState["wont-fix"] != 0 {
		t.Fatalf("unexpected active fix_state facets: %+v", fActive.FixState)
	}

	// Ignored facets served from same cached snapshot: only CVE-2026-0003 (medium, wont-fix, infra).
	fIgnored, err := st.FindingsFacets(ctx, "ignored")
	if err != nil {
		t.Fatal(err)
	}
	if fIgnored.Severity["medium"] != 1 || fIgnored.FixState["wont-fix"] != 1 {
		t.Fatalf("unexpected ignored facets: %+v", fIgnored)
	}
	if len(fIgnored.Group) != 1 || fIgnored.Group[0].Name != "infra" || fIgnored.Group[0].Count != 1 {
		t.Fatalf("unexpected ignored group facets: %+v", fIgnored.Group)
	}

	// Lowercase severity filter + host_names + open count + sort aliases in ListVulns.
	vl, err := st.ListVulns(ctx, FindingFilter{Severity: []string{"critical"}, Status: "active"}, Page{Sort: "places", Order: "desc", Size: 20})
	if err != nil {
		t.Fatal(err)
	}
	if vl.Total != 1 || vl.Items[0].ID != "CVE-2026-0001" || vl.Items[0].Open != 2 || vl.Items[0].HostNames == "" {
		t.Fatalf("unexpected ListVulns(critical): %+v", vl.Items)
	}

	// Alias resolution in GetVuln.
	detail, err := st.GetVuln(ctx, "CVE-2026-0002")
	if err != nil {
		t.Fatalf("GetVuln by alias failed: %v", err)
	}
	if detail.ID != "GHSA-1111-2222" {
		t.Fatalf("GetVuln alias resolved to %q, want GHSA-1111-2222", detail.ID)
	}

	// PatchVulnInfo returns fix_ids for fixable vuln and stuck metadata for waiting vuln.
	piFixed, err := st.PatchVulnInfo(ctx, "CVE-2026-0001")
	if err != nil {
		t.Fatal(err)
	}
	if len(piFixed.FixIDs) != 1 || piFixed.FixIDs[0] != "os:deb:openssl" {
		t.Fatalf("PatchVulnInfo(CVE-2026-0001) = %+v, want [os:deb:openssl]", piFixed)
	}
	piStuck, err := st.PatchVulnInfo(ctx, "GHSA-1111-2222")
	if err != nil {
		t.Fatal(err)
	}
	if piStuck.StuckCount != 1 || len(piStuck.StuckPackages) != 1 || piStuck.StuckPackages[0] != "lodash" {
		t.Fatalf("PatchVulnInfo(GHSA-1111-2222) = %+v", piStuck)
	}

	// ListVulnHosts / ListVulnLocations populate LastSeen and accept seen/places/name/file sorts.
	vh, err := st.ListVulnHosts(ctx, FindingFilter{Status: "active"}, Page{Sort: "seen", Order: "desc", Size: 20})
	if err != nil || len(vh.Items) != 2 || vh.Items[0].LastSeen == "" {
		t.Fatalf("ListVulnHosts(seen) = %+v, %v", vh, err)
	}
	vloc, err := st.ListVulnLocations(ctx, FindingFilter{Status: "active"}, Page{Sort: "file", Order: "asc", Size: 20})
	if err != nil || len(vloc.Items) == 0 || vloc.Items[0].LastSeen == "" {
		t.Fatalf("ListVulnLocations(file) = %+v, %v", vloc, err)
	}

	// Triage rules carry description/aliases for Exceptions view.
	tr, err := st.ListTriageRules(ctx, TriageFilter{}, Page{Size: 10})
	if err != nil || len(tr.Items) != 1 || tr.Items[0].Description == "" {
		t.Fatalf("ListTriageRules description missing: %+v, %v", tr, err)
	}
}

func TestFindingSeveritySortPrioritizesKEVAndUsesIndex(t *testing.T) {
	ctx := context.Background()
	st := openFacetsTestStore(t)
	now := time.Now().UTC().Format(time.RFC3339)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id, name, grp, kind, os, first_seen, last_seen) VALUES (1, 'web-01', 'prod', 'vm', 'Debian 12', ?, ?)`, now, now)
	exec(`INSERT INTO targets(id, host_id, name, type, distro, first_seen, last_scanned, latest_scan_id) VALUES (10, 1, '/', 'directory', 'debian 12', ?, ?, 100)`, now, now)
	exec(`INSERT INTO scans(id, target_id, host_id, run_id, source, scanned_at, received_at) VALUES (100, 10, 1, 'r1', 'agent', ?, ?)`, now, now)
	exec(`INSERT INTO vulns(id, severity, description, aliases, cvss_score, epss, epss_pct, kev, risk, first_seen, updated_at) VALUES
		('CVE-2026-CRIT', 'Critical', 'Non-KEV critical.', '[]', 9.8, 0.9, 0.99, 0, 99, ?, ?),
		('CVE-2026-KEV',  'High',     'KEV high.',         '[]', 7.5, 0.4, 0.80, 1, 50, ?, ?)`, now, now, now, now)
	exec(`INSERT INTO findings(id, scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current) VALUES
		(1, 100, 'CVE-2026-CRIT', 'Critical', 5, 'pkg-a', '1.0', 'deb', '', '', 'fixed', '1.1', 99, 0.9, 0, 9.8, ?, 1),
		(2, 100, 'CVE-2026-KEV',  'High',     4, 'pkg-b', '1.0', 'deb', '', '', 'fixed', '1.1', 50, 0.4, 1, 7.5, ?, 1)`, now, now)
	st.bumpGen()

	// Fast path (unfiltered, no active triage).
	fast, err := st.ListFindings(ctx, FindingFilter{Status: "active"}, Page{Sort: "severity", Order: "desc", Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(fast.Items) != 2 || fast.Items[0].VulnID != "CVE-2026-KEV" || fast.Items[1].VulnID != "CVE-2026-CRIT" {
		t.Fatalf("fast path severity sort order = %+v, want KEV High before non-KEV Critical", fast.Items)
	}

	// Filtered path uses findingOrderBy and matches fast path ordering.
	filtered, err := st.ListFindings(ctx, FindingFilter{Status: "active", Group: "prod"}, Page{Sort: "severity", Order: "desc", Size: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.Items) != 2 || filtered.Items[0].VulnID != "CVE-2026-KEV" || filtered.Items[1].VulnID != "CVE-2026-CRIT" {
		t.Fatalf("filtered path severity sort order = %+v, want KEV High before non-KEV Critical", filtered.Items)
	}

	// Verify EXPLAIN QUERY PLAN on findingFastSelect uses findings_current_sort without a temp B-tree.
	rows, err := st.r.QueryContext(ctx, "EXPLAIN QUERY PLAN "+findingFastSelect+" LIMIT 25 OFFSET 0")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail)
		plan.WriteByte('\n')
	}
	planText := plan.String()
	if !strings.Contains(planText, "findings_current_sort") || strings.Contains(planText, "TEMP B-TREE") {
		t.Fatalf("unexpected query plan for findingFastSelect:\n%s", planText)
	}
}

func TestVulnDetailMetaAndVulnScopes(t *testing.T) {
	ctx := context.Background()
	st := openFacetsTestStore(t)
	now := time.Now().UTC().Format(time.RFC3339)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id, name, grp, kind, os, first_seen, last_seen) VALUES
		(1, 'web-01', 'prod', 'docker', 'Debian 12', ?, ?),
		(2, 'db-01',  'infra', 'vm',    'Debian 12', ?, ?)`, now, now, now, now)
	exec(`INSERT INTO targets(id, host_id, name, type, distro, first_seen, last_scanned, latest_scan_id) VALUES
		(10, 1, '/',          'directory', 'debian 12', ?, ?, 100),
		(11, 1, 'nginx:1.25', 'image',     'debian 12', ?, ?, 101),
		(20, 2, '/',          'directory', 'debian 12', ?, ?, 200)`, now, now, now, now, now, now)
	exec(`INSERT INTO scans(id, target_id, host_id, run_id, source, scanned_at, received_at) VALUES
		(100, 10, 1, 'r1', 'agent', ?, ?),
		(101, 11, 1, 'r1', 'agent', ?, ?),
		(200, 20, 2, 'r1', 'agent', ?, ?)`, now, now, now, now, now, now)
	exec(`INSERT INTO vulns(id, severity, description, aliases, cvss_score, epss, epss_pct, kev, risk, first_seen, updated_at) VALUES
		('CVE-2026-1001', 'High', 'First flaw.',  '[]', 7.5, 0.2, 0.5, 0, 50, ?, ?),
		('CVE-2026-1002', 'High', 'Second flaw.', '[]', 7.5, 0.2, 0.5, 0, 50, ?, ?)`, now, now, now, now)
	exec(`INSERT INTO findings(id, scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current) VALUES
		(1, 100, 'CVE-2026-1001', 'High', 4, 'openssl', '3.0', 'deb', '', '', 'not-fixed', '', 50, 0.2, 0, 7.5, ?, 1),
		(2, 101, 'CVE-2026-1001', 'High', 4, 'nginx',   '1.25', 'deb', '', '', 'not-fixed', '', 50, 0.2, 0, 7.5, ?, 1),
		(3, 200, 'CVE-2026-1002', 'High', 4, 'curl',    '7.88', 'deb', '', '', 'not-fixed', '', 50, 0.2, 0, 7.5, ?, 1)`, now, now, now)
	st.bumpGen()

	// Host-scoped acknowledged rule covers all current findings of CVE-2026-1001 without touching global status.
	if err := st.SetTriageRule(ctx, "CVE-2026-1001", TriageScope{Scope: "host", HostID: 1}, "acknowledged", "watching", ""); err != nil {
		t.Fatal(err)
	}
	meta, err := st.VulnDetailMeta(ctx, "CVE-2026-1001", "open")
	if err != nil {
		t.Fatal(err)
	}
	if meta.EffectiveStatus != "acknowledged" || meta.ActiveCount != 2 {
		t.Fatalf("VulnDetailMeta = %+v, want EffectiveStatus=acknowledged ActiveCount=2", meta)
	}
	if len(meta.Hosts) != 1 || meta.Hosts[0].ID != 1 || len(meta.Targets) != 1 || meta.Targets[0].Name != "nginx:1.25" {
		t.Fatalf("VulnDetailMeta scopes = hosts:%+v targets:%+v", meta.Hosts, meta.Targets)
	}

	// VulnScopes aggregates across multiple vulnerabilities and rejects >200 IDs.
	scopes, err := st.VulnScopes(ctx, []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1001"})
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes.Hosts) != 2 || len(scopes.Targets) != 1 || scopes.Targets[0].ID != 11 {
		t.Fatalf("VulnScopes = %+v, want 2 hosts and 1 non-root target", scopes)
	}
	tooMany := make([]string, maxScopeVulnIDs+1)
	for i := range tooMany {
		tooMany[i] = "CVE-2026-" + string(rune('A'+i/26)) + string(rune('A'+i%26)) + string(rune('0'+i%10))
	}
	if _, err := st.VulnScopes(ctx, tooMany); err == nil {
		t.Fatal("expected error for >200 vuln IDs")
	}
}

func TestScanDiffUnavailableForRetiredAndPruned(t *testing.T) {
	ctx := context.Background()
	st := openFacetsTestStore(t)
	t1 := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	t2 := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id, name, grp, kind, os, first_seen, last_seen) VALUES (1, 'web-01', 'prod', 'vm', 'Debian 12', ?, ?)`, t1, t2)
	exec(`INSERT INTO targets(id, host_id, name, type, distro, first_seen, last_scanned, latest_scan_id, retired_at) VALUES
		(10, 1, 'retired-app', 'image', 'debian 12', ?, ?, 102, ?),
		(20, 1, 'revived-app', 'image', 'debian 12', ?, ?, 202, NULL)`, t1, t2, t2, t1, t2)
	exec(`INSERT INTO scans(id, target_id, host_id, run_id, source, scanned_at, received_at, total) VALUES
		(101, 10, 1, 'r1', 'agent', ?, ?, 1),
		(102, 10, 1, 'r2', 'agent', ?, ?, 1),
		(201, 20, 1, 'r1', 'agent', ?, ?, 1),
		(202, 20, 1, 'r2', 'agent', ?, ?, 1)`, t1, t1, t2, t2, t1, t1, t2, t2)
	exec(`INSERT INTO vulns(id, severity, description, aliases, cvss_score, epss, epss_pct, kev, risk, first_seen, updated_at) VALUES
		('CVE-2026-5001', 'High', 'Test flaw.', '[]', 7.5, 0.2, 0.5, 0, 50, ?, ?)`, t1, t2)
	// Retired target has findings retained on latest scan, but target is retired.
	exec(`INSERT INTO findings(id, scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current) VALUES
		(1, 102, 'CVE-2026-5001', 'High', 4, 'openssl', '3.0', 'deb', '', '', 'fixed', '3.1', 50, 0.2, 0, 7.5, ?, 0),
		(2, 202, 'CVE-2026-5001', 'High', 4, 'openssl', '3.0', 'deb', '', '', 'fixed', '3.1', 50, 0.2, 0, 7.5, ?, 1)`, t2, t2)
	// Notice scan 201 has total=1 in scans, but 0 rows in findings (pruned while retired).

	dRetired, err := st.ScanDiff(ctx, 102)
	if err != nil {
		t.Fatal(err)
	}
	if dRetired.Available || dRetired.Reason == "" {
		t.Fatalf("ScanDiff on retired target = %+v, want Available=false with reason", dRetired)
	}

	dRevived, err := st.ScanDiff(ctx, 202)
	if err != nil {
		t.Fatal(err)
	}
	if dRevived.Available || dRevived.Reason == "" {
		t.Fatalf("ScanDiff on revived target with pruned previous scan = %+v, want Available=false with reason", dRevived)
	}
}

func TestSyncDataVersionAdvancesOnTimeTransitions(t *testing.T) {
	ctx := context.Background()
	st := openFacetsTestStore(t)
	now := time.Now().UTC()
	recent := now.Add(-10 * time.Minute).Format(time.RFC3339)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id, name, grp, kind, os, first_seen, last_seen, interval_sec) VALUES (1, 'web-01', 'prod', 'vm', 'Debian 12', ?, ?, 3600)`, recent, recent)
	exec(`INSERT INTO targets(id, host_id, name, type, distro, first_seen, last_scanned, latest_scan_id) VALUES (10, 1, '/', 'directory', 'debian 12', ?, ?, 100)`, recent, recent)
	exec(`INSERT INTO scans(id, target_id, host_id, run_id, source, scanned_at, received_at) VALUES (100, 10, 1, 'r1', 'agent', ?, ?)`, recent, recent)
	exec(`INSERT INTO vulns(id, severity, description, aliases, cvss_score, epss, epss_pct, kev, risk, first_seen, updated_at) VALUES ('CVE-2026-9001', 'High', 'Expiring triage test.', '[]', 7.5, 0.2, 0.5, 0, 50, ?, ?)`, recent, recent)
	exec(`INSERT INTO findings(id, scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current) VALUES (1, 100, 'CVE-2026-9001', 'High', 4, 'openssl', '3.0', 'deb', '', '', 'fixed', '3.1', 50, 0.2, 0, 7.5, ?, 1)`, recent)
	st.bumpGen()

	expAt := now.Add(30 * time.Minute).UTC().Truncate(time.Second)
	if err := st.SetTriageRule(ctx, "CVE-2026-9001", TriageScope{Scope: "global"}, "ignored", "temp", expAt.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	// Prime caches and verify deadline tracks the triage rule expiry.
	v1 := st.SyncDataVersion(ctx)
	if _, err := st.Summary(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Patch(ctx, 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FindingsFacets(ctx, "active"); err != nil {
		t.Fatal(err)
	}
	st.deadlineMu.Lock()
	gotDeadline := st.nextDeadline
	st.deadlineMu.Unlock()
	if !gotDeadline.Equal(expAt) {
		t.Fatalf("nextDeadline = %v, want triage expiry %v", gotDeadline, expAt)
	}
	if st.SummaryETag(ctx) == "" || st.PatchETag(ctx) == "" || st.FacetsETag(ctx) == "" {
		t.Fatal("expected non-empty ETags while caches are fresh")
	}

	// Simulate the triage rule expiring: update DB row into the past and mark deadline elapsed.
	exec(`UPDATE triage_rules SET expires_at = strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 second') WHERE vuln_id = 'CVE-2026-9001'`)
	st.deadlineMu.Lock()
	st.nextDeadline = time.Now().UTC().Add(-time.Second)
	st.deadlineMu.Unlock()

	v2 := st.SyncDataVersion(ctx)
	if v2 <= v1 {
		t.Fatalf("SyncDataVersion after expiry = %d, want > %d", v2, v1)
	}
	if st.SummaryETag(ctx) != "" || st.PatchETag(ctx) != "" || st.FacetsETag(ctx) != "" {
		t.Fatalf("expected cold ETags after time-based generation advance: summary=%q patch=%q facets=%q",
			st.SummaryETag(ctx), st.PatchETag(ctx), st.FacetsETag(ctx))
	}
	sum, err := st.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Findings.Total != 1 {
		t.Fatalf("Summary after triage expiry = %d findings, want 1", sum.Findings.Total)
	}

	// Now nextDeadline should track the host staleness transition (last_seen + 2.5*3600s + 1s).
	wantStale := now.Add(-10*time.Minute).UTC().Truncate(time.Second).Add(time.Duration(3600*2.5)*time.Second + time.Second)
	st.deadlineMu.Lock()
	gotStale := st.nextDeadline
	st.deadlineMu.Unlock()
	if !gotStale.Equal(wantStale) {
		t.Fatalf("nextDeadline after triage expiry = %v, want host staleness %v", gotStale, wantStale)
	}
}

func TestCachedSnapshotsReturnAtomicETags(t *testing.T) {
	ctx := context.Background()
	st := openFacetsTestStore(t)
	now := time.Now().UTC().Format(time.RFC3339)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id, name, grp, kind, os, first_seen, last_seen) VALUES (1, 'web-01', 'prod', 'vm', 'Debian 12', ?, ?)`, now, now)
	exec(`INSERT INTO targets(id, host_id, name, type, distro, first_seen, last_scanned, latest_scan_id) VALUES (10, 1, '/', 'directory', 'debian 12', ?, ?, 100)`, now, now)
	exec(`INSERT INTO scans(id, target_id, host_id, run_id, source, scanned_at, received_at) VALUES (100, 10, 1, 'r1', 'agent', ?, ?)`, now, now)
	exec(`INSERT INTO vulns(id, severity, description, aliases, cvss_score, epss, epss_pct, kev, risk, first_seen, updated_at) VALUES ('CVE-2026-7777', 'High', 'Test flaw.', '[]', 7.5, 0.2, 0.5, 0, 50, ?, ?)`, now, now)
	exec(`INSERT INTO findings(id, scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current) VALUES (1, 100, 'CVE-2026-7777', 'High', 4, 'openssl', '3.0', 'deb', '', '', 'fixed', '3.1', 50, 0.2, 0, 7.5, ?, 1)`, now)
	st.bumpGen()

	// Capture old values and their atomic ETags before a store write.
	sum1, sumTag1, err := st.SummaryWithETag(ctx)
	if err != nil || sumTag1 == "" || sum1.Findings.Total != 1 {
		t.Fatalf("SummaryWithETag #1 = %+v, %q, %v", sum1, sumTag1, err)
	}
	patch1, patchTag1, err := st.PatchWithETag(ctx, 0, "")
	if err != nil || patchTag1 == "" || patch1.Summary.Active != 1 {
		t.Fatalf("PatchWithETag #1 = %+v, %q, %v", patch1, patchTag1, err)
	}
	advs1, advTag1, err := st.PatchAdvisoriesWithETag(ctx, patch1.Fixes[0].ID, false, "")
	if err != nil || advTag1 != patchTag1 || len(advs1.Advisories) != 1 {
		t.Fatalf("PatchAdvisoriesWithETag #1 = %+v, %q (want %q), %v", advs1, advTag1, patchTag1, err)
	}
	facets1, facetsTag1, err := st.FindingsFacetsWithETag(ctx, "active")
	if err != nil || facetsTag1 == "" || facets1.Queues.Needs != 1 {
		t.Fatalf("FindingsFacetsWithETag #1 = %+v, %q, %v", facets1, facetsTag1, err)
	}

	// Store write + rebuild produces new values paired with new ETags; old tags stay bound to old values.
	if err := st.SetTriageRule(ctx, "CVE-2026-7777", TriageScope{Scope: "global"}, "ignored", "accepted", ""); err != nil {
		t.Fatal(err)
	}
	sum2, sumTag2, err := st.SummaryWithETag(ctx)
	if err != nil || sum2.Findings.Total != 0 || sumTag2 == "" || sumTag2 == sumTag1 {
		t.Fatalf("SummaryWithETag #2 = %+v, %q (old %q), %v", sum2, sumTag2, sumTag1, err)
	}
	patch2, patchTag2, err := st.PatchWithETag(ctx, 0, "")
	if err != nil || patch2.Summary.Active != 0 || patchTag2 == "" || patchTag2 == patchTag1 {
		t.Fatalf("PatchWithETag #2 = %+v, %q (old %q), %v", patch2, patchTag2, patchTag1, err)
	}
	facets2, facetsTag2, err := st.FindingsFacetsWithETag(ctx, "active")
	if err != nil || facets2.Queues.Needs != 0 || facetsTag2 == "" || facetsTag2 == facetsTag1 {
		t.Fatalf("FindingsFacetsWithETag #2 = %+v, %q (old %q), %v", facets2, facetsTag2, facetsTag1, err)
	}
}
