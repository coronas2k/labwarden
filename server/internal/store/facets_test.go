package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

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
