package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestMigrationV19DropsDownloadedPackages(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "v18.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)`)
	for i := range 18 {
		exec(migrations[i])
		exec(`INSERT INTO schema_migrations(version) VALUES (?)`, i+1)
	}
	const ts = "2026-04-01T00:00:00Z"
	exec(`INSERT INTO hosts(id, name, kind, first_seen, last_seen) VALUES (1, 'web1', 'linux', ?, ?)`, ts, ts)
	exec(`INSERT INTO vulns(id, severity, first_seen, updated_at) VALUES ('CVE-1', 'Critical', ?, ?), ('CVE-2', 'High', ?, ?)`, ts, ts, ts, ts)
	// Scan 100 mixes both, 101 has only a downloaded file, 102 is untouched.
	for id, name := range map[int]string{100: "/", 101: "/srv", 102: "/opt"} {
		exec(`INSERT INTO targets(id, host_id, name, type, latest_scan_id, first_seen, last_scanned) VALUES (?, 1, ?, 'directory', ?, ?, ?)`, id, name, id, ts, ts)
		exec(`INSERT INTO scans(id, target_id, host_id, scanned_at, received_at, critical, high, total, fixable,
			dedup_critical, dedup_high, dedup_total, dedup_fixable, dedup_vulns) VALUES (?, ?, 1, ?, ?, 7, 7, 14, 14, 7, 7, 14, 14, 7)`, id, id, ts, ts)
	}
	exec(`INSERT INTO findings(scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, location, fix_state, first_seen, is_current) VALUES
		(100, 'CVE-1', 'Critical', 5, 'tar', '2', 'deb', '/var/lib/dpkg/status', 'fixed', ?1, 1),
		(100, 'CVE-1', 'Critical', 5, 'tar', '1', 'deb', '/var/cache/apt/archives/tar_1_amd64.deb', 'fixed', ?1, 1),
		(100, 'CVE-2', 'High', 4, 'tar', '1', 'deb', '/var/cache/apt/archives/tar_1_amd64.deb', 'fixed', ?1, 1),
		(101, 'CVE-2', 'High', 4, 'zlib', '1', 'rpm', '/srv/zlib-1.rpm', 'fixed', ?1, 1),
		(102, 'CVE-2', 'High', 4, 'odd', '1', 'npm', '/opt/odd.deb', 'fixed', ?1, 1)`, ts)
	exec(`INSERT INTO sbom_package_sets(sha256) VALUES ('s')`)
	exec(`INSERT INTO sbom_packages(sha256, seq, name, version, type, purl, location) VALUES
		('s', 0, 'tar', '2', 'deb', '', '/var/lib/dpkg/status'),
		('s', 1, 'tar', '1', 'deb', '', '/var/cache/apt/archives/tar_1_amd64.deb')`)
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	type counts struct{ findings, critical, high, total, fixable, dCritical, dHigh, dTotal, dFixable, dVulns int }
	for id, want := range map[int]counts{
		100: {1, 1, 0, 1, 1, 1, 0, 1, 1, 1},
		101: {},
		102: {1, 7, 7, 14, 14, 7, 7, 14, 14, 7},
	} {
		var got counts
		if err := s.r.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM findings WHERE scan_id = scans.id),
			critical, high, total, fixable, dedup_critical, dedup_high, dedup_total, dedup_fixable, dedup_vulns
			FROM scans WHERE id = ?`, id).Scan(&got.findings, &got.critical, &got.high, &got.total, &got.fixable,
			&got.dCritical, &got.dHigh, &got.dTotal, &got.dFixable, &got.dVulns); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("scan %d = %+v, want %+v", id, got, want)
		}
	}
	var n int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sbom_packages`).Scan(&n); err != nil || n != 1 {
		t.Errorf("packages left = %d, %v; want 1", n, err)
	}
}
