package store

import (
	"testing"
	"time"
)

// A read that fails part-way ends the row loop like a normal end does; only
// rows.Err tells them apart. Unchecked, the Patch snapshot was built from the
// rows read so far, cached and served as complete. Each case replaces a table
// with a view that fails on its second row.
func TestPatchSnapshotReportsInterruptedReads(t *testing.T) {
	const fail = "abs(-9223372036854775807 - 1)" // SQLite: integer overflow
	ts := time.Now().UTC().Format(time.RFC3339)
	for _, tc := range []struct{ table, columns string }{
		{"findings", `id, scan_id, vuln_id, severity, pkg_name, pkg_version, pkg_type, purl, location, fix_state,
			fix_versions, CASE WHEN id = 2 THEN ` + fail + ` ELSE risk END AS risk, epss, kev, cvss_score, first_seen, is_current`},
		{"vulns", `id, severity, description, aliases, cvss_score, epss, epss_pct, risk,
			CASE WHEN id = 'CVE-2' THEN ` + fail + ` ELSE kev END AS kev`},
		{"triage_rules", `vuln_id, scope, host_id, target_id, grp, expires_at,
			CASE WHEN vuln_id = 'CVE-2' THEN ` + fail + ` ELSE status END AS status`},
		{"targets", `id, host_id, name, latest_scan_id, retired_at,
			CASE WHEN id = 2 THEN ` + fail + ` ELSE distro END AS distro`},
	} {
		t.Run(tc.table, func(t *testing.T) {
			ctx, st := t.Context(), openTest(t)
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			exec(`INSERT INTO hosts(id,name,kind,grp,first_seen,last_seen) VALUES (1,'web-01','vm','prod',?,?)`, ts, ts)
			for _, row := range []struct {
				id   int
				vuln string
			}{{1, "CVE-1"}, {2, "CVE-2"}} {
				exec(`INSERT INTO targets(id,host_id,name,type,distro,first_seen,last_scanned,latest_scan_id)
					VALUES (?,1,?,'directory','debian 12',?,?,?)`, row.id, row.id, ts, ts, row.id)
				exec(`INSERT INTO scans(id,host_id,target_id,run_id,source,scanned_at,received_at)
					VALUES (?,1,?,'r','agent',?,?)`, row.id, row.id, ts, ts)
				exec(`INSERT INTO vulns(id,severity,first_seen,updated_at) VALUES (?,'High',?,?)`, row.vuln, ts, ts)
				exec(`INSERT INTO findings(id,scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,fix_state,first_seen,is_current)
					VALUES (?,?,?,'High',4,'openssl','1.0','deb','unknown',?,1)`, row.id, row.id, row.vuln, ts)
				exec(`INSERT INTO triage_rules(vuln_id,scope,status,created_at,updated_at)
					VALUES (?,'global','acknowledged',?,?)`, row.vuln, ts, ts)
			}
			if _, err := st.computePatchSnapshot(ctx); err != nil {
				t.Fatalf("intact: %v", err)
			}

			exec(`ALTER TABLE ` + tc.table + ` RENAME TO ` + tc.table + `_data`)
			exec(`CREATE VIEW ` + tc.table + ` AS SELECT ` + tc.columns + ` FROM ` + tc.table + `_data`)
			snap, err := st.computePatchSnapshot(ctx)
			if err == nil {
				t.Fatalf("interrupted %s read was reported as complete: %+v", tc.table, snap.summary)
			}
		})
	}
}
