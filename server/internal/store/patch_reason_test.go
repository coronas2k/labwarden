package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
)

// A fix inside an image waits for a newer one only when a finished check says
// there is none. Everything short of that is "unchecked".
func TestClassifyImageStatus(t *testing.T) {
	fixed := &patchRawFinding{targetID: 1, hostKind: "vm", pkgName: "openssl", pkgType: "deb", fixState: "fixed", fixVersions: "3.1"}
	for _, tc := range []struct {
		statuses []string
		want     string
	}{
		{[]string{"current"}, "image"},
		{[]string{"unchecked"}, "unchecked"},
		{[]string{"error"}, "unchecked"},
		{[]string{"not_found"}, "unchecked"},
		{[]string{"pinned"}, "unchecked"},
		{[]string{"pinned", "current"}, "image"},
		{[]string{"unchecked", "outdated"}, ""},
		{[]string{"local"}, ""},
	} {
		c := &patchContext{imagesByTarget: map[int64][]*patchImageMeta{}}
		for _, st := range tc.statuses {
			c.imagesByTarget[1] = append(c.imagesByTarget[1], &patchImageMeta{status: st})
		}
		if _, got := c.classify(fixed); got != tc.want {
			t.Errorf("%v: reason %q, want %q", tc.statuses, got, tc.want)
		}
	}
	central := *fixed
	central.hostKind = "central"
	if _, got := (&patchContext{}).classify(&central); got != "image" {
		t.Errorf("central scan: reason %q, want image", got)
	}
}

func TestClassifyInexactReference(t *testing.T) {
	f := &patchRawFinding{pkgName: "actions/download-artifact", pkgVersion: "v4", pkgType: "github-action", fixState: "fixed", fixVersions: "4.1.3"}
	c := &patchContext{}
	if refs, got := c.classify(f); got != "inexact" || refs != nil {
		t.Errorf("v4 with fix 4.1.3: %v, %q; want inexact", refs, got)
	}
	f.fixVersions = "5.0.0"
	if refs, got := c.classify(f); got != "" || len(refs) != 1 {
		t.Errorf("v4 with fix 5.0.0: %v, %q; want an upgrade", refs, got)
	}
}

// Files an OS package installed are fixed by that package's update, not by
// upstream's release.
func TestPatchOwnedFiles(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	ts := time.Now().UTC().Format(time.RFC3339)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	ended := true
	if err := s.UpsertEOLCycles(ctx, []eol.Cycle{{Product: "debian", Cycle: "10", IsEOL: &ended, EOLFrom: "2024-06-30", FetchedAt: ts}}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO hosts(id,name,kind,grp,first_seen,last_seen) VALUES (1,'web-01','vm','',?1,?1),(2,'old-01','vm','',?1,?1)`, ts)
	exec(`INSERT INTO targets(id,host_id,name,type,distro,first_seen,last_scanned,latest_scan_id) VALUES
		(1,1,'/','directory','debian 12',?1,?1,1),(2,2,'/','directory','debian 10',?1,?1,2)`, ts)
	exec(`INSERT INTO scans(id,host_id,target_id,run_id,source,scanned_at,received_at) VALUES (1,1,1,'r','agent',?1,?1),(2,2,2,'r','agent',?1,?1)`, ts)
	exec(`INSERT INTO target_sboms(target_id,sha256,size_bytes,meta,received_at,pkgs_sha,pkgs_status,pkgs_error) VALUES
		(1,'s',1,'{}',?1,'','pending',''),(2,'s',1,'{}',?1,'','pending','')`, ts)
	exec(`INSERT INTO vulns(id,severity,first_seen,updated_at) VALUES ('CVE-1','High',?1,?1),('CVE-2','High',?1,?1)`, ts)
	exec(`INSERT INTO findings(scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,location,fix_state,fix_versions,first_seen,is_current) VALUES
		(1,'CVE-1','High',4,'stdlib','go1.19','go-module','/usr/bin/skopeo','fixed','1.22.1',?1,1),
		(1,'CVE-1','High',4,'stdlib','go1.19','go-module','/usr/local/bin/tool','fixed','1.22.1',?1,1),
		(1,'CVE-2','High',4,'wheel','0.38','python','/usr/lib/python3/wheel','not-fixed','',?1,1),
		(2,'CVE-1','High',4,'stdlib','go1.19','go-module','/usr/bin/skopeo','fixed','1.22.1',?1,1)`, ts)
	s.bumpGen()
	if p, err := s.Patch(ctx, 0, ""); err != nil || p.Summary.Fixable != 3 {
		t.Fatalf("before indexing: %+v, %v; want 3 fixable", p, err)
	}

	pkgs := []PackageEntry{
		{Name: "skopeo", Version: "1.9-1", Type: "deb", Location: "/var/lib/dpkg/status"},
		{Name: "stdlib", Version: "go1.19", Type: "go-module", Location: "/usr/bin/skopeo", Owner: "skopeo", OwnerVersion: "1.9-1"},
		{Name: "stdlib", Version: "go1.19", Type: "go-module", Location: "/usr/local/bin/tool"},
		{Name: "wheel", Version: "0.38", Type: "python", Location: "/usr/lib/python3/wheel", Owner: "python3-setuptools", OwnerVersion: "66"},
	}
	// Indexing alone must refresh the cached page.
	if ok, err := s.ReplaceTargetPackages(ctx, 1, "s", pkgs); err != nil || !ok {
		t.Fatalf("index: %v, %v", ok, err)
	}
	p, err := s.Patch(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Fixes) != 1 || p.Fixes[0].ID != "binary:/usr/local/bin/tool" || p.Summary.Fixable != 1 || p.Summary.Waiting != 3 {
		t.Fatalf("fixes = %+v, summary %+v; want only the tool nobody owns", p.Fixes, p.Summary)
	}
	got := map[string]PatchBlock{}
	for _, b := range p.Blocks {
		got[b.ID] = b
	}
	if b := got["owned:skopeo"]; b.Reason != "owned" || b.Name != "skopeo" || b.Detail != "1.9-1" || b.Count != 1 {
		t.Errorf("owned block = %+v", b)
	}
	if got["waiting:wheel"].Count != 1 || got["eol:2"].Count != 1 || len(got) != 3 {
		t.Errorf("blocks = %+v", got)
	}
	info, err := s.PatchVulnInfo(ctx, "CVE-1")
	if err != nil || info.StuckCount != 2 || len(info.FixIDs) != 1 {
		t.Errorf("details = %+v, %v; want them to agree with the Patch page", info, err)
	}

	// A new SBOM without owners must refresh the page too, read or cached.
	unowned := []PackageEntry{{Name: "stdlib", Version: "go1.19", Type: "go-module", Location: "/usr/bin/skopeo"}}
	exec(`UPDATE target_sboms SET sha256='s2'`)
	if ok, err := s.ReplaceTargetPackages(ctx, 1, "s2", unowned); err != nil || !ok {
		t.Fatalf("index s2: %v, %v", ok, err)
	}
	if p, err := s.Patch(ctx, 0, ""); err != nil || p.Summary.Fixable != 3 {
		t.Errorf("after s2: %+v, %v; want 3 fixable", p.Summary, err)
	}
	exec(`INSERT INTO sbom_package_sets(sha256) VALUES ('s')`)
	exec(`INSERT INTO sbom_packages(sha256,seq,name,version,type,location,owner) VALUES ('s',1,'stdlib','go1.19','go-module','/usr/bin/skopeo','skopeo')`)
	exec(`UPDATE target_sboms SET pkgs_sha='s' WHERE target_id=1`)
	s.bumpGen()
	if p, err := s.Patch(ctx, 0, ""); err != nil || p.Summary.Fixable != 2 {
		t.Errorf("owned again: %+v, %v; want 2 fixable", p.Summary, err)
	}
	if ok, err := s.MarkTargetPackagesIndexedIfCached(ctx, 1, "s2"); err != nil || !ok {
		t.Fatalf("cached s2: %v, %v", ok, err)
	}
	if p, err := s.Patch(ctx, 0, ""); err != nil || p.Summary.Fixable != 3 {
		t.Errorf("after cached s2: %+v, %v; want 3 fixable", p.Summary, err)
	}
}

func TestMigrationV20ReindexesPackages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v19.db")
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
	for i := range 19 {
		exec(migrations[i])
		exec(`INSERT INTO schema_migrations(version) VALUES (?)`, i+1)
	}
	const ts = "2026-04-01T00:00:00Z"
	exec(`INSERT INTO hosts(id, name, kind, first_seen, last_seen) VALUES (1, 'web1', 'linux', ?1, ?1)`, ts)
	exec(`INSERT INTO targets(id, host_id, name, type, first_seen, last_scanned) VALUES (1, 1, '/', 'directory', ?1, ?1)`, ts)
	exec(`INSERT INTO target_sboms(target_id,sha256,size_bytes,meta,received_at,pkgs_sha,pkgs_status,pkgs_error) VALUES (1,'s',1,'{}',?1,'s','indexed','')`, ts)
	exec(`INSERT INTO sbom_package_sets(sha256) VALUES ('s')`)
	exec(`INSERT INTO sbom_packages(sha256, seq, name) VALUES ('s', 1, 'tar')`)
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := t.Context()
	check := func(wantPending int, wantOwner string) {
		t.Helper()
		pending, err := s.PendingPackageTargets(ctx, 25)
		if err != nil || len(pending) != wantPending {
			t.Fatalf("pending = %+v, %v; want %d", pending, err, wantPending)
		}
		var owner string
		if err := s.r.QueryRowContext(ctx, `SELECT owner FROM sbom_packages WHERE sha256 = 's'`).Scan(&owner); err != nil || owner != wantOwner {
			t.Fatalf("owner = %q, %v; want %q on the one package", owner, err, wantOwner)
		}
	}
	// The old inventory stays until its SBOM is read again.
	check(1, "")
	if cached, err := s.MarkTargetPackagesIndexedIfCached(ctx, 1, "s"); err != nil || cached {
		t.Fatalf("cached = %v, %v; want the SBOM read again", cached, err)
	}
	pkgs := []PackageEntry{{Name: "stdlib", Type: "go-module", Owner: "skopeo"}}
	if ok, err := s.ReplaceTargetPackages(ctx, 1, "s", pkgs); err != nil || !ok {
		t.Fatalf("replace: %v, %v", ok, err)
	}
	check(0, "skopeo")

	// An SBOM that cannot be read is not tried forever, and keeps its inventory.
	if _, err := s.w.ExecContext(ctx, `UPDATE sbom_package_sets SET stale = 1`); err != nil {
		t.Fatal(err)
	}
	check(1, "skopeo")
	if err := s.MarkTargetPackagesFailed(ctx, 1, "s", "cannot open stored SBOM"); err != nil {
		t.Fatal(err)
	}
	check(0, "skopeo")

	// Nor is a new SBOM that fails while the stale set of the old one is in use.
	if _, err := s.w.ExecContext(ctx, `UPDATE sbom_package_sets SET stale = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE target_sboms SET sha256 = 'new'`); err != nil {
		t.Fatal(err)
	}
	check(1, "skopeo")
	if err := s.MarkTargetPackagesFailed(ctx, 1, "new", "cannot open stored SBOM"); err != nil {
		t.Fatal(err)
	}
	check(0, "skopeo")
}

func TestUncheckedStatus(t *testing.T) {
	pinned, failed := &patchImageMeta{status: "pinned"}, &patchImageMeta{status: "error"}
	if got := uncheckedStatus([]*patchImageMeta{pinned, pinned}); got != "pinned" {
		t.Errorf("same status = %q, want pinned", got)
	}
	if got := uncheckedStatus([]*patchImageMeta{pinned, failed}); got != "" {
		t.Errorf("mixed statuses = %q, want none", got)
	}
}

// Moving v4 to 5.0.0 also clears a finding fixed in 4.1.3, so both belong to
// that upgrade as long as it is offered for the same copy.
func TestPatchInexactWithUpgrade(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	const ts = "2026-04-01T00:00:00Z"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO hosts(id,name,kind,grp,first_seen,last_seen) VALUES (1,'web-01','vm','',?1,?1)`, ts)
	exec(`INSERT INTO targets(id,host_id,name,type,first_seen,last_scanned,latest_scan_id) VALUES (1,1,'/','directory',?1,?1,1)`, ts)
	exec(`INSERT INTO scans(id,host_id,target_id,run_id,source,scanned_at,received_at) VALUES (1,1,1,'r','agent',?1,?1)`, ts)
	exec(`INSERT INTO vulns(id,severity,first_seen,updated_at) VALUES ('CVE-1','High',?1,?1),('CVE-2','High',?1,?1)`, ts)
	exec(`INSERT INTO findings(scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,location,fix_state,fix_versions,first_seen,is_current) VALUES
		(1,'CVE-1','High',4,'acme/get','v4','github-action','/a.yml','fixed','4.1.3',?1,1),
		(1,'CVE-2','High',4,'acme/get','v4','github-action','/a.yml','fixed','5.0.0',?1,1),
		(1,'CVE-1','High',4,'acme/get','v4','github-action','/b.yml','fixed','4.1.3',?1,1)`, ts)
	s.bumpGen()
	p, err := s.Patch(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Fixes) != 1 || p.Fixes[0].Count != 2 || p.Fixes[0].StayCount != 0 {
		t.Errorf("fixes = %+v; want one upgrade that clears both findings of /a.yml", p.Fixes)
	}
	if len(p.Blocks) != 1 || p.Blocks[0].Reason != "inexact" || p.Blocks[0].Count != 1 {
		t.Errorf("blocks = %+v; want only /b.yml", p.Blocks)
	}
	info, err := s.PatchVulnInfo(ctx, "CVE-1")
	if err != nil || len(info.FixIDs) != 1 || len(info.StayFixIDs) != 0 || info.StuckCount != 1 {
		t.Errorf("details = %+v, %v; want the upgrade and one finding without", info, err)
	}

	// Without the finding that needs 5.0.0 there is no upgrade to join.
	exec(`UPDATE findings SET is_current=0 WHERE vuln_id='CVE-2'`)
	s.bumpGen()
	if p, err := s.Patch(ctx, 0, ""); err != nil || len(p.Fixes) != 0 || p.Summary.Waiting != 2 {
		t.Errorf("after: %+v, %v; want both inexact", p, err)
	}
}
