package store

import (
	"testing"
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
