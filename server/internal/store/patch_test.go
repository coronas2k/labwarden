package store

import (
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/registry"
)

func TestPatchModelGroupingStayKEVAndAdvisories(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	ts := time.Now().UTC().Format(time.RFC3339)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	// Seed EOL data so target 3 (Debian 10) classifies OS unfixed findings as eol.
	isEOL := true
	if err := st.UpsertEOLCycles(ctx, []eol.Cycle{{
		Product: "debian", Cycle: "10", IsEOL: &isEOL, EOLFrom: "2024-06-30", FetchedAt: ts,
	}}); err != nil {
		t.Fatal(err)
	}

	exec(`INSERT INTO hosts(id,name,kind,grp,first_seen,last_seen) VALUES
		(1,'web-01','vm','prod',?,?),
		(2,'legacy-01','vm','legacy',?,?)`, ts, ts, ts, ts)
	exec(`INSERT INTO targets(id,host_id,name,type,distro,first_seen,last_scanned,latest_scan_id) VALUES
		(10,1,'/','directory','debian 12',?,?,100),
		(20,1,'nginx:1.25','image','debian 12',?,?,200),
		(30,2,'/','directory','debian 10',?,?,300)`, ts, ts, ts, ts, ts, ts)
	exec(`INSERT INTO scans(id,host_id,target_id,run_id,source,scanned_at,received_at) VALUES
		(100,1,10,'r1','agent',?,?),
		(200,1,20,'r1','agent',?,?),
		(300,2,30,'r1','agent',?,?)`, ts, ts, ts, ts, ts, ts)

	// Two tags sharing scanned target 20 (outdated nginx:1.25 and local custom:dev).
	if err := st.ReplaceHostImages(ctx, "web-01", []ContainerImage{
		{Container: "proxy", Ref: "nginx:1.25", Repository: "nginx", Registry: "docker.io", Tag: "1.25", RepoDigest: "sha256:old", ImageID: "sha256:img1"},
		{Container: "dev", Ref: "custom:dev", Repository: "custom", Registry: "", Tag: "dev", RepoDigest: "", ImageID: "sha256:img1"},
	}); err != nil {
		t.Fatal(err)
	}
	// Link both container_images rows to target 20 and mark nginx:1.25 outdated upstream.
	exec(`UPDATE container_images SET target_id = 20 WHERE host_id = 1`)
	if err := st.SaveImageCheck(ctx, "nginx", "1.25", registry.Result{
		Outcome: registry.OK, Digest: "sha256:new", Newest: "1.27.3", NewestInMajor: "1.25.5", Listed: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Seed vulns.
	for _, v := range []struct {
		id, sev, desc, aliases string
		kev                    int
		epss                   float64
	}{
		{"CVE-2026-0001", "Critical", "Issue summary: Remote code execution in OpenSSL. More details.", `["GHSA-1111"]`, 1, 0.9},
		{"GHSA-2222", "High", "Multi-branch python flaw.", `["CVE-2026-0002"]`, 0, 0.5},
		{"CVE-2026-0003", "High", "Second python flaw on newer major.", `[]`, 0, 0.4},
		{"CVE-2026-0004", "Critical", "Container nginx flaw.", `[]`, 1, 0.8},
		{"CVE-2026-0005", "Medium", "Unfixed nginx flaw.", `[]`, 0, 0.1},
		{"CVE-2026-0006", "High", "EOL Debian 10 flaw.", `[]`, 0, 0.3},
		{"CVE-2026-0007", "Low", "Go stdlib binary flaw.", `[]`, 0, 0.05},
	} {
		exec(`INSERT INTO vulns(id,severity,description,aliases,kev,epss,cvss_score,risk,first_seen,updated_at)
			VALUES (?,?,?,?,?,?,7.5,50,?,?)`, v.id, v.sev, v.desc, v.aliases, v.kev, v.epss, ts, ts)
	}

	// Seed current findings:
	// 1. OS deb grouped by purl upstream=openssl
	exec(`INSERT INTO findings(scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,purl,location,fix_state,fix_versions,risk,epss,kev,cvss_score,first_seen,is_current) VALUES
		(100,'CVE-2026-0001','Critical',5,'libssl3','3.0.11-1~deb12u2','deb','pkg:deb/debian/libssl3@3.0.11?upstream=openssl%403.0.11','','fixed','3.0.15-1~deb12u1',90,0.9,1,9.8,?,1),
		(100,'GHSA-2222','High',4,'django','2.2.10','python','','/srv/app/venv','fixed','2.2.28, 3.2.25, 4.2.11',60,0.5,0,7.5,?,1),
		(100,'CVE-2026-0003','High',4,'django','2.2.10','python','','/srv/app/venv','fixed','4.2.17, 5.1.5',55,0.4,0,7.5,?,1),
		(100,'CVE-2026-0007','Low',2,'stdlib','go1.21.0','go-module','','/usr/local/bin/caddy','fixed','1.22.1',20,0.05,0,3.5,?,1),
		(200,'CVE-2026-0004','Critical',5,'nginx','1.25.0','deb','','','fixed','1.25.5',85,0.8,1,9.1,?,1),
		(200,'CVE-2026-0005','Medium',3,'nginx','1.25.0','deb','','','not-fixed','',30,0.1,0,5.0,?,1),
		(300,'CVE-2026-0006','High',4,'libc6','2.28-10','deb','','','not-fixed','',40,0.3,0,7.0,?,1)`,
		ts, ts, ts, ts, ts, ts, ts)
	st.bumpGen()

	p, err := st.Patch(ctx, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Summary.Active != 7 || p.Summary.Fixable != 5 || p.Summary.Waiting != 2 || p.Summary.KEV != 2 {
		t.Fatalf("unexpected summary: %+v", p.Summary)
	}
	if p.KEVTotals["CVE-2026-0001"] != 1 || p.KEVTotals["CVE-2026-0004"] != 1 {
		t.Fatalf("unexpected KEVTotals: %+v", p.KEVTotals)
	}

	// Expect 5 fixes: os:deb:openssl, app:python:django (with stay!), binary:/usr/local/bin/caddy,
	// image:nginx|1.25||sha256:old, and image:custom|dev||sha256:img1 (kind=rebuild).
	fixByID := map[string]PatchFix{}
	for _, fx := range p.Fixes {
		fixByID[fx.ID] = fx
	}
	osFix, ok := fixByID["os:deb:openssl"]
	if !ok || osFix.Name != "openssl" || osFix.KEV != 1 || osFix.KEVClears["CVE-2026-0001"] != 1 {
		t.Fatalf("osFix mismatch: %+v", osFix)
	}
	pyFix, ok := fixByID["app:python:django"]
	if !ok || pyFix.To != "4.2.17" || pyFix.Stay != "2.2.28" || pyFix.Count != 2 || pyFix.StayCount != 1 {
		t.Fatalf("pyFix stay mismatch: %+v", pyFix)
	}
	binFix, ok := fixByID["binary:/usr/local/bin/caddy"]
	if !ok || binFix.Name != "caddy" || binFix.From != "1 Go modules" || binFix.To != "A newer build" || !binFix.Unconfirmed {
		t.Fatalf("binFix mismatch: %+v", binFix)
	}
	nginxKey := "nginx|1.25||sha256:old"
	imgFix, ok := fixByID["image:"+nginxKey]
	if !ok || imgFix.Kind != "image" || !imgFix.Unconfirmed || imgFix.To != "1.25.5" {
		t.Fatalf("imgFix mismatch: %+v", imgFix)
	}
	rebFix, ok := fixByID["image:custom|dev||sha256:img1"]
	if !ok || rebFix.Kind != "rebuild" || rebFix.To != "Rebuild" {
		t.Fatalf("rebFix mismatch: %+v", rebFix)
	}

	// Expect 2 blocks: eol:30 (Debian 10) and waiting:nginx.
	blockByID := map[string]PatchBlock{}
	for _, bl := range p.Blocks {
		blockByID[bl.ID] = bl
	}
	eolBl, ok := blockByID["eol:30"]
	if !ok || eolBl.Reason != "eol" || eolBl.Name != "legacy-01" || eolBl.Detail != "Debian 10" {
		t.Fatalf("eol block mismatch: %+v", eolBl)
	}
	waitBl, ok := blockByID["waiting:nginx"]
	if !ok || waitBl.Reason != "waiting" || waitBl.Count != 1 {
		t.Fatalf("waiting block mismatch: %+v", waitBl)
	}

	// Search ?q= matches CVE aliases (CVE-2026-0002 is an alias of GHSA-2222).
	pq, err := st.Patch(ctx, 0, "CVE-2026-0002")
	if err != nil || len(pq.Fixes) != 1 || pq.Fixes[0].ID != "app:python:django" {
		t.Fatalf("Patch search by CVE alias = %+v (%v)", pq, err)
	}

	// Host-scoped Patch returns WaitingVulns for that host.
	ph, err := st.Patch(ctx, 2, "")
	if err != nil || len(ph.Fixes) != 0 || len(ph.Blocks) != 1 || len(ph.WaitingVulns) != 1 || ph.WaitingVulns[0].Reason != "eol" {
		t.Fatalf("Patch host_id=2 = %+v (%v)", ph, err)
	}

	// PatchAdvisories supports full vs stay, block IDs, and image_key remaining advisories.
	fullAdvs, err := st.PatchAdvisories(ctx, "app:python:django", false, "")
	if err != nil || len(fullAdvs.Advisories) != 2 {
		t.Fatalf("django full advisories = %+v (%v)", fullAdvs, err)
	}
	stayAdvs, err := st.PatchAdvisories(ctx, "app:python:django", true, "")
	if err != nil || len(stayAdvs.Advisories) != 1 || stayAdvs.Advisories[0].Label != "CVE-2026-0002" {
		t.Fatalf("django stay advisories = %+v (%v)", stayAdvs, err)
	}
	imgAdvs, err := st.PatchAdvisories(ctx, "", false, nginxKey)
	if err != nil || len(imgAdvs.Advisories) != 1 || len(imgAdvs.Remaining) != 1 || imgAdvs.Remaining[0].ID != "CVE-2026-0005" {
		t.Fatalf("image advisories+remaining = %+v (%v)", imgAdvs, err)
	}

	// Triage rule immediately invalidates cached patch snapshot.
	if err := st.SetTriageRule(ctx, "CVE-2026-0001", TriageScope{Scope: "global"}, "ignored", "accepted", ""); err != nil {
		t.Fatal(err)
	}
	p2, err := st.Patch(ctx, 0, "")
	if err != nil || p2.Summary.Active != 6 || p2.Summary.KEV != 1 {
		t.Fatalf("Patch after triage = %+v (%v)", p2.Summary, err)
	}
}
