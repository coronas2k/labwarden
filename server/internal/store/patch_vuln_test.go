package store

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/registry"
)

// TestPatchVulnInfoMatchesPatch checks that every vulnerability's details name
// the same fixes as the Patch model, which PatchVulnInfo does not build.
func TestPatchVulnInfoMatchesPatch(t *testing.T) {
	ctx := t.Context()
	s, _ := benchSmall.open(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	// One target without updates, and images that are outdated, built locally,
	// never checked, and not used by any container.
	ended := true
	if err := s.UpsertEOLCycles(ctx, []eol.Cycle{{Product: "debian", Cycle: "10", IsEOL: &ended,
		EOLFrom: "2024-06-30", FetchedAt: time.Now().UTC().Format(time.RFC3339)}}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE targets SET distro = 'debian 10' WHERE name = '/' AND host_id = 1`)
	exec(`UPDATE container_images SET target_id = NULL WHERE target_id = (SELECT id FROM targets WHERE name = ?)`, benchImageRef(2))
	if err := s.SaveImageCheck(ctx, "registry.example.com/demo/app-3", "1.3", registry.Result{
		Outcome: registry.OK, Digest: "sha256:new", Newest: "1.9", Listed: true}); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE container_images SET repo_digest = '', registry = '' WHERE repository = 'registry.example.com/demo/app-4'`)

	places := findingPlaces(t, s)
	kinds := map[string]int{}
	for _, rules := range triageRuleSets {
		setTriageRules(t, s, places, rules.name, rules.every)
		s.bumpGen()
		snap, err := s.computePatchSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]*PatchVulnInfo{}
		at := func(id string) *PatchVulnInfo {
			if want[id] == nil {
				want[id] = &PatchVulnInfo{FixIDs: []string{}, StayFixIDs: []string{}, StuckPackages: []string{}}
			}
			return want[id]
		}
		for _, p := range places {
			at(p.vuln)
		}
		for _, fx := range snap.fixes {
			kinds[fx.Kind]++
			for _, a := range snap.fixAdvs[fx.ID] {
				at(a.ID).FixIDs = append(at(a.ID).FixIDs, fx.ID)
			}
			for _, a := range snap.fixStayAdvs[fx.ID] {
				kinds["stay"]++
				at(a.ID).StayFixIDs = append(at(a.ID).StayFixIDs, fx.ID)
			}
		}
		for _, bl := range snap.blocks {
			kinds[bl.Reason]++
		}
		for _, list := range snap.waitingByHost {
			for _, w := range list {
				at(w.ID).StuckPackages = append(at(w.ID).StuckPackages, w.Packages...)
			}
		}

		stuck := 0
		for id, w := range want {
			for _, l := range []*[]string{&w.FixIDs, &w.StayFixIDs, &w.StuckPackages} {
				slices.Sort(*l)
				*l = slices.Compact(*l)
			}
			got, err := s.PatchVulnInfo(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if (got.StuckCount > 0) != (len(got.StuckPackages) > 0) {
				t.Errorf("%s, %s: %+v", rules.name, id, got)
			}
			stuck += got.StuckCount
			w.StuckCount = got.StuckCount // compared as a sum below
			if !reflect.DeepEqual(got, *w) {
				t.Errorf("%s, %s:\n got %+v\nwant %+v", rules.name, id, got, *w)
			}
		}
		if stuck != snap.summary.Waiting {
			t.Errorf("%s: %d findings without a fix, want %d", rules.name, stuck, snap.summary.Waiting)
		}
	}
	for _, k := range []string{"os", "app", "binary", "image", "rebuild", "stay", "eol", "waiting", "wontfix"} {
		if kinds[k] == 0 {
			t.Errorf("the fleet has no %q case", k)
		}
	}
	t.Log(kinds)
}

// Another vulnerability's copy of the package can rule out staying on the
// major version, so the details must look beyond their own findings.
func TestPatchVulnInfoStayNeedsEveryCopy(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	ts := time.Now().UTC().Format(time.RFC3339)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		s.bumpGen()
	}
	exec(`INSERT INTO hosts(id,name,kind,grp,first_seen,last_seen) VALUES (1,'web-01','vm','',?,?),(2,'web-02','vm','',?,?)`, ts, ts, ts, ts)
	exec(`INSERT INTO targets(id,host_id,name,type,first_seen,last_scanned,latest_scan_id) VALUES (1,1,'/','directory',?,?,1),(2,2,'/','directory',?,?,2)`, ts, ts, ts, ts)
	exec(`INSERT INTO scans(id,host_id,target_id,run_id,source,scanned_at,received_at) VALUES (1,1,1,'r','agent',?,?),(2,2,2,'r','agent',?,?)`, ts, ts, ts, ts)
	add := func(scan int, vuln, fixed string) {
		exec(`INSERT OR IGNORE INTO vulns(id,severity,first_seen,updated_at) VALUES (?,'High',?,?)`, vuln, ts, ts)
		exec(`INSERT INTO findings(scan_id,vuln_id,severity,sev_rank,pkg_name,pkg_version,pkg_type,location,fix_state,fix_versions,first_seen,is_current)
			VALUES (?,?,'High',4,'django','2.2.10','python','/srv/app','fixed',?,?,1)`, scan, vuln, fixed, ts)
	}
	check := func(want ...string) {
		t.Helper()
		got, err := s.PatchVulnInfo(ctx, "CVE-1")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.FixIDs, []string{"app:python:django"}) || !slices.Equal(got.StayFixIDs, want) {
			t.Fatalf("got %+v, want stay fixes %v", got, want)
		}
	}
	add(1, "CVE-1", "2.2.28, 3.2.13")
	add(1, "CVE-3", "4.2.17") // clearing everything takes a new major version
	check("app:python:django")
	add(2, "CVE-2", "4.2.1")
	check()
	exec(`INSERT INTO triage_rules(vuln_id,scope,status,created_at,updated_at) VALUES ('CVE-2','global','ignored',?,?)`, ts, ts)
	check("app:python:django")
}
