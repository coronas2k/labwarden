package store

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/registry"
)

func TestCompareImages(t *testing.T) {
	v := func(id string, rank int, aliases ...string) effectVuln {
		return effectVuln{id: id, rank: rank, keys: append(aliases, id)}
	}
	all := func(string) bool { return true }
	for _, tc := range []struct {
		name           string
		running, newer []effectVuln
		open           func(string) bool
		cleared        []string
		after, added   int
	}{
		{"all gone", []effectVuln{v("A", 4), v("B", 2)}, nil, all, []string{"A", "B"}, 0, 0},
		{"one stays", []effectVuln{v("A", 4), v("B", 2)}, []effectVuln{v("B", 2)}, all, []string{"A"}, 1, 0},
		{"same ones", []effectVuln{v("A", 4)}, []effectVuln{v("A", 4)}, all, nil, 1, 0},
		{"same one under its alias", []effectVuln{v("GHSA-1", 4, "CVE-1"), v("B", 4)}, []effectVuln{v("CVE-1", 4)}, all, []string{"B"}, 1, 0},
		{"a small one for a critical one", []effectVuln{v("A", 2)}, []effectVuln{v("C", 5)}, all, nil, 1, 1},
		{"a critical one for a small one", []effectVuln{v("A", 5)}, []effectVuln{v("C", 2)}, all, []string{"A"}, 1, 1},
		{"triage settled the one that stays", []effectVuln{v("A", 2), v("B", 5)}, []effectVuln{v("B", 5)},
			func(id string) bool { return id != "B" }, []string{"A"}, 0, 0},
		{"triage settled it under its alias", []effectVuln{v("A", 2), v("GHSA-1", 5, "CVE-1")}, []effectVuln{v("CVE-1", 5)},
			func(id string) bool { return id != "GHSA-1" }, []string{"A"}, 0, 0},
	} {
		e := compareImages(tc.running, tc.newer, tc.open)
		var cleared []string
		for _, r := range tc.running {
			if e.clears(r.id) {
				cleared = append(cleared, r.id)
			}
		}
		if !slices.Equal(cleared, tc.cleared) || len(e.after) != tc.after || len(e.added) != tc.added {
			t.Errorf("%s: cleared %v, after %v, added %v", tc.name, cleared, e.after, e.added)
		}
	}
}

const (
	oldDB = "2026-12-01T00:00:00Z"
	newDB = "2026-12-02T00:00:00Z"
)

// finding is one match of a test report: "CVE-1 openssl High fixed".
func effectReport(built string, findings ...string) *grype.Report {
	rep := &grype.Report{}
	rep.Descriptor.Version, rep.Descriptor.DB.Built = "1", built
	for _, f := range findings {
		var id, pkg, sev, state string
		fmt.Sscan(f, &id, &pkg, &sev, &state)
		var m grype.Match
		m.Vulnerability.ID, m.Vulnerability.Severity, m.Vulnerability.Fix.State = id, sev, state
		if state == "fixed" {
			m.Vulnerability.Fix.Versions = []string{"2"}
		}
		m.Artifact.Name, m.Artifact.Version, m.Artifact.Type = pkg, "1", "deb"
		rep.Matches = append(rep.Matches, m)
	}
	return rep
}

func digestOf(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// runImage reports a scanned nginx:1.27 on docker-1 with an update to 1.28.
func runImage(t *testing.T, s *Store, r registry.Result, findings ...string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: "nginx:1.27", RunID: "r"}, effectReport(newDB, findings...)); err != nil {
		t.Fatal(err)
	}
	img := ContainerImage{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: "docker.io/library/nginx", Tag: "1.27",
		ImageID: digestOf("1"), RepoDigest: digestOf("a")}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{img}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageCheck(ctx, img.Repository, img.Tag, r); err != nil {
		t.Fatal(err)
	}
}

func scanNewer(t *testing.T, s *Store, tag, built string, findings ...string) {
	t.Helper()
	ctx := context.Background()
	if err := s.SaveImageCandidate(ctx, "docker.io/library/nginx", tag, digestOf("b"), ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageCandidateScan(ctx, digestOf("b"), "sbom", "1", built, effectReport(built, findings...)); err != nil {
		t.Fatal(err)
	}
}

var newerTag = registry.Result{Outcome: registry.OK, Digest: digestOf("a"), Newest: "1.28", NewestInMajor: "1.28", Listed: true}

func TestPatchImageEffect(t *testing.T) {
	ctx := context.Background()
	running := []string{"CVE-1 libssl1.1 High fixed", "CVE-2 zlib High fixed", "CVE-3 bash Low not-fixed", "CVE-4 perl Low not-fixed"}
	type want struct {
		cleared     []string
		unconfirmed bool
		effect      *PatchEffect
		blocks      []string // reason and the newer tag it names
	}
	for _, tc := range []struct {
		name  string
		check registry.Result
		scan  func(s *Store)
		want  want
	}{
		{"not scanned", newerTag, func(*Store) {},
			want{[]string{"CVE-1", "CVE-2"}, true, nil, []string{"waiting:", "waiting:"}}},
		{"scanned", newerTag, func(s *Store) {
			scanNewer(t, s, "1.28", newDB, "CVE-1 libssl3 High fixed", "CVE-4 perl Low not-fixed", "CVE-5 curl Low fixed")
		},
			want{[]string{"CVE-2", "CVE-3"}, false, &PatchEffect{Now: 4, After: 3, Added: 1}, []string{"image:1.28", "waiting:"}}},
		{"no better", newerTag, func(s *Store) {
			scanNewer(t, s, "1.28", newDB, "CVE-1 libssl3 High fixed", "CVE-6 curl Critical fixed")
		},
			want{nil, false, nil, []string{"image:1.28", "waiting:", "waiting:"}}},
		{"scanned with an older DB", newerTag, func(s *Store) { scanNewer(t, s, "1.28", oldDB) },
			want{[]string{"CVE-1", "CVE-2"}, true, nil, []string{"waiting:", "waiting:"}}},
		{"newer build of the same tag", registry.Result{Outcome: registry.OK, Digest: digestOf("b"), Listed: true},
			func(s *Store) { scanNewer(t, s, "1.27", newDB, "CVE-1 libssl1.1 High fixed") },
			want{[]string{"CVE-2", "CVE-3", "CVE-4"}, false, &PatchEffect{Now: 4, After: 1}, []string{"image:Newer build"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openTest(t)
			runImage(t, s, tc.check, running...)
			before, err := s.MetricsSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			tc.scan(s)
			if after, err := s.MetricsSnapshot(ctx); err != nil || !reflect.DeepEqual(after, before) {
				t.Errorf("the scan of a newer image changed the fleet's counts: %+v, %+v, %v", before, after, err)
			}
			p, err := s.Patch(ctx, 0, "")
			if err != nil {
				t.Fatal(err)
			}
			var cleared []string
			if len(p.Fixes) > 1 {
				t.Fatalf("fixes = %+v", p.Fixes)
			}
			for _, f := range p.Fixes {
				if f.Unconfirmed != tc.want.unconfirmed || (f.Effect == nil) != (tc.want.effect == nil) || f.Effect != nil && *f.Effect != *tc.want.effect {
					t.Errorf("fix: unconfirmed %v, effect %+v", f.Unconfirmed, f.Effect)
				}
				a, err := s.PatchAdvisories(ctx, f.ID, false, "")
				if err != nil {
					t.Fatal(err)
				}
				for _, v := range a.Advisories {
					cleared = append(cleared, v.ID)
				}
			}
			slices.Sort(cleared)
			if !slices.Equal(cleared, tc.want.cleared) {
				t.Errorf("cleared = %v, want %v", cleared, tc.want.cleared)
			}
			var blocks []string
			for _, b := range p.Blocks {
				blocks = append(blocks, b.Reason+":"+b.NewerTag)
			}
			slices.Sort(blocks)
			if !slices.Equal(blocks, tc.want.blocks) {
				t.Errorf("blocks = %v, want %v", blocks, tc.want.blocks)
			}
			// The details of a vulnerability agree with the page.
			for _, id := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"} {
				info, err := s.PatchVulnInfo(ctx, id)
				if err != nil || (len(info.FixIDs) > 0) != slices.Contains(tc.want.cleared, id) {
					t.Errorf("%s: %+v, %v", id, info, err)
				}
			}
		})
	}
}

// The same scanned image under two tags needs both updated.
func TestPatchImageEffectTwoTags(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	runImage(t, s, newerTag, "CVE-1 zlib High fixed")
	a := ContainerImage{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: "docker.io/library/nginx", Tag: "1.27",
		ImageID: digestOf("1"), RepoDigest: digestOf("a")}
	b := a
	b.Container, b.Ref, b.Tag = "web-2", "nginx:stable", "stable"
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{a, b}); err != nil {
		t.Fatal(err)
	}
	scanNewer(t, s, "1.28", newDB)
	p, err := s.Patch(ctx, 0, "")
	if err != nil || len(p.Fixes) != 1 || !p.Fixes[0].Unconfirmed || p.Fixes[0].Effect == nil {
		t.Errorf("fixes = %+v, %v; want one unconfirmed fix with its effect", p.Fixes, err)
	}
}

func TestImageCandidates(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	const repo = "docker.io/library/nginx"
	due := func(before, built string) *ImageCandidate {
		t.Helper()
		c, err := s.DueImageCandidate(ctx, before, "1", built)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	past, future := "2000-01-01T00:00:00Z", "2999-01-01T00:00:00Z"

	runImage(t, s, newerTag) // no findings: nothing to gain
	if c := due(past, newDB); c != nil {
		t.Errorf("an image without findings is due: %+v", c)
	}
	runImage(t, s, newerTag, "CVE-1 zlib High fixed")
	if c := due(past, newDB); c == nil || *c != (ImageCandidate{Repository: repo, Tag: "1.28", Stale: true}) {
		t.Fatalf("never looked up: %+v", c)
	}
	scanNewer(t, s, "1.28", newDB)
	if c := due(past, newDB); c != nil {
		t.Errorf("a finished one is due: %+v", c)
	}
	if c := due(future, newDB); c == nil || !c.Stale {
		t.Errorf("an old lookup: %+v", c)
	}
	if c := due(past, "2026-12-03T00:00:00Z"); c == nil || c.Stale || c.Digest != digestOf("b") {
		t.Errorf("a new DB: %+v; want a new match without a lookup", c)
	}
	if err := s.FailImageCandidate(ctx, repo, "1.28", "too large"); err != nil {
		t.Fatal(err)
	}
	if c := due(past, "2026-12-03T00:00:00Z"); c != nil {
		t.Errorf("a failed one is due before its next lookup: %+v", c)
	}
	if refs, err := s.SBOMRefs(ctx); err != nil || !refs["sbom"] {
		t.Errorf("SBOMRefs = %v, %v", refs, err)
	}

	if err := s.PruneImageCandidates(ctx); err != nil {
		t.Fatal(err)
	}
	if sha, current, err := s.ImageCandidateScan(ctx, digestOf("b"), "1", newDB); err != nil || sha != "sbom" || !current {
		t.Errorf("prune dropped a scan in use: %q, %v, %v", sha, current, err)
	}
	next := newerTag
	next.Newest, next.NewestInMajor = "1.29", "1.29"
	if err := s.SaveImageCheck(ctx, repo, "1.27", next); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneImageCandidates(ctx); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"image_candidates", "image_candidate_scans", "image_candidate_vulns"} {
		var n int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s after prune: %d rows, %v", table, n, err)
		}
	}
}

// A tag that moved on after its build was scanned: the counts describe a build
// it no longer offers, so they are not shown and the tag is looked up again.
func TestImageCandidateTagMoved(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	const repo, past = "docker.io/library/nginx", "2000-01-01T00:00:00Z"
	rebuilt := registry.Result{Outcome: registry.OK, Digest: digestOf("b"), Listed: true}
	runImage(t, s, rebuilt, "CVE-1 zlib High fixed")
	scanNewer(t, s, "1.27", newDB)
	effect := func() *PatchFix {
		t.Helper()
		p, err := s.Patch(ctx, 0, "")
		if err != nil || len(p.Fixes) != 1 {
			t.Fatalf("fixes = %+v, %v", p.Fixes, err)
		}
		return &p.Fixes[0]
	}
	if f := effect(); f.Unconfirmed || f.Effect == nil {
		t.Fatalf("scanned build: %+v; want it confirmed", f)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE image_candidates SET checked_at = '2026-01-01T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	rebuilt.Digest = digestOf("c")
	if err := s.SaveImageCheck(ctx, repo, "1.27", rebuilt); err != nil {
		t.Fatal(err)
	}
	if f := effect(); !f.Unconfirmed || f.Effect != nil {
		t.Errorf("after the tag moved: %+v; want it unconfirmed", f)
	}
	if c, err := s.DueImageCandidate(ctx, past, "1", newDB); err != nil || c == nil || !c.Stale {
		t.Errorf("due = %+v, %v; want a new lookup", c, err)
	}
	// A failed lookup does not bring the old counts back, now or later.
	fail := func() {
		t.Helper()
		if err := s.SaveImageCandidate(ctx, repo, "1.27", "", "rate limited"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.w.ExecContext(ctx, `UPDATE image_candidates SET checked_at = '2999-01-01T00:00:00Z'`); err != nil {
			t.Fatal(err)
		}
		s.bumpGen()
	}
	fail()
	if f := effect(); !f.Unconfirmed || f.Effect != nil || f.EffectError != "rate limited" {
		t.Errorf("after a failed lookup: %+v; want it unconfirmed with the reason", f)
	}
	if c, err := s.DueImageCandidate(ctx, past, "1", newDB); err != nil || c != nil {
		t.Errorf("due after a failed lookup = %+v, %v; want nothing until the next interval", c, err)
	}
	// A lookup newer than the last update check wins over it, and a failure
	// after it keeps what it found: the tag was not seen to move since.
	scanNewer(t, s, "1.27", newDB)
	if _, err := s.w.ExecContext(ctx, `UPDATE image_candidates SET checked_at = '2999-01-01T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	fail()
	if f := effect(); f.Unconfirmed {
		t.Errorf("a newer lookup: %+v; want it confirmed", f)
	}
	if c, err := s.DueImageCandidate(ctx, past, "1", newDB); err != nil || c != nil {
		t.Errorf("due = %+v, %v; want nothing", c, err)
	}
}
