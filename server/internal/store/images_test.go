package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/registry"
)

func TestReplaceHostImagesAndList(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	for _, h := range []string{"docker-1", "docker-2"} {
		if _, err := s.Heartbeat(ctx, IngestMeta{Host: h, Kind: "docker"}); err != nil {
			t.Fatal(err)
		}
	}
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	nginx := ContainerImage{Ref: "nginx:1.27", Registry: "docker.io", Repository: "docker.io/library/nginx", Tag: "1.27",
		ImageID: id("1"), RepoDigest: id("a"), ImageCreated: "2026-01-02T03:04:05Z"}
	web1, web2 := nginx, nginx
	web1.Container, web2.Container = "web", "web-2"
	local := ContainerImage{Container: "app", Ref: "myapp", Registry: "docker.io", Repository: "docker.io/library/myapp", Tag: "latest", ImageID: id("2")}
	pinned := ContainerImage{Container: "proxy", Ref: "ghcr.io/x/proxy@" + id("c"), Registry: "ghcr.io", Repository: "ghcr.io/x/proxy",
		PinnedDigest: id("c"), ImageID: id("3"), RepoDigest: id("c")}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{web1, web2, local, pinned}); err != nil {
		t.Fatal(err)
	}
	web3 := nginx
	web3.Container, web3.ImageID = "edge", id("4") // another platform, same pulled digest
	if err := s.ReplaceHostImages(ctx, "docker-2", []ContainerImage{web3}); err != nil {
		t.Fatal(err)
	}

	all, err := s.ListImages(ctx, ImageFilter{}, Page{Sort: "name", Order: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 3 {
		t.Fatalf("total = %d, want 3 (nginx across both hosts, myapp, proxy): %+v", all.Total, all.Items)
	}
	byName := map[string]ImageRow{}
	for _, r := range all.Items {
		byName[r.Name] = r
	}
	n := byName["nginx"]
	if n.Status != "unchecked" || n.Containers != 3 || len(n.Hosts) != 2 || n.ImageCreated != "2026-01-02T03:04:05Z" {
		t.Errorf("nginx row = %+v", n)
	}
	if len(n.Hosts[0].Containers)+len(n.Hosts[1].Containers) != 3 {
		t.Errorf("nginx containers = %+v", n.Hosts)
	}
	if byName["myapp"].Status != "local" {
		t.Errorf("myapp status = %q, want local", byName["myapp"].Status)
	}
	if p := byName["ghcr.io/x/proxy"]; p.Status != "pinned" || p.PinnedDigest != id("c") {
		t.Errorf("proxy row = %+v", p)
	}

	for _, c := range []struct {
		f    ImageFilter
		want int
	}{
		{ImageFilter{Status: "local"}, 1},
		{ImageFilter{Registry: "ghcr.io"}, 1},
		{ImageFilter{Q: "edge"}, 1},
		{ImageFilter{HostID: 2}, 1},
	} {
		got, err := s.ListImages(ctx, c.f, Page{})
		if err != nil || got.Total != c.want {
			t.Errorf("ListImages(%+v) total = %v (%v), want %d", c.f, got, err, c.want)
		}
	}
	// An unknown sort key falls back to the default instead of reaching SQL.
	if _, err := s.ListImages(ctx, ImageFilter{}, Page{Sort: "1; DROP TABLE hosts"}); err != nil {
		t.Errorf("unknown sort: %v", err)
	}

	// The next report replaces the list: stopped containers disappear.
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{web1}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListImages(ctx, ImageFilter{HostID: 1}, Page{}); got.Total != 1 || got.Items[0].Containers != 1 {
		t.Errorf("after replace: %+v", got)
	}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListImages(ctx, ImageFilter{HostID: 1}, Page{}); got.Total != 0 {
		t.Errorf("empty report kept %d images", got.Total)
	}

	// Deleting a host drops its containers.
	if err := s.DeleteHost(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListImages(ctx, ImageFilter{}, Page{}); got.Total != 0 {
		t.Errorf("deleted host left %d images", got.Total)
	}
	if regs, err := s.ImageRegistries(ctx); err != nil || len(regs) != 0 {
		t.Errorf("registries = %v, %v", regs, err)
	}
	if hosts, err := s.ImageHosts(ctx); err != nil || len(hosts) != 0 {
		t.Errorf("hosts = %v, %v", hosts, err)
	}
}

// The update age counts from the first upstream build after the running one,
// and a check that could not list the tags never claims "up to date".
func TestImageCheckHistoryAndListing(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "docker-1", Kind: "docker"}); err != nil {
		t.Fatal(err)
	}
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	const nginx, app, redis = "docker.io/library/nginx", "ghcr.io/x/app", "docker.io/library/redis"
	running := []ContainerImage{
		{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: nginx, Tag: "1.27", ImageID: id("1"), RepoDigest: id("a")},
		{Container: "app", Ref: "ghcr.io/x/app:2.0.0", Registry: "ghcr.io", Repository: app, Tag: "2.0.0", ImageID: id("2"), RepoDigest: id("c")},
		{Container: "cache", Ref: "redis:7", Registry: "docker.io", Repository: redis, Tag: "7", ImageID: id("3"), RepoDigest: id("r")},
	}
	if err := s.ReplaceHostImages(ctx, "docker-1", running); err != nil {
		t.Fatal(err)
	}
	row := func(repo string) ImageRow {
		t.Helper()
		got, err := s.ListImages(ctx, ImageFilter{Q: strings.TrimPrefix(repo, "docker.io/library/")}, Page{Size: 100})
		if err != nil || len(got.Items) != 1 {
			t.Fatalf("row %s: %+v, %v", repo, got, err)
		}
		return got.Items[0]
	}
	save := func(repo, tag string, r registry.Result) {
		t.Helper()
		if err := s.SaveImageCheck(ctx, repo, tag, r); err != nil {
			t.Fatal(err)
		}
	}
	seen := func(digest, at string) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, `UPDATE image_upstream_digests SET first_seen=? WHERE digest=?`, at, digest); err != nil {
			t.Fatal(err)
		}
	}

	// Upstream moves a -> b -> c while the host runs a: the update is as old as b.
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("a"), Listed: true})
	seen(id("a"), "2026-01-01T00:00:00Z")
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("b"), Listed: true})
	seen(id("b"), "2026-02-01T00:00:00Z")
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("c"), Listed: true})
	if r := row(nginx); !r.Drift || r.UpdateSince != "2026-02-01T00:00:00Z" {
		t.Errorf("a -> b -> c: %+v", r)
	}
	// Upstream never pointed at the running build: since the first check.
	save(redis, "7", registry.Result{Outcome: registry.OK, Digest: id("x"), Listed: true})
	seen(id("x"), "2026-03-01T00:00:00Z")
	save(redis, "7", registry.Result{Outcome: registry.OK, Digest: id("y"), Listed: true})
	if r := row(redis); !r.Drift || r.UpdateSince != "2026-03-01T00:00:00Z" {
		t.Errorf("never seen: %+v", r)
	}

	// The tag list failed on the first check: newer versions are unknown.
	unlisted := registry.Result{Outcome: registry.OK, Digest: id("c"), Error: "could not list tags: boom"}
	save(app, "2.0.0", unlisted)
	if r := row(app); r.Status != "error" || r.CheckError != unlisted.Error || r.UpstreamDigest != id("c") {
		t.Errorf("first check unlisted: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("c"), Listed: true})
	if r := row(app); r.Status != "current" || r.CheckError != "" {
		t.Errorf("listed: %+v", r)
	}
	// Later list failures and rate limits keep the last good result, with a note.
	save(app, "2.0.0", unlisted)
	if r := row(app); r.Status != "current" || r.CheckError != unlisted.Error {
		t.Errorf("unlisted after listed: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.RateLimited, Error: "rate limited by the registry"})
	if r := row(app); r.Status != "current" || r.CheckError == "" {
		t.Errorf("rate limited after good: %+v", r)
	}

	// A newer tag that a later check cannot confirm is taken back.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("c"), Newest: "2.0.0-r9", NewestInMajor: "2.0.0-r9", Listed: true})
	if r := row(app); r.Status != "outdated" {
		t.Errorf("newer tag: %+v", r)
	}
	unconfirmed := registry.Result{Outcome: registry.OK, Digest: id("c"), Unconfirmed: true, Error: "could not confirm that 2.0.0-r9 is newer"}
	save(app, "2.0.0", unconfirmed)
	if r := row(app); r.Status != "error" || r.NewestTag != "" || r.NewestInMajor != "" || r.UpdateSince != "" || r.CheckError != unconfirmed.Error {
		t.Errorf("unconfirmed: %+v", r)
	}

	// The history goes with the last container that runs the tag.
	if err := s.ReplaceHostImages(ctx, "docker-1", running[:1]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PruneImageChecks(ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_upstream_digests WHERE repository <> ?`, nginx).Scan(&left); err != nil || left != 0 {
		t.Errorf("history left after prune: %d, %v", left, err)
	}
}

// imageCounts derives the severity/count fields an image row should show
// from a report's normalized findings.
func imageCounts(rep *grype.Report) (c Counts, vulns, kev int) {
	seen := map[string]bool{}
	seenKEV := map[string]bool{}
	for _, f := range mustFindings(rep) {
		c.Total++
		switch f.Severity {
		case "Critical":
			c.Critical++
		case "High":
			c.High++
		case "Medium":
			c.Medium++
		case "Low":
			c.Low++
		case "Negligible":
			c.Negligible++
		default:
			c.Unknown++
		}
		if f.FixState == "fixed" {
			c.Fixable++
		}
		seen[f.VulnID] = true
		if f.KEV {
			seenKEV[f.VulnID] = true
		}
	}
	return c, len(seen), len(seenKEV)
}

func checkImageCounts(t *testing.T, r ImageRow, c Counts, vulns, kev int) {
	t.Helper()
	if r.Counts != c || r.Vulns != vulns || r.KEV != kev {
		t.Errorf("%s: counts %+v vulns %d kev %d, want %+v vulns %d kev %d", r.Name, r.Counts, r.Vulns, r.KEV, c, vulns, kev)
	}
	want := c.Critical*100 + c.High*20 + c.Medium*5 + c.Low + kev*50
	if r.Score != want {
		t.Errorf("%s: score %d, want %d", r.Name, r.Score, want)
	}
}

// Containers link to their image's scan target whether the container list
// arrives before or after the report, and the findings show on the image
// row once, however many containers or hosts run the digest.
func TestImageTargetLinkingAndCounts(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	img := fixture(t, "alpine312.json")
	want, wantVulns, wantKEV := imageCounts(img)
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	const repo = "docker.io/library/nginx"

	// Case 1, report first: a tagged ref links when the container list lands.
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-1", Kind: "vm", Target: "nginx:1.27"}, img); err != nil {
		t.Fatal(err)
	}
	web := ContainerImage{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: repo, Tag: "1.27",
		ImageID: id("1"), RepoDigest: id("a")}
	if err := s.ReplaceHostImages(ctx, "vm-1", []ContainerImage{web}); err != nil {
		t.Fatal(err)
	}

	// Case 2: pinned ref (its name is the whole Config.Image string).
	pinnedRef := "nginx@sha256:" + strings.Repeat("c", 64)
	pinned := ContainerImage{Container: "proxy", Ref: pinnedRef, Registry: "docker.io", Repository: repo,
		PinnedDigest: id("c"), ImageID: id("3"), RepoDigest: id("c")}

	// Case 3: a bare image ID links to the 12-char truncated target name.
	byID := ContainerImage{Container: "by-id", Ref: id("4"), ImageID: id("4")}

	// Case 4: a local build (no repo digest) still links by its ref name.
	local := ContainerImage{Container: "app", Ref: "myapp:latest", Registry: "docker.io", Repository: "docker.io/library/myapp",
		Tag: "latest", ImageID: id("5")}

	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: pinnedRef}, img); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: shortID(id("4"))}, img); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: "myapp:latest"}, img); err != nil {
		t.Fatal(err)
	}
	// Case 5: two containers share one image_id under different spellings of
	// the same ref; the agent scans one target (named "nginx:1.27").
	twinA := ContainerImage{Container: "twin-a", Ref: "nginx:1.27", Registry: "docker.io", Repository: repo, Tag: "1.27",
		ImageID: id("6"), RepoDigest: id("b")}
	twinB := ContainerImage{Container: "twin-b", Ref: "docker.io/library/nginx:1.27", Registry: "docker.io", Repository: repo,
		Tag: "1.27", ImageID: id("6"), RepoDigest: id("b")}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-1", Kind: "docker", Target: "nginx:1.27"}, img); err != nil {
		t.Fatal(err)
	}
	// Case 1, list first: vm-2 gets the container before its report.
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "vm-2", Kind: "vm"}); err != nil {
		t.Fatal(err)
	}
	web2 := web
	web2.Container = "web-2"
	if err := s.ReplaceHostImages(ctx, "vm-2", []ContainerImage{web2}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "vm-2", Kind: "vm", Target: "nginx:1.27"}, img); err != nil {
		t.Fatal(err)
	}
	// A container with no matching scan target stays unlinked.
	ghost := ContainerImage{Container: "ghost", Ref: "unscanned:1", Registry: "docker.io",
		Repository: "docker.io/library/unscanned", Tag: "1", ImageID: id("9")}
	if err := s.ReplaceHostImages(ctx, "docker-1", []ContainerImage{pinned, byID, local, twinA, twinB, ghost}); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 100})
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 6 {
		t.Fatalf("total = %d, want 6 groups: %+v", got.Total, got.Items)
	}
	byKey := map[string]ImageRow{}
	for _, r := range got.Items {
		byKey[r.Name+"/"+r.Tag+"/"+r.Digest] = r
	}
	// nginx:1.27 groups by digest: id("a") on vm-1+vm-2, id("b") twins on docker-1.
	n1 := byKey["nginx/1.27/"+id("a")]
	if n1.Containers != 2 || len(n1.Hosts) != 2 {
		t.Fatalf("nginx@a group = %+v", n1)
	}
	checkImageCounts(t, n1, want, wantVulns, wantKEV) // two hosts, not doubled
	for _, h := range n1.Hosts {
		if h.TargetID == 0 {
			t.Errorf("host %s has no linked target", h.Name)
		}
	}
	n2 := byKey["nginx/1.27/"+id("b")]
	if n2.Containers != 2 || len(n2.Hosts) != 1 {
		t.Fatalf("twin group = %+v", n2)
	}
	checkImageCounts(t, n2, want, wantVulns, wantKEV) // two containers, one target
	if n2.TargetID == 0 || n2.Hosts[0].TargetID != n2.TargetID {
		t.Errorf("twin target_id = %d / %+v", n2.TargetID, n2.Hosts[0])
	}
	var tidA, tidB int64
	if err := s.r.QueryRowContext(ctx, `SELECT target_id FROM container_images WHERE container='twin-a'`).Scan(&tidA); err != nil {
		t.Fatal(err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT target_id FROM container_images WHERE container='twin-b'`).Scan(&tidB); err != nil {
		t.Fatal(err)
	}
	if tidA == 0 || tidA != tidB {
		t.Errorf("twin links: a=%d b=%d, want both on the same target", tidA, tidB)
	}

	p := byKey["nginx//"+id("c")] // pinned: no tag
	if p.Status != "pinned" || p.TargetID == 0 {
		t.Fatalf("pinned row = %+v", p)
	}
	checkImageCounts(t, p, want, wantVulns, wantKEV)

	b := byKey[shortID(id("4"))+"//"]
	if b.Name != shortID(id("4")) || b.TargetID == 0 {
		t.Fatalf("by-id row = %+v", b)
	}
	checkImageCounts(t, b, want, wantVulns, wantKEV)

	l := byKey["myapp/latest/"]
	if l.Status != "local" || l.TargetID == 0 {
		t.Fatalf("local row = %+v", l)
	}
	checkImageCounts(t, l, want, wantVulns, wantKEV)

	// Case 6, per-host view: only that host's linked targets count.
	h1, err := s.ListImages(ctx, ImageFilter{HostID: n1.Hosts[0].ID}, Page{})
	if err != nil || h1.Total != 1 {
		t.Fatalf("host filter = %+v, %v", h1, err)
	}
	checkImageCounts(t, h1.Items[0], want, wantVulns, wantKEV)

	// Case 7: retiring the target clears the containers' link.
	retired, err := s.CompleteRun(ctx, IngestMeta{Host: "vm-1"}, "ok", []string{})
	if err != nil || retired == 0 {
		t.Fatalf("retired %d, %v", retired, err)
	}
	var nulls int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images WHERE host_id =
		(SELECT id FROM hosts WHERE name='vm-1') AND target_id IS NULL`).Scan(&nulls); err != nil || nulls != 1 {
		t.Fatalf("cleared links = %d, %v", nulls, err)
	}
	got, _ = s.ListImages(ctx, ImageFilter{HostID: n1.Hosts[0].ID}, Page{})
	if got.Items[0].Total != 0 || got.Items[0].TargetID != 0 {
		t.Errorf("retired target still counted: %+v", got.Items[0])
	}

	// Case 8: filters and sorts on the new metrics. Five groups have
	// findings; the unlinked "ghost" has none.
	if v, _ := s.ListImages(ctx, ImageFilter{Vulnerable: true}, Page{}); v.Total != 5 {
		t.Errorf("vulnerable total = %d, want 5", v.Total)
	}
	if v, _ := s.ListImages(ctx, ImageFilter{KEV: true}, Page{}); v.Total != 0 && wantKEV == 0 {
		t.Errorf("kev filter total = %d, want 0 (fixture has no KEV)", v.Total)
	}
	for _, c := range []struct {
		sev  []string
		want int
	}{
		{[]string{"Critical"}, 5},
		{[]string{"High", "Medium"}, 5},
		{[]string{"Bogus"}, 6}, // unknown names are ignored: no filter
	} {
		v, err := s.ListImages(ctx, ImageFilter{Severity: c.sev}, Page{})
		if err != nil || v.Total != c.want {
			t.Errorf("severity %v: total %d (%v), want %d", c.sev, v.Total, err, c.want)
		}
	}
	if wantKEV == 0 {
		// Mark one vuln KEV to exercise the filter and sort.
		fl, err := s.ListFindings(ctx, FindingFilter{}, Page{Size: 1})
		if err != nil || len(fl.Items) == 0 {
			t.Fatalf("findings: %v", err)
		}
		if _, err := s.w.ExecContext(ctx, `UPDATE findings SET kev=1 WHERE vuln_id=?`, fl.Items[0].VulnID); err != nil {
			t.Fatal(err)
		}
		if v, _ := s.ListImages(ctx, ImageFilter{KEV: true}, Page{}); v.Total != 5 {
			t.Errorf("kev after flag: total %d, want 5", v.Total)
		}
	}
	for _, sort := range []string{"severity", "vulns", "kev", "findings"} {
		v, err := s.ListImages(ctx, ImageFilter{}, Page{Sort: sort, Size: 100})
		if err != nil {
			t.Fatalf("sort %s: %v", sort, err)
		}
		prev := -1
		for _, r := range v.Items {
			metric := map[string]int{"severity": r.Score, "vulns": r.Vulns, "kev": r.KEV, "findings": r.Total}[sort]
			if prev >= 0 && metric > prev {
				t.Errorf("sort %s not descending: %+v", sort, v.Items)
			}
			prev = metric
		}
	}
	// First item under severity sort must be a vulnerable image.
	v, _ := s.ListImages(ctx, ImageFilter{}, Page{Sort: "severity", Size: 1})
	if v.Items[0].Score == 0 {
		t.Errorf("severity sort put a score-0 image first")
	}
	// Default order (no sort) must remain descending and honor Order=asc
	// even when vulnerability filters (Vulnerable, KEV, Severity) are active.
	for _, f := range []ImageFilter{
		{Vulnerable: true},
		{KEV: true},
		{Severity: []string{"Critical"}},
	} {
		desc, err := s.ListImages(ctx, f, Page{Size: 100})
		if err != nil || len(desc.Items) < 2 {
			t.Fatalf("desc filter %+v: %v (len=%d)", f, err, len(desc.Items))
		}
		for i := 1; i < len(desc.Items); i++ {
			if desc.Items[i].Repository > desc.Items[i-1].Repository {
				t.Errorf("filter %+v default order not descending: %s after %s", f, desc.Items[i].Repository, desc.Items[i-1].Repository)
			}
		}
		asc, err := s.ListImages(ctx, f, Page{Order: "asc", Size: 100})
		if err != nil || len(asc.Items) != len(desc.Items) {
			t.Fatalf("asc filter %+v: %v", f, err)
		}
		for i := 1; i < len(asc.Items); i++ {
			if asc.Items[i].Repository < asc.Items[i-1].Repository {
				t.Errorf("filter %+v Order=asc not ascending: %s after %s", f, asc.Items[i].Repository, asc.Items[i-1].Repository)
			}
		}
	}
	// Huge page numbers must return an empty page rather than overflowing offset calculation.
	huge, err := s.ListImages(ctx, ImageFilter{}, Page{Page: math.MaxInt, Size: 500})
	if err != nil || huge.Total != 6 || len(huge.Items) != 0 {
		t.Errorf("huge page = %+v, %v; want total=6, empty items", huge, err)
	}
}

// Rootless Podman: every user's engine has its own containers and images, so
// what one of them holds under a reference says nothing about another's.
func TestImageTargetLinkingPerEngine(t *testing.T) {
	for _, listFirst := range []bool{true, false} {
		s := openTest(t)
		ctx := context.Background()
		img := fixture(t, "alpine312.json")
		const repo = "docker.io/library/nginx"
		id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
		ctr := func(name, imageID string) ContainerImage {
			return ContainerImage{Container: name, Ref: "nginx:1.27", Registry: "docker.io", Repository: repo, Tag: "1.27", ImageID: imageID}
		}
		byID := ContainerImage{Container: "alice/by-id", Ref: id("4"), ImageID: id("4")}
		// The agent cuts a name so that the user still fits into 512 bytes.
		longRef := "registry.example/" + strings.Repeat("a", 495)
		long := ContainerImage{Container: "alice/long", Ref: longRef, ImageID: id("5")}
		longTarget := longRef[:504] + " (alice)"
		// bob has root's very image, but nothing of bob's was scanned.
		list := []ContainerImage{ctr("web", id("1")), ctr("alice/web", id("2")), byID, long, ctr("bob/web", id("1"))}
		want := map[string]string{"web": "nginx:1.27", "alice/web": "nginx:1.27 (alice)", "alice/by-id": shortID(id("4")) + " (alice)", "alice/long": longTarget, "bob/web": ""}

		if _, err := s.Heartbeat(ctx, IngestMeta{Host: "pod-1", Kind: "docker"}); err != nil {
			t.Fatal(err)
		}
		if listFirst {
			if err := s.ReplaceHostImages(ctx, "pod-1", list); err != nil {
				t.Fatal(err)
			}
		}
		for _, target := range []string{"nginx:1.27", "nginx:1.27 (alice)", shortID(id("4")) + " (alice)", longTarget} {
			if _, err := s.IngestReport(ctx, IngestMeta{Host: "pod-1", Kind: "docker", Target: target}, img); err != nil {
				t.Fatal(err)
			}
		}
		if !listFirst {
			if err := s.ReplaceHostImages(ctx, "pod-1", list); err != nil {
				t.Fatal(err)
			}
		}
		for container, target := range want {
			var got string
			if err := s.r.QueryRowContext(ctx, `SELECT COALESCE(t.name,'') FROM container_images ci
				LEFT JOIN targets t ON t.id = ci.target_id WHERE ci.container = ?`, container).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != target {
				t.Errorf("list first %v: %s links to %q, want %q", listFirst, container, got, target)
			}
		}
	}
}

// A tag moved, and only one of its containers was started again. The agent then
// names the older image "<ref>@<image ID>". Each container shows the findings
// of its own image, in whatever order things arrive, and what was known about
// the older image under the plain name is not news.
func TestImagesSharingATag(t *testing.T) {
	const known = "2026-01-02T03:04:05Z"
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	rep := *fixture(t, "alpine312.json")
	older, newer := withImage(rep, "sha256:older"), withImage(rep, "sha256:newer")
	newer.Matches = newer.Matches[:3]
	for _, engine := range []string{"", "alice"} {
		for _, listFirst := range []bool{true, false} {
			for _, olderFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("engine %q, list first %v, older first %v", engine, listFirst, olderFirst), func(t *testing.T) {
					s, ctx := openTest(t), t.Context()
					s.SetNotificationsEnabled(true)
					plain, own, prefix := engineTarget("app:1", engine), engineTarget("app:1@"+strings.Repeat("a", 12), engine), ""
					if engine != "" {
						prefix = engine + "/"
					}
					ctr := func(name, ref, imageID string) ContainerImage {
						return ContainerImage{Container: name, Ref: ref, ImageID: imageID}
					}
					ingest := func(target string, rep *grype.Report) {
						t.Helper()
						if _, err := s.IngestReport(ctx, IngestMeta{Host: "h", Kind: "docker", Target: target}, rep); err != nil {
							t.Fatal(err)
						}
					}
					complete := func(targets []string, imgs ...ContainerImage) {
						t.Helper()
						SetOwnTargets(imgs, targets)
						if _, err := s.CompleteRunWithImages(ctx, IngestMeta{Host: "h", Kind: "docker"}, "ok", targets, imgs, nil); err != nil {
							t.Fatal(err)
						}
					}
					links := func(want map[string]string) {
						t.Helper()
						for container, target := range want {
							var got string
							if err := s.r.QueryRowContext(ctx, `SELECT COALESCE(t.name,'') FROM container_images ci
								LEFT JOIN targets t ON t.id = ci.target_id WHERE ci.container = ?`, container).Scan(&got); err != nil {
								t.Fatal(err)
							}
							if got != target {
								t.Errorf("%s links to %q, want %q", container, got, target)
							}
						}
					}

					// The older image alone, under the plain name.
					old := ctr(prefix+"old", "app:1", id("a"))
					ingest(plain, older)
					complete([]string{plain}, old)
					for _, q := range []string{`UPDATE findings SET first_seen = '` + known + `'`, `DELETE FROM notify_pending`} {
						if _, err := s.w.ExecContext(ctx, q); err != nil {
							t.Fatal(err)
						}
					}

					// "same" runs the older image under another name: the agent scans it once.
					// "other" is another engine's, of which nothing was scanned.
					list := []ContainerImage{old, ctr(prefix+"new", "app:1", id("b")), ctr(prefix+"same", "app:stable", id("a")), ctr("bob/old", "app:1", id("a"))}
					if listFirst {
						complete([]string{plain, own}, list...)
					}
					if olderFirst {
						ingest(own, older)
						ingest(plain, newer)
					} else {
						ingest(plain, newer)
						ingest(own, older)
					}
					ingest(plain, newer) // a re-match must not take the containers back
					if !listFirst {
						complete([]string{plain, own}, list...)
					}
					links(map[string]string{prefix + "old": own, prefix + "new": plain, prefix + "same": own, "bob/old": ""})

					var findings, aged, alerts int
					if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(first_seen = ?), 0), (SELECT COUNT(*) FROM notify_pending)
						FROM current_findings WHERE target_name = ?`, known, own).Scan(&findings, &aged, &alerts); err != nil {
						t.Fatal(err)
					}
					if _, all := grype.Normalize(older); findings != len(all) || aged != findings || alerts != 0 {
						t.Errorf("older image: %d findings, %d with their age, %d alerts; want %d, all, 0", findings, aged, alerts, len(all))
					}

					// The older container was started again: only the plain name is left.
					complete([]string{plain}, ctr(prefix+"old", "app:1", id("b")), list[1])
					links(map[string]string{prefix + "old": plain, prefix + "new": plain})
				})
			}
		}
	}
}

// withImage is rep as if it were of the image with this ID.
func withImage(rep grype.Report, id string) *grype.Report {
	rep.Source.Target, _ = json.Marshal(map[string]string{"userInput": "x", "imageID": id})
	return &rep
}

// However an image's target is named from run to run, what is known about the
// image keeps its age and does not alert again; what is new does.
func TestRenamedImageKeepsItsFindings(t *testing.T) {
	const known = "2026-01-02T03:04:05Z"
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	own := func(c string) string { return "app:1@" + strings.Repeat(c, 12) }
	rep := *fixture(t, "alpine312.json")
	image := func(c string, matches []grype.Match) *grype.Report {
		r := withImage(rep, "sha256:config-"+c)
		r.Matches = matches
		return r
	}
	// Three images without a finding in common.
	n := len(rep.Matches) / 3
	reps := map[string]*grype.Report{"a": image("a", rep.Matches[:n]), "b": image("b", rep.Matches[n:2*n]), "c": image("c", rep.Matches[2*n:])}
	found := func(r *grype.Report) int {
		keys := map[string]bool{}
		_, fs := grype.Normalize(r)
		for _, f := range fs {
			keys[fmt.Sprint(f.VulnID, f.PkgName, f.PkgType, f.Location)] = true
		}
		return len(keys)
	}
	type running struct{ image, ref, target string } // image: a key of reps
	run := func(images ...running) []running { return images }
	for name, runs := range map[string][][]running{
		"a newer container comes, goes and comes again": {
			run(running{"a", "app:1", "app:1"}),
			run(running{"a", "app:1", own("a")}, running{"b", "app:1", "app:1"}),
			run(running{"a", "app:1", "app:1"}),
			run(running{"a", "app:1", own("a")}, running{"b", "app:1", "app:1"}),
		},
		"the tag moves on to a third image and back": {
			run(running{"a", "app:1", own("a")}, running{"b", "app:1", "app:1"}),
			run(running{"a", "app:1", own("a")}, running{"b", "app:1", own("b")}, running{"c", "app:1", "app:1"}),
			run(running{"a", "app:1", own("a")}, running{"b", "app:1", own("b")}),
			run(running{"b", "app:1", "app:1"}),
			run(running{"c", "app:1", "app:1"}),
		},
		"the older image has a tag of its own": {
			run(running{"a", "app:stable", "app:stable"}),
			run(running{"a", "app:stable", own("a")}, running{"b", "app:1", "app:1"}),
			run(running{"a", "app:stable", "app:stable"}, running{"b", "app:1", "app:1"}),
		},
	} {
		for _, runFirst := range []bool{false, true} {
			for _, rematches := range []int{0, 2} {
				t.Run(fmt.Sprintf("%s, run ends first %v, %d re-matches", name, runFirst, rematches), func(t *testing.T) {
					s, ctx := openTest(t), t.Context()
					s.SetNotificationsEnabled(true)
					seen := map[string]bool{}
					for i, images := range runs {
						var targets []string
						var list []ContainerImage
						want := 0
						for _, im := range images {
							targets = append(targets, im.target)
							list = append(list, ContainerImage{Container: im.image, Ref: im.ref, ImageID: id(im.image)})
							if !seen[im.image] {
								want += found(reps[im.image])
							}
							seen[im.image] = true
						}
						match := func(first int) {
							for j := range images { // the newest image first
								im := images[len(images)-1-j]
								m := IngestMeta{Host: "h", Kind: "docker", Target: im.target, Source: "server"}
								for range first {
									if _, err := s.IngestReport(ctx, m, reps[im.image]); err != nil {
										t.Fatal(err)
									}
								}
							}
						}
						finish := func() {
							SetOwnTargets(list, targets)
							if _, err := s.CompleteRunWithImages(ctx, IngestMeta{Host: "h", Kind: "docker"}, "ok", targets, list, nil); err != nil {
								t.Fatal(err)
							}
						}
						if runFirst {
							finish()
							match(1 + rematches)
						} else {
							match(1 + rematches)
							finish()
						}
						var alerts, aged int
						if err := s.r.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM notify_pending),
							(SELECT COUNT(DISTINCT vuln_id||pkg_name||pkg_type||location||target_id) FROM current_findings WHERE first_seen <> ?)`, known).Scan(&alerts, &aged); err != nil {
							t.Fatal(err)
						}
						if alerts != want || aged != want {
							t.Errorf("run %d: %d alerts and %d findings with a new age, want %d of both", i+1, alerts, aged, want)
						}
						for _, q := range []string{`UPDATE findings SET first_seen = '` + known + `'`, `DELETE FROM notify_pending`} {
							if _, err := s.w.ExecContext(ctx, q); err != nil {
								t.Fatal(err)
							}
						}
					}
				})
			}
		}
	}
}

// What one image has says nothing about another one, another engine or a
// registry scan that someone added. An earlier image's findings go in a week.
func TestKnownFindingsStayWithTheirImage(t *testing.T) {
	s, ctx := openTest(t), t.Context()
	rep := *fixture(t, "alpine312.json")
	// The source is "server" for agents' uploads too, as the matching job sets it.
	ingest := func(target, kind, image string) *IngestResult {
		t.Helper()
		res, err := s.IngestReport(ctx, IngestMeta{Host: "h", Kind: kind, Target: target, Source: "server"}, withImage(rep, image))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	first := ingest("app:1", "docker", "sha256:a")
	for _, c := range []struct {
		name, target, kind, image string
		known                       bool
	}{
		{"the same image under another tag", "app:2", "docker", "sha256:a", true},
		{"another image", "db:1", "docker", "sha256:b", false},
		{"another engine", "app:1 (alice)", "docker", "sha256:a", false},
		{"a registry scan", "app:3", "central", "sha256:a", false},
	} {
		res := ingest(c.target, c.kind, c.image)
		if got := len(res.NewFindings) == 0; got != c.known || !got && len(res.NewFindings) != res.Findings {
			t.Errorf("%s: %d of %d findings are new, known should be %v", c.name, len(res.NewFindings), res.Findings, c.known)
		}
	}

	// Found while the image had its other name, so known when the first one is back.
	partial, own := *withImage(rep, "sha256:d"), "web:1@"+strings.Repeat("d", 12)
	partial.Matches = partial.Matches[1:]
	for _, step := range []struct {
		target string
		rep    *grype.Report
		isNew  bool
	}{{own, &partial, true}, {"web:1", withImage(rep, "sha256:d"), true}, {own, withImage(rep, "sha256:d"), false}} {
		res, err := s.IngestReport(ctx, IngestMeta{Host: "h", Kind: "docker", Target: step.target, Source: "server"}, step.rep)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(res.NewFindings) > 0; got != step.isNew {
			t.Errorf("%s: %d findings are new, want some: %v", step.target, len(res.NewFindings), step.isNew)
		}
		if _, err := s.w.ExecContext(ctx, `UPDATE targets SET retired_at = ? WHERE id = ?`, now(), res.TargetID); err != nil {
			t.Fatal(err)
		}
	}

	kept := func() (n int) {
		t.Helper()
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(DISTINCT f.scan_id) FROM findings f JOIN scans s ON s.id = f.scan_id
			WHERE s.target_id = ?`, first.TargetID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for range 3 {
		ingest("app:1", "docker", "sha256:a")
	}
	if n := kept(); n != 2 {
		t.Errorf("findings of %d scans of one image are kept, want 2", n)
	}
	for range 3 {
		ingest("app:1", "docker", "sha256:c")
	}
	if n := kept(); n != 3 {
		t.Errorf("findings of %d scans are kept after the tag moved, want 3", n)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE scans SET received_at = ? WHERE image_id = 'sha256:a'`, stamp(time.Now().AddDate(0, 0, -8))); err != nil {
		t.Fatal(err)
	}
	ingest("app:1", "docker", "sha256:c")
	if n := kept(); n != 2 {
		t.Errorf("findings of %d scans are kept after a week, want 2", n)
	}
}

// An image that shares its tag and has no result yet, because its scan failed
// for example, shows none, not that of the image with the tag.
func TestImageWithoutResultShowsNone(t *testing.T) {
	s, ctx := openTest(t), t.Context()
	rep, dir := fixture(t, "alpine312.json"), fixture(t, "app-dir.json")
	own := "app:1@" + strings.Repeat("a", 12)
	list := []ContainerImage{
		{Container: "old", Ref: "app:1", ImageID: "sha256:" + strings.Repeat("a", 64)},
		{Container: "same", Ref: "app:stable", ImageID: "sha256:" + strings.Repeat("a", 64)},
		{Container: "new", Ref: "app:1", ImageID: "sha256:" + strings.Repeat("b", 64)},
	}
	ingest := func(target string, r *grype.Report) {
		t.Helper()
		if _, err := s.IngestReport(ctx, IngestMeta{Host: "h", Kind: "docker", Target: target}, r); err != nil {
			t.Fatal(err)
		}
	}
	links := func(when string, want ...string) {
		t.Helper()
		for i, c := range list {
			var got string
			if err := s.r.QueryRowContext(ctx, `SELECT COALESCE(t.name,'') FROM container_images ci
				LEFT JOIN targets t ON t.id = ci.target_id WHERE ci.container = ?`, c.Container).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != want[i] {
				t.Errorf("%s: %s links to %q, want %q", when, c.Container, got, want[i])
			}
		}
	}
	ingest("app:1", rep)
	SetOwnTargets(list, []string{own, "app:1"})
	if _, err := s.CompleteRunWithImages(ctx, IngestMeta{Host: "h", Kind: "docker"}, "error", nil, list, nil); err != nil {
		t.Fatal(err)
	}
	links("after the run", "", "", "app:1")
	ingest("app:1", rep)
	links("after a match of the other image", "", "", "app:1")
	ingest(own, dir) // its image was deleted: the container's files
	links("after its own match", own, own, "app:1")
}

func TestSplitImageTarget(t *testing.T) {
	digest := "nginx@sha256:" + strings.Repeat("a", 64)
	for target, want := range map[string][3]string{
		"nginx:1":                      {"nginx:1", "", ""},
		"nginx:1 (alice)":              {"nginx:1", "", "alice"},
		"nginx:1@0123456789ab":         {"nginx:1", "0123456789ab", ""},
		"nginx:1@0123456789ab (alice)": {"nginx:1", "0123456789ab", "alice"},
		digest:                         {digest, "", ""},
		digest + "@0123456789ab":       {digest, "0123456789ab", ""},
		"nginx:1@0123456789xy":         {"nginx:1@0123456789xy", "", ""},
		"@0123456789ab":                {"@0123456789ab", "", ""},
		"":                             {"", "", ""},
	} {
		if name, short, label := splitImageTarget(target); [3]string{name, short, label} != want {
			t.Errorf("splitImageTarget(%q) = %q, %q, %q; want %q", target, name, short, label, want)
		}
	}
}

// Root and a user can run the same image on one host. Both scans belong to the
// image: one left out would get fixes for the host's own packages.
func TestImageWithTwoTargetsOnOneHost(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	id := "sha256:" + strings.Repeat("1", 64)
	var targets []int64
	for _, target := range []string{"nginx:1.27", "nginx:1.27 (alice)"} {
		res, err := s.IngestReport(ctx, IngestMeta{Host: "pod-1", Kind: "docker", Target: target}, fixture(t, "alpine312.json"))
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, res.TargetID)
	}
	img := ContainerImage{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: "docker.io/library/nginx", Tag: "1.27", ImageID: id}
	alice := img
	alice.Container = "alice/web"
	if err := s.ReplaceHostImages(ctx, "pod-1", []ContainerImage{img, alice}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	c, err := loadPatchContext(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range targets {
		if len(c.imagesByTarget[id]) != 1 {
			t.Errorf("target %d belongs to %d images, want 1", id, len(c.imagesByTarget[id]))
		}
	}
}

func TestReplaceHostImagesUnknownHost(t *testing.T) {
	if err := openTest(t).ReplaceHostImages(context.Background(), "nobody", nil); err == nil {
		t.Error("unknown host accepted")
	}
}

func TestImageChecks(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.Heartbeat(ctx, IngestMeta{Host: "docker-1", Kind: "docker"}); err != nil {
		t.Fatal(err)
	}
	id := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	const nginx, app, gone = "docker.io/library/nginx", "ghcr.io/x/app", "ghcr.io/x/gone"
	imgs := []ContainerImage{
		{Container: "web", Ref: "nginx:1.27", Registry: "docker.io", Repository: nginx, Tag: "1.27", ImageID: id("1"), RepoDigest: id("a")},
		{Container: "app", Ref: "ghcr.io/x/app:2.0.0@" + id("c"), Registry: "ghcr.io", Repository: app, Tag: "2.0.0", PinnedDigest: id("c"), ImageID: id("2"), RepoDigest: id("c")},
		{Container: "old", Ref: "ghcr.io/x/gone:1", Registry: "ghcr.io", Repository: gone, Tag: "1", ImageID: id("3"), RepoDigest: id("d")},
		{Container: "local", Ref: "mine", Registry: "docker.io", Repository: "docker.io/library/mine", Tag: "latest", ImageID: id("4")},
		{Container: "bare", Ref: "ghcr.io/x/b@" + id("e"), Registry: "ghcr.io", Repository: "ghcr.io/x/b", PinnedDigest: id("e"), ImageID: id("5"), RepoDigest: id("e")},
	}
	if err := s.ReplaceHostImages(ctx, "docker-1", imgs); err != nil {
		t.Fatal(err)
	}
	row := func(repo string) ImageRow {
		t.Helper()
		got, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got.Items {
			if r.Repository == repo {
				return r
			}
		}
		t.Fatalf("no row for %s", repo)
		return ImageRow{}
	}
	save := func(repo, tag string, r registry.Result) {
		t.Helper()
		if err := s.SaveImageCheck(ctx, repo, tag, r); err != nil {
			t.Fatal(err)
		}
	}
	strs := func(v []string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(v, ",")
	}

	// Local builds and bare digests are never checked.
	if got := strs(s.UncheckedImageRepositories(ctx, "docker-1")); got != strings.Join(slices.Sorted(slices.Values([]string{app, nginx, gone})), ",") {
		t.Errorf("unchecked = %s", got)
	}
	if got := strs(s.ImageTags(ctx, nginx)); got != "1.27" {
		t.Errorf("tags = %s", got)
	}

	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("a"), Listed: true})
	if r := row(nginx); r.Status != "current" || r.CheckedAt == "" || r.Drift || r.UpdateSince != "" {
		t.Errorf("current: %+v", r)
	}

	// The tag was pushed again.
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("b"), Listed: true})
	if r := row(nginx); r.Status != "outdated" || !r.Drift || r.UpstreamDigest != id("b") || r.UpdateSince == "" {
		t.Errorf("drift: %+v", r)
	}
	if _, err := s.w.ExecContext(ctx, `UPDATE image_upstream_digests SET first_seen = CASE digest WHEN ? THEN '2025-12-01T00:00:00Z' ELSE '2026-01-01T00:00:00Z' END`, id("a")); err != nil {
		t.Fatal(err)
	}
	// A rate limit keeps the last good result and says why it is old.
	save(nginx, "1.27", registry.Result{Outcome: registry.RateLimited, Error: "rate limited by the registry"})
	if r := row(nginx); r.Status != "outdated" || r.CheckError == "" || r.UpstreamDigest != id("b") {
		t.Errorf("rate limited: %+v", r)
	}
	// The same digest again keeps its first-seen time; a newer tag is older
	// news only once it has been seen for longer.
	save(nginx, "1.27", registry.Result{Outcome: registry.OK, Digest: id("b"), Newest: "1.29", NewestInMajor: "", Listed: true})
	if r := row(nginx); r.UpdateSince != "2026-01-01T00:00:00Z" || r.NewestTag != "1.29" || r.CheckError != "" {
		t.Errorf("since: %+v", r)
	}

	// Pinned, and the tag was rebuilt. Without its platforms nothing is claimed.
	if got, err := s.ImagePins(ctx, app); err != nil || len(got) != 1 || !slices.Equal(got["2.0.0"], []string{id("c")}) {
		t.Errorf("pins = %v, %v", got, err)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Listed: true})
	if r := row(app); r.Status != "unchecked" || r.Drift {
		t.Errorf("pin, platforms not read: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Listed: true, Error: "could not compare the pinned build: no"})
	if r := row(app); r.Status != "error" || r.Drift || r.CheckError == "" {
		t.Errorf("pin, platforms failed: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Platforms: id("f") + "," + id("9"), Listed: true})
	if r := row(app); r.Status != "outdated" || !r.Drift || r.UpstreamDigest != id("f") || r.UpdateSince == "" {
		t.Errorf("pinned to an older build: %+v", r)
	}
	// The platforms of an unchanged digest stay known when a read fails.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Listed: true, Error: "could not compare the pinned build: no"})
	if r := row(app); r.Status != "outdated" || !r.Drift {
		t.Errorf("platforms kept: %+v", r)
	}
	// Pinned to one platform of the build the tag points at: the same release.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("8"), Platforms: id("8") + "," + id("c"), Listed: true})
	if r := row(app); r.Status != "current" || r.Drift || r.UpdateSince != "" {
		t.Errorf("pinned to one platform: %+v", r)
	}
	// Then the tag moves on: the update counts from there, not from the first
	// digest ever seen.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("7"), Platforms: id("7") + "," + id("6"), Listed: true})
	if _, err := s.w.ExecContext(ctx, `UPDATE image_upstream_digests SET first_seen = CASE digest WHEN ? THEN '2026-01-01T00:00:00Z' WHEN ? THEN '2026-01-10T00:00:00Z' ELSE '2026-02-10T00:00:00Z' END WHERE repository = ?`, id("f"), id("8"), app); err != nil {
		t.Fatal(err)
	}
	if r := row(app); r.Status != "outdated" || !r.Drift || r.UpdateSince != "2026-02-10T00:00:00Z" {
		t.Errorf("platform pin, tag moved: %+v", r)
	}
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f"), Newest: "3.0.0", NewestInMajor: "2.1.0", Listed: true})
	if _, err := s.w.ExecContext(ctx, `UPDATE image_upstream SET newest_since='2026-02-01T00:00:00Z' WHERE repository=?`, app); err != nil {
		t.Fatal(err)
	}
	// The tag list could not be read this time: the newer tags stay.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("f")})
	if r := row(app); r.Status != "outdated" || r.NewestTag != "3.0.0" || r.NewestInMajor != "2.1.0" || r.UpdateSince != "2026-02-01T00:00:00Z" {
		t.Errorf("newer tag: %+v", r)
	}
	// Once current again, the time goes.
	save(app, "2.0.0", registry.Result{Outcome: registry.OK, Digest: id("c"), Listed: true})
	if r := row(app); r.Status != "current" || r.UpdateSince != "" {
		t.Errorf("current again: %+v", r)
	}

	save(gone, "1", registry.Result{Outcome: registry.NotFound, Error: "not found upstream, or it needs credentials"})
	if r := row(gone); r.Status != "not_found" || r.CheckError == "" {
		t.Errorf("not found: %+v", r)
	}
	save(gone, "1", registry.Result{Outcome: registry.Failed, Error: "boom"})
	if r := row(gone); r.Status != "error" {
		t.Errorf("error without data: %+v", r)
	}
	save(gone, "1", registry.Result{Outcome: registry.NotAllowed, Error: "not on the allowlist"})
	if r := row(gone); r.Status != "unchecked" || r.CheckError == "" {
		t.Errorf("not allowed: %+v", r)
	}
	if r := row("docker.io/library/mine"); r.Status != "local" || r.CheckedAt != "" {
		t.Errorf("local: %+v", r)
	}

	if got, err := s.ListImages(ctx, ImageFilter{Status: "outdated"}, Page{Sort: "checked"}); err != nil || got.Total != 1 {
		t.Errorf("outdated filter: %+v, %v", got, err)
	}
	if got := strs(s.UncheckedImageRepositories(ctx, "docker-1")); got != "" {
		t.Errorf("unchecked after checks = %s", got)
	}
	if got := strs(s.DueImageRepositories(ctx, "2000-01-01T00:00:00Z")); got != "" {
		t.Errorf("due long ago = %s", got)
	}
	if got := strs(s.DueImageRepositories(ctx, "")); got != strings.Join(slices.Sorted(slices.Values([]string{app, nginx, gone})), ",") {
		t.Errorf("due (all) = %s", got)
	}
	if last, err := s.LastImageCheck(ctx); err != nil || last == "" {
		t.Errorf("last check = %q, %v", last, err)
	}

	// gone stops running: its check is forgotten.
	if err := s.ReplaceHostImages(ctx, "docker-1", imgs[:2]); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneImageChecks(ctx); err != nil || n != 1 {
		t.Errorf("pruned %d, %v", n, err)
	}
}

func TestCompleteRunWithImagesAtomicSemantics(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	rep := fixture(t, "alpine312.json")
	meta := IngestMeta{Host: "docker-atomic", Kind: "docker"}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-atomic", Kind: "docker", Target: "nginx:1.27"}, rep); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IngestReport(ctx, IngestMeta{Host: "docker-atomic", Kind: "docker", Target: "old:1"}, rep); err != nil {
		t.Fatal(err)
	}

	// 1. Atomic retirement + image linking: old:1 is retired before image linking,
	// so only nginx:1.27 links to a live target.
	imgNginx := ContainerImage{Container: "web", Ref: "nginx:1.27", Registry: "docker.io",
		Repository: "docker.io/library/nginx", Tag: "1.27", ImageID: "sha256:" + strings.Repeat("1", 64)}
	imgOld := ContainerImage{Container: "legacy", Ref: "old:1", Registry: "docker.io",
		Repository: "docker.io/library/old", Tag: "1", ImageID: "sha256:" + strings.Repeat("2", 64)}
	retired, err := s.CompleteRunWithImages(ctx, meta, "ok", []string{"nginx:1.27"}, []ContainerImage{imgNginx, imgOld}, nil)
	if err != nil || retired != 1 {
		t.Fatalf("CompleteRunWithImages = (%d, %v), want (1, nil)", retired, err)
	}
	var linkedLive, linkedRetired int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images WHERE container='web' AND target_id IS NOT NULL`).Scan(&linkedLive); err != nil || linkedLive != 1 {
		t.Fatalf("live container target_id link = %d, %v", linkedLive, err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images WHERE container='legacy' AND target_id IS NOT NULL`).Scan(&linkedRetired); err != nil || linkedRetired != 0 {
		t.Fatalf("retired container target_id link = %d (want 0), err=%v", linkedRetired, err)
	}

	// 2. images == nil leaves existing container_images untouched.
	if _, err := s.CompleteRunWithImages(ctx, meta, "ok", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	var imgCount int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images`).Scan(&imgCount); err != nil || imgCount != 2 {
		t.Fatalf("images after nil imgs = %d, want 2", imgCount)
	}

	// 3. status == "error" (targets == nil) keeps live targets while recording status and replacing images.
	if retired, err := s.CompleteRunWithImages(ctx, meta, "error", nil, []ContainerImage{imgNginx}, nil); err != nil || retired != 0 {
		t.Fatalf("error run = (%d, %v), want (0, nil)", retired, err)
	}
	var status string
	if err := s.r.QueryRowContext(ctx, `SELECT last_run_status FROM hosts WHERE name='docker-atomic'`).Scan(&status); err != nil || status != "error" {
		t.Fatalf("last_run_status = %q (%v), want error", status, err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images`).Scan(&imgCount); err != nil || imgCount != 1 {
		t.Fatalf("images after error run = %d, want 1", imgCount)
	}

	// 4. Mid-transaction image failure rolls back both last_run_status and target retirement.
	if _, err := s.w.ExecContext(ctx, `CREATE TRIGGER fail_img_insert BEFORE INSERT ON container_images BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}
	imgNew := ContainerImage{Container: "brand-new", Ref: "alpine:3.20", Registry: "docker.io",
		Repository: "docker.io/library/alpine", Tag: "3.20", ImageID: "sha256:" + strings.Repeat("3", 64)}
	if _, err := s.CompleteRunWithImages(ctx, meta, "ok", []string{}, []ContainerImage{imgNew}, nil); err == nil {
		t.Fatal("expected CompleteRunWithImages to fail on trigger")
	}
	if _, err := s.w.ExecContext(ctx, `DROP TRIGGER fail_img_insert`); err != nil {
		t.Fatal(err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT last_run_status FROM hosts WHERE name='docker-atomic'`).Scan(&status); err != nil || status != "error" {
		t.Fatalf("last_run_status after rolled-back run = %q, want error (unchanged)", status)
	}
	var liveTargets int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE name='nginx:1.27' AND retired_at IS NULL`).Scan(&liveTargets); err != nil || liveTargets != 1 {
		t.Fatalf("live nginx:1.27 target after rolled-back run = %d, want 1", liveTargets)
	}

	// 5. Non-nil empty images slice clears all host container_images.
	if _, err := s.CompleteRunWithImages(ctx, meta, "ok", nil, []ContainerImage{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM container_images`).Scan(&imgCount); err != nil || imgCount != 0 {
		t.Fatalf("images after empty slice = %d, want 0", imgCount)
	}
}

func TestMigrationV18BackfillsScanDedupCounts(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "v17.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 17; i++ {
		if _, err := raw.Exec(migrations[i]); err != nil {
			t.Fatalf("apply v%d: %v", i+1, err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations(version) VALUES (?)`, i+1); err != nil {
			t.Fatalf("record v%d: %v", i+1, err)
		}
	}
	ts := "2026-04-01T00:00:00Z"
	// Two findings share (vuln_id, pkg_name, pkg_type, location) with different versions/severities/fix states;
	// migration v18 must deduplicate them using MAX(sev_rank) and MAX(fix_state='fixed').
	for _, stmt := range []string{
		`INSERT INTO hosts(id, name, kind, first_seen, last_seen) VALUES (1, 'h1', 'docker', '` + ts + `', '` + ts + `')`,
		`INSERT INTO targets(id, host_id, name, type, latest_scan_id, first_seen, last_scanned) VALUES (10, 1, 'app:1', 'image', 100, '` + ts + `', '` + ts + `')`,
		`INSERT INTO scans(id, target_id, host_id, scanned_at, received_at, high, critical, total, fixable) VALUES (100, 10, 1, '` + ts + `', '` + ts + `', 1, 2, 3, 1)`,
		`INSERT INTO vulns(id, severity, first_seen, updated_at) VALUES ('CVE-DUP', 'Critical', '` + ts + `', '` + ts + `'), ('CVE-OTHER', 'Critical', '` + ts + `', '` + ts + `')`,
		`INSERT INTO findings(scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, location, fix_state, first_seen, is_current) VALUES
			(100, 'CVE-DUP', 'High', 4, 'openssl', '1.0', 'deb', '/usr/lib', 'not-fixed', '` + ts + `', 1),
			(100, 'CVE-DUP', 'Critical', 5, 'openssl', '1.1', 'deb', '/usr/lib', 'fixed', '` + ts + `', 1),
			(100, 'CVE-OTHER', 'Critical', 5, 'curl', '7.0', 'deb', '/usr/bin', 'not-fixed', '` + ts + `', 1)`,
		`INSERT INTO container_images(host_id, container, ref, registry, repository, tag, image_id, repo_digest, target_id, first_seen, last_seen)
			VALUES (1, 'c1', 'app:1', 'docker.io', 'docker.io/library/app', '1', 'sha256:aaa', 'sha256:bbb', 10, '` + ts + `', '` + ts + `')`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("seed %s: %v", stmt, err)
		}
	}
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open(migrate v17->v18): %v", err)
	}
	defer s.Close()

	got, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 10})
	if err != nil || len(got.Items) != 1 {
		t.Fatalf("ListImages = %+v, %v", got, err)
	}
	r := got.Items[0]
	if r.Critical != 2 || r.High != 0 || r.Total != 2 || r.Fixable != 1 || r.Vulns != 2 {
		t.Fatalf("backfilled dedup counts = %+v, want Critical=2 High=0 Total=2 Fixable=1 Vulns=2", r)
	}
	// Ignoring CVE-DUP subtracts its deduplicated finding (Critical=1, Fixable=1, Vulns=1).
	if err := s.SetTriageRule(ctx, "CVE-DUP", TriageScope{Scope: "global"}, "ignored", "test", ""); err != nil {
		t.Fatal(err)
	}
	got, err = s.ListImages(ctx, ImageFilter{}, Page{Size: 10})
	if err != nil || len(got.Items) != 1 {
		t.Fatalf("ListImages after triage = %+v, %v", got, err)
	}
	r = got.Items[0]
	if r.Critical != 1 || r.High != 0 || r.Total != 1 || r.Fixable != 0 || r.Vulns != 1 {
		t.Fatalf("post-triage dedup counts = %+v, want Critical=1 High=0 Total=1 Fixable=0 Vulns=1", r)
	}

	// Simulate a rollback to a pre-v18 binary that inserts a scan leaving
	// dedup_* at 0 while total > 0: imageVulnSQL must fall back to findings
	// instead of silently reporting 0 findings.
	if _, err := s.w.ExecContext(ctx, `UPDATE scans SET dedup_critical=0, dedup_high=0, dedup_medium=0, dedup_low=0, dedup_negligible=0, dedup_unknown=0, dedup_total=0, dedup_fixable=0, dedup_vulns=0 WHERE id=100`); err != nil {
		t.Fatal(err)
	}
	got, err = s.ListImages(ctx, ImageFilter{}, Page{Size: 10})
	if err != nil || len(got.Items) != 1 {
		t.Fatalf("ListImages rollback fallback = %+v, %v", got, err)
	}
	r = got.Items[0]
	if r.Critical != 1 || r.High != 0 || r.Total != 1 || r.Fixable != 0 || r.Vulns != 1 {
		t.Fatalf("rollback fallback counts = %+v, want Critical=1 High=0 Total=1 Fixable=0 Vulns=1", r)
	}
}
