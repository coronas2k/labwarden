package store

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coronas2k/labwarden/server/internal/grype"
)

// benchFleet sizes the synthetic fleet behind BenchmarkStore. Every value it
// produces is made up, and the same sizes always give the same fleet.
type benchFleet struct {
	hosts       int // each host has one filesystem target, the rest are images
	targets     int
	kernelVulns int // catalog entries of the linux-kernel package
	vulns       int // catalog entries of all other packages
	packages    int
	perTarget   int // findings per target besides its kernels
}

var (
	// About 52k current findings of 19k vulnerabilities on 40 targets.
	benchFull  = benchFleet{hosts: 6, targets: 40, kernelVulns: 4000, vulns: 15000, packages: 900, perTarget: 1075}
	benchSmall = benchFleet{hosts: 2, targets: 6, kernelVulns: 60, vulns: 200, packages: 24, perTarget: 50}
)

const benchKernelVuln = "CVE-2024-00000"

type benchPackage struct {
	name, typ, purl, location string
	versions                  []string
	vulns                     []grype.Vulnerability
}

// benchScan is one target's report with what the agent sends beside it.
type benchScan struct {
	meta IngestMeta
	rep  *grype.Report
}

func (f benchFleet) scans() []benchScan {
	rng := rand.New(rand.NewPCG(1, 2))
	kernel, packages := f.catalog(rng)
	scans := make([]benchScan, f.targets)
	for t := range scans {
		host := t % f.hosts
		m := IngestMeta{Host: fmt.Sprintf("host-%d", host), Kind: "docker", Group: fmt.Sprintf("group-%d", host%2),
			OS: "Debian GNU/Linux 12 (bookworm)", Arch: "amd64", AgentVersion: "0.0.0", IntervalSec: 21600, RunID: "bench"}
		rep := &grype.Report{Distro: grype.Distro{Name: "debian", Version: "12"}}
		rep.Descriptor.Name, rep.Descriptor.Version = "grype", "0.0.0"
		if t < f.hosts {
			m.Target, rep.Source.Type = "/", "directory"
		} else {
			m.Target, rep.Source.Type = benchImageRef(t), "image"
		}
		rep.Source.Target, _ = json.Marshal(m.Target)

		// Host 0 keeps two kernels installed and host 1 one: a few packages
		// with thousands of findings, each with fixes in several series.
		for k, version := range []string{"6.1.20", "6.6.30", "6.12.4"} {
			if t != k/2 {
				continue
			}
			for i, v := range kernel {
				if i == 0 || rng.IntN(4) > 0 {
					rep.Matches = append(rep.Matches, benchMatch(v, "linux-kernel", version, "linux-kernel",
						"pkg:generic/linux-kernel@"+version, "/boot/vmlinuz-"+version))
				}
			}
		}

		// The target's own share of the packages comes first, so that every
		// vulnerability is found somewhere; the rest of the quota is shared.
		var order []int
		for p := t; p < len(packages); p += f.targets {
			order = append(order, p)
		}
		for _, p := range rng.Perm(len(packages)) {
			if p%f.targets != t {
				order = append(order, p)
			}
		}
		left := f.perTarget
		for _, p := range order {
			pkg := packages[p]
			version := pkg.versions[rng.IntN(len(pkg.versions))]
			for _, v := range pkg.vulns[:min(left, len(pkg.vulns))] {
				rep.Matches = append(rep.Matches, benchMatch(v, pkg.name, version, pkg.typ,
					strings.Replace(pkg.purl, "VERSION", version, 1), pkg.location))
				left--
			}
			if left == 0 {
				break
			}
		}
		scans[t] = benchScan{meta: m, rep: rep}
	}
	return scans
}

// catalog returns the kernel's vulnerabilities and the other packages, a few
// of which have most of the vulnerabilities.
func (f benchFleet) catalog(rng *rand.Rand) ([]grype.Vulnerability, []benchPackage) {
	kernel := make([]grype.Vulnerability, f.kernelVulns)
	for i := range kernel {
		v := benchVuln(rng, fmt.Sprintf("CVE-2024-%05d", i),
			"In the Linux kernel, the following vulnerability has been resolved:\n\ndriver-%d: fix a use after free in the release path", i)
		if v.Fix.State = "not-fixed"; rng.IntN(10) > 0 {
			v.Fix.State = "fixed"
			for _, series := range []string{"5.15", "6.1", "6.6", "6.12"} {
				if rng.IntN(4) > 0 {
					v.Fix.Versions = append(v.Fix.Versions, fmt.Sprintf("%s.%d", series, 31+rng.IntN(150)))
				}
			}
			v.Fix.Versions = append(v.Fix.Versions, fmt.Sprintf("6.%d", 13+rng.IntN(5)))
		}
		kernel[i] = v
	}

	packages := make([]benchPackage, f.packages)
	for i := range packages {
		p := &packages[i]
		if i%3 < 2 {
			p.name, p.typ, p.location = fmt.Sprintf("libdemo%d", i), "deb", "/var/lib/dpkg/status"
			p.purl = fmt.Sprintf("pkg:deb/debian/%s@VERSION?arch=amd64&distro=debian-12&upstream=demo-src-%d", p.name, i/6)
			for r := range 3 {
				p.versions = append(p.versions, fmt.Sprintf("1:2.%d.1-%d+deb12u1", i%20, r+1))
			}
		} else {
			p.typ = []string{"npm", "python", "go-module"}[i/3%3]
			p.name = fmt.Sprintf("demo-%s-%d", p.typ, i)
			p.location = "/app/" + p.name
			p.purl = fmt.Sprintf("pkg:%s/%s@VERSION", p.typ, p.name)
			for r := range 3 {
				p.versions = append(p.versions, fmt.Sprintf("%d.%d.0", 1+i%4, r))
			}
		}
	}
	for i := range f.vulns {
		// Squaring skews the choice towards the first packages.
		at := rng.Float64()
		n := int(at * at * float64(f.packages))
		if i < f.packages {
			n = i // no package without a vulnerability
		}
		p := &packages[n]
		v := benchVuln(rng, fmt.Sprintf("CVE-2025-%05d", i),
			"A flaw was found in demo component %d.  Crafted input can crash the process", i)
		switch x := rng.IntN(100); {
		case p.typ != "deb" && x < 90:
			v.Fix.State = "fixed"
			v.Fix.Versions = []string{fmt.Sprintf("%d.%d.%d", 1+n%4, 3+rng.IntN(6), rng.IntN(5))}
			if rng.IntN(3) == 0 {
				v.Fix.Versions = append(v.Fix.Versions, fmt.Sprintf("%d.0.%d", 2+n%4, rng.IntN(5)))
			}
		case p.typ == "deb" && x < 55:
			v.Fix.State = "fixed"
			v.Fix.Versions = []string{fmt.Sprintf("1:2.%d.1-%d+deb12u%d", n%20, 3+rng.IntN(3), 1+rng.IntN(8))}
		case x < 95:
			v.Fix.State = "not-fixed"
		default:
			v.Fix.State = "wont-fix"
		}
		p.vulns = append(p.vulns, v)
	}
	return kernel, packages
}

func benchVuln(rng *rand.Rand, id, summary string, n int) grype.Vulnerability {
	severity, score := "Low", 3.1
	switch x := rng.IntN(100); {
	case x < 4:
		severity, score = "Critical", 9.8
	case x < 30:
		severity, score = "High", 7.5
	case x < 78:
		severity, score = "Medium", 5.5
	case x < 85:
		severity, score = "Negligible", 0
	}
	v := grype.Vulnerability{ID: id, Severity: severity, Namespace: "demo:distro:debian:12",
		DataSource: "https://example.com/" + id, URLs: []string{"https://example.com/advisory/" + id},
		Description: fmt.Sprintf(summary, n) + ".\n\n" + strings.Repeat("More detail about the affected code path. ", 1+rng.IntN(12)),
		EPSS:        []grype.EPSS{{CVE: id, EPSS: rng.Float64() * rng.Float64(), Percentile: rng.Float64()}},
		CWEs:        []grype.CWE{{CWE: fmt.Sprintf("CWE-%d", 20+rng.IntN(900))}},
		Risk:        rng.Float64() * score * 10}
	cvss := grype.CVSS{Version: "3.1", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
	cvss.Metrics.BaseScore = score
	v.CVSS = []grype.CVSS{cvss}
	if rng.IntN(200) == 0 {
		v.KnownExploited = []grype.KEV{{CVE: id}}
	}
	return v
}

func benchMatch(v grype.Vulnerability, name, version, typ, purl, location string) grype.Match {
	return grype.Match{Vulnerability: v, Artifact: grype.Artifact{Name: name, Version: version, Type: typ, PURL: purl,
		Locations: []grype.Location{{Path: location}}}}
}

func benchImageRef(t int) string { return fmt.Sprintf("registry.example.com/demo/app-%d:1.%d", t, t%5) }

// open stores the fleet through the normal ingest path, with one earlier scan
// per target, one container per image (every third image runs twice) and two
// triage rules.
func (f benchFleet) open(tb testing.TB) (*Store, []benchScan) {
	tb.Helper()
	ctx := tb.Context()
	path := filepath.Join(tb.TempDir(), "bench.db")
	s, err := Open(path)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })

	scans := f.scans()
	names, images := make([][]string, f.hosts), make([][]ContainerImage, f.hosts)
	for round := range 2 {
		for t, scan := range scans {
			res, err := s.IngestReport(ctx, scan.meta, scan.rep)
			if err != nil {
				tb.Fatal(err)
			}
			if round > 0 {
				sha := fmt.Sprintf("bench-sbom-%04d", t)
				if err := s.SetTargetSBOM(ctx, res.TargetID, sha, 1024, scan.meta); err != nil {
					tb.Fatal(err)
				}
				seen := make(map[[4]string]struct{}, len(scan.rep.Matches))
				pkgs := make([]PackageEntry, 0, len(scan.rep.Matches)/4+40)
				for _, m := range scan.rep.Matches {
					loc := ""
					if len(m.Artifact.Locations) > 0 {
						loc = m.Artifact.Locations[0].Path
					}
					k := [4]string{m.Artifact.Name, m.Artifact.Version, m.Artifact.Type, loc}
					if _, dup := seen[k]; dup {
						continue
					}
					seen[k] = struct{}{}
					pkgs = append(pkgs, PackageEntry{
						Name: m.Artifact.Name, Version: m.Artifact.Version,
						Type: m.Artifact.Type, PURL: m.Artifact.PURL, Location: loc,
					})
				}
				for c := range 40 {
					pkgs = append(pkgs, PackageEntry{
						Name: fmt.Sprintf("clean-pkg-%02d", c), Version: fmt.Sprintf("1.%d.0", (t+c)%5),
						Type: "deb", PURL: fmt.Sprintf("pkg:deb/debian/clean-pkg-%02d@1.%d.0", c, (t+c)%5),
						Location: "/var/lib/dpkg/status",
					})
				}
				if _, err := s.ReplaceTargetPackages(ctx, res.TargetID, sha, pkgs); err != nil {
					tb.Fatal(err)
				}
				continue
			}
			h := t % f.hosts
			names[h] = append(names[h], scan.meta.Target)
			if t < f.hosts {
				continue
			}
			for c := range 1 + b2i(t%3 == 0) {
				images[h] = append(images[h], ContainerImage{Container: fmt.Sprintf("app-%d-%d", t, c), Ref: benchImageRef(t),
					Registry: "registry.example.com", Repository: fmt.Sprintf("registry.example.com/demo/app-%d", t),
					Tag: fmt.Sprintf("1.%d", t%5), ImageID: fmt.Sprintf("sha256:%064x", t), RepoDigest: fmt.Sprintf("sha256:%064x", 1000+t)})
			}
		}
	}
	for h := range f.hosts {
		m := scans[h].meta
		m.Target = ""
		if _, err := s.CompleteRunWithImages(ctx, m, "ok", names[h], images[h], nil); err != nil {
			tb.Fatal(err)
		}
	}
	var hostID int64
	if err := s.r.QueryRowContext(ctx, `SELECT id FROM hosts WHERE name='host-0'`).Scan(&hostID); err != nil {
		tb.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, "CVE-2025-00000", TriageScope{Scope: "global"}, "ignored", "bench", ""); err != nil {
		tb.Fatal(err)
	}
	if err := s.SetTriageRule(ctx, benchKernelVuln, TriageScope{Scope: "host", HostID: hostID}, "acknowledged", "bench", ""); err != nil {
		tb.Fatal(err)
	}

	// Query plans depend on planner statistics, and a connection keeps those
	// it opened with: collect them all, then reopen.
	if _, err := s.w.ExecContext(ctx, `ANALYZE`); err != nil {
		tb.Fatal(err)
	}
	if err := s.Close(); err != nil {
		tb.Fatal(err)
	}
	if s, err = Open(path); err != nil {
		tb.Fatal(err)
	}
	return s, scans
}

// benchOps are the reads behind the dashboard's pages. Each returns how many
// rows it got. "cold" reads drop the generation caches first, as every ingest
// does; the rest are not cached at all, except for the "cached" ones.
var benchOps = []struct {
	name string
	run  func(ctx context.Context, s *Store) (int, error)
}{
	{"patch/cold", func(ctx context.Context, s *Store) (int, error) {
		s.bumpGen()
		p, err := s.Patch(ctx, 0, "")
		if err != nil {
			return 0, err
		}
		return len(p.Fixes), nil
	}},
	{"patch/cached", func(ctx context.Context, s *Store) (int, error) {
		p, err := s.Patch(ctx, 0, "")
		if err != nil {
			return 0, err
		}
		return len(p.Fixes), nil
	}},
	{"summary/cold", func(ctx context.Context, s *Store) (int, error) {
		s.bumpGen()
		_, err := s.Summary(ctx)
		return 1, err
	}},
	{"metrics/cold", func(ctx context.Context, s *Store) (int, error) {
		s.bumpGen()
		m, err := s.MetricsSnapshot(ctx)
		if err != nil {
			return 0, err
		}
		return m.Targets, nil
	}},
	{"metrics/cached", func(ctx context.Context, s *Store) (int, error) {
		m, err := s.MetricsSnapshot(ctx)
		if err != nil {
			return 0, err
		}
		return m.Targets, nil
	}},
	{"facets/cold", func(ctx context.Context, s *Store) (int, error) {
		s.bumpGen()
		_, err := s.FindingsFacets(ctx, "all")
		return 1, err
	}},
	{"vulnerability/cold", func(ctx context.Context, s *Store) (int, error) {
		s.bumpGen()
		return benchVulnDetail(ctx, s)
	}},
	{"vulnerability/cached", benchVulnDetail},
	{"vulnerabilities", benchVulns(FindingFilter{}, "severity")},
	{"vulnerabilities/risk", benchVulns(FindingFilter{}, "risk")},
	{"vulnerabilities/critical", benchVulns(FindingFilter{Severity: []string{"Critical"}}, "severity")},
	{"vulnerabilities/search", benchVulns(FindingFilter{Q: "libdemo1"}, "severity")},
	{"findings", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListFindings(ctx, FindingFilter{}, Page{Size: 100})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"hosts", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListHosts(ctx, HostFilter{}, Page{Size: 500})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"host", func(ctx context.Context, s *Store) (int, error) {
		h, err := s.GetHost(ctx, 1)
		if err != nil {
			return 0, err
		}
		l, err := s.HostTargets(ctx, h.ID)
		return len(l), err
	}},
	{"images", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 500})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"rollup/hosts", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListVulnHosts(ctx, FindingFilter{}, Page{Size: 100})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"rollup/locations", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListVulnLocations(ctx, FindingFilter{}, Page{Size: 100})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"rollup/packages", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListVulnPackages(ctx, FindingFilter{}, Page{Size: 100})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"packages", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListPackages(ctx, PackageFilter{}, Page{Size: 100})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"packages/vulnerable", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListPackages(ctx, PackageFilter{Vulnerable: true}, Page{Size: 100})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
	{"packages/vulns-sort", func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListPackages(ctx, PackageFilter{}, Page{Size: 100, Sort: "vulns", Order: "desc"})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}},
}

func benchVulns(f FindingFilter, sort string) func(context.Context, *Store) (int, error) {
	return func(ctx context.Context, s *Store) (int, error) {
		l, err := s.ListVulns(ctx, f, Page{Size: 100, Sort: sort})
		if err != nil {
			return 0, err
		}
		return len(l.Items), nil
	}
}

// benchVulnDetail reads one vulnerability as the API's getVuln does.
func benchVulnDetail(ctx context.Context, s *Store) (int, error) {
	v, err := s.GetVuln(ctx, benchKernelVuln)
	if err != nil {
		return 0, err
	}
	affected, err := s.ListFindings(ctx, FindingFilter{VulnID: v.ID, Status: "all"}, Page{Size: 500, Sort: "host", Order: "asc"})
	if err != nil {
		return 0, err
	}
	if _, err := s.VulnDetailMeta(ctx, v.ID, v.Status); err != nil {
		return 0, err
	}
	if _, err := s.VulnTriageRules(ctx, v.ID); err != nil {
		return 0, err
	}
	_, err = s.PatchVulnInfo(ctx, v.ID)
	return len(affected.Items), err
}

// BenchmarkStore times the dashboard's reads, and one unchanged scan, on the
// full synthetic fleet. See docs/development/testing.md for how to compare
// two versions of the code.
func BenchmarkStore(b *testing.B) {
	s, scans := benchFull.open(b)
	for _, op := range benchOps {
		b.Run(op.name, func(b *testing.B) {
			b.ReportAllocs()
			if _, err := op.run(b.Context(), s); err != nil { // fill the page cache
				b.Fatal(err)
			}
			for b.Loop() {
				if _, err := op.run(b.Context(), s); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	// Last, because they write.
	b.Run("ingest/skipped", func(b *testing.B) {
		b.ReportAllocs()
		const version, built = "0.0.0", "2026-01-02T03:04:05Z"
		scan := scans[len(scans)-1]
		scan.meta.SBOMSHA = strings.Repeat("a", 64)
		rep := *scan.rep
		rep.Descriptor.Version, rep.Descriptor.DB.Built = version, built
		if _, err := s.IngestReport(b.Context(), scan.meta, &rep); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if res, err := s.RecordUnchanged(b.Context(), scan.meta, version, built); err != nil || res == nil {
				b.Fatal(res, err)
			}
		}
	})
	b.Run("ingest/unchanged", func(b *testing.B) {
		b.ReportAllocs()
		scan := scans[len(scans)-1]
		for b.Loop() {
			if _, err := s.IngestReport(b.Context(), scan.meta, scan.rep); err != nil {
				b.Fatal(err)
			}
		}
	})
	// Shared images: pair 5 image targets with 5 others across hosts so the
	// multi-target branch of imageVulnSQL runs with full ANALYZE statistics.
	b.Run("images/shared", func(b *testing.B) {
		b.ReportAllocs()
		ctx := b.Context()
		for i := range 5 {
			a, dst := benchFull.hosts+i, benchFull.hosts+5+i
			if _, err := s.w.ExecContext(ctx, `UPDATE container_images
				SET repository = ?, tag = ?, repo_digest = ?
				WHERE repository = ?`,
				fmt.Sprintf("registry.example.com/demo/app-%d", a), fmt.Sprintf("1.%d", a%5), fmt.Sprintf("sha256:%064x", 1000+a),
				fmt.Sprintf("registry.example.com/demo/app-%d", dst)); err != nil {
				b.Fatal(err)
			}
		}
		if _, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 500}); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 500}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// TestBenchFleet keeps the benchmarks working: go test compiles them but does
// not run them.
func TestBenchFleet(t *testing.T) {
	ctx := t.Context()
	s, scans := benchSmall.open(t)
	again := benchSmall.scans()
	a, _ := json.Marshal(scans[0].rep)
	b, _ := json.Marshal(again[0].rep)
	if string(a) != string(b) {
		t.Error("the same sizes gave a different fleet")
	}

	var findings, vulns, earlier, linked int
	if err := s.r.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM findings WHERE is_current = 1),
		(SELECT COUNT(DISTINCT vuln_id) FROM findings WHERE is_current = 1),
		(SELECT COUNT(*) FROM findings WHERE is_current = 0),
		(SELECT COUNT(*) FROM container_images WHERE target_id IS NOT NULL)`).Scan(&findings, &vulns, &earlier, &linked); err != nil {
		t.Fatal(err)
	}
	want := 0
	for _, scan := range scans {
		want += len(scan.rep.Matches)
	}
	if findings != want || earlier != want {
		t.Errorf("findings: %d current and %d earlier, want %d of each", findings, earlier, want)
	}
	if all := benchSmall.kernelVulns + benchSmall.vulns; vulns < all*9/10 {
		t.Errorf("%d of %d vulnerabilities are found on a target", vulns, all)
	}
	if linked == 0 {
		t.Error("no container is linked to its image's target")
	}
	for _, op := range benchOps {
		if n, err := op.run(ctx, s); err != nil || n == 0 {
			t.Errorf("%s: %d rows, err %v", op.name, n, err)
		}
	}
}
