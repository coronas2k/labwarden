package store

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// refListVulns is ListVulns as it was before it ranked first and read the page
// after: one grouped query over the old view's rows, with the catalog joined to every
// finding. Reference for TestListVulnsMatchesReference.
func refListVulns(ctx context.Context, s *Store, f FindingFilter, p Page) (*List[VulnRow], error) {
	p.norm()
	out := &List[VulnRow]{Items: []VulnRow{}, Page: p.Page, Size: p.Size}
	var w where
	if q := like(f.Q); f.Q != "" {
		w.add(`(cf.vuln_id LIKE ? ESCAPE '\' OR cf.pkg_name LIKE ? ESCAPE '\' OR cf.host_name LIKE ? ESCAPE '\' OR cf.target_name LIKE ? ESCAPE '\' OR v.aliases LIKE ? ESCAPE '\' OR v.description LIKE ? ESCAPE '\')`,
			q, q, q, q, q, q)
	}
	w.in("cf.severity", normSeverities(f.Severity))
	rest := f
	rest.Q, rest.Severity = "", nil
	rest.applyFor(&w, true)
	base := ` FROM ref_findings cf JOIN vulns v ON v.id = cf.vuln_id` + w.sql() + ` GROUP BY v.id`
	if err := s.w.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1`+base+`)`, w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	rows, err := s.w.QueryContext(ctx, `SELECT v.id, v.severity, substr(v.description,1,300), v.aliases, v.cvss_score, v.epss, v.epss_pct, v.kev, v.risk,
		COUNT(DISTINCT cf.host_id), COALESCE(GROUP_CONCAT(DISTINCT cf.host_name),''), COUNT(*), SUM(cf.status IN ('open','acknowledged')),
		GROUP_CONCAT(DISTINCT cf.pkg_name), MAX(cf.fix_state='fixed'), MIN(cf.first_seen),
		CASE WHEN COUNT(DISTINCT cf.status) = 1 THEN MIN(cf.status) ELSE
		COALESCE((SELECT status FROM triage_rules t WHERE t.vuln_id=v.id AND t.scope='global' AND `+activeNow+`),'open') END`+
		base+p.orderBy(vulnSorts, "severity", "v.epss DESC, v.risk DESC, v.id")+p.limit(), w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r VulnRow
		if err := rows.Scan(&r.ID, &r.Severity, &r.Description, &r.Aliases, &r.CVSS, &r.EPSS, &r.EPSSPct, &r.KEV, &r.Risk,
			&r.Hosts, &r.HostNames, &r.Instances, &r.Open, &r.Packages, &r.Fixable, &r.FirstSeen, &r.Status); err != nil {
			return nil, err
		}
		r.HostNames, r.Packages = sortedCSV(r.HostNames), sortedCSV(r.Packages)
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}

func sortedCSV(s string) string {
	l := strings.Split(s, ",")
	slices.Sort(l)
	return strings.Join(l, ",")
}

// triageRuleSets are how many places get a triage rule: one in every so many.
var triageRuleSets = []struct {
	name  string
	every int
}{{"no rules", 0}, {"few rules", 40}, {"many rules", 2}}

// findingPlace is a vulnerability on a target.
type findingPlace struct {
	vuln         string
	host, target int64
	grp          string
}

func findingPlaces(t *testing.T, s *Store) []findingPlace {
	t.Helper()
	ctx := t.Context()
	var places []findingPlace
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT vuln_id, host_id, target_id, grp FROM current_findings ORDER BY 1,2,3`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var p findingPlace
		if err := rows.Scan(&p.vuln, &p.host, &p.target, &p.grp); err != nil {
			t.Fatal(err)
		}
		places = append(places, p)
	}
	rows.Close()
	return places
}

// setTriageRules replaces all triage rules with a mix of scopes, statuses and
// expiry times.
func setTriageRules(t *testing.T, s *Store, places []findingPlace, name string, every int) {
	t.Helper()
	ctx := t.Context()
	if _, err := s.w.ExecContext(ctx, `DELETE FROM triage_rules`); err != nil {
		t.Fatal(err)
	}
	if every == 0 {
		return
	}
	statuses := []string{"ignored", "acknowledged", "false_positive", "open"}
	expiries := []any{nil, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), time.Now().Add(time.Hour).UTC().Format(time.RFC3339), nil, nil}
	n := 0
	for i := 0; i < len(places); i += every {
		p := places[i]
		for scope, key := range map[string][3]any{"global": {0, 0, ""}, "group": {0, 0, p.grp}, "host": {0, p.host, ""}, "target": {p.target, 0, ""}} {
			// Leave some scopes out, so that every one of them wins somewhere.
			if h := i/every + len(scope); h%3 == 0 {
				continue
			}
			n++
			if _, err := s.w.ExecContext(ctx, `INSERT OR IGNORE INTO triage_rules(vuln_id,scope,target_id,host_id,grp,status,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'','')`,
				p.vuln, scope, key[0], key[1], key[2], statuses[(i/every+2*len(scope))%4], expiries[(i/every+len(scope))%5]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n < 4 {
		t.Fatalf("%s: only %d rules", name, n)
	}
}

// TestListVulnsMatchesReference compares the triage view and ListVulns with
// what they replaced, under no, a few and very many rules of every scope.
func TestListVulnsMatchesReference(t *testing.T) {
	ctx := t.Context()
	s, _ := benchSmall.open(t)
	defer s.Close()

	// The previous view, as migration 16 created it.
	m := migrations[15]
	m = m[strings.Index(m, "CREATE VIEW current_findings AS"):strings.Index(m, "CREATE VIEW current_findings_raw")]
	if _, err := s.w.ExecContext(ctx, strings.Replace(m, "current_findings", "ref_view", 1)+`CREATE TABLE ref_findings AS SELECT * FROM ref_view`); err != nil {
		t.Fatal(err)
	}

	places := findingPlaces(t, s)
	filters := map[string]FindingFilter{
		"active": {}, "all": {Status: "all"}, "open": {Status: "open"}, "ignored": {Status: "ignored"}, "false positive": {Status: "false_positive"},
		"severities": {Severity: []string{"critical", "High"}}, "no such severity": {Severity: []string{"nope"}},
		"search id": {Q: "cve-2024-0000"}, "search package": {Q: "libdemo1"}, "search host": {Q: "HOST-1"}, "search target": {Q: "demo/app"},
		"search text": {Q: "e", Severity: []string{"Medium"}}, "search wildcard": {Q: "%"}, "search nothing": {Q: "no such thing"},
		"fixed": {Fix: "fixed"}, "host": {HostID: places[0].host}, "target": {TargetID: places[len(places)-1].target, Status: "all"},
		"group": {Groups: []string{"group-1"}}, "type": {PkgType: "deb,npm"}, "kev": {KEV: true}, "new": {NewDays: 7},
		"vulnerability": {VulnID: places[0].vuln, Status: "all"},
	}
	compared, found := 0, 0
	for _, rules := range triageRuleSets {
		setTriageRules(t, s, places, rules.name, rules.every)
		// Read the old view once: with many rules it takes seconds each time.
		if _, err := s.w.ExecContext(ctx, `DELETE FROM ref_findings; INSERT INTO ref_findings SELECT * FROM ref_view`); err != nil {
			t.Fatal(err)
		}
		var differ int
		if err := s.w.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT * FROM (SELECT * FROM current_findings EXCEPT SELECT * FROM ref_findings)
			UNION ALL SELECT * FROM (SELECT * FROM ref_findings EXCEPT SELECT * FROM current_findings))`).Scan(&differ); err != nil || differ > 0 {
			t.Fatalf("%s: %d findings differ between the views (%v)", rules.name, differ, err)
		}
		for name, f := range filters {
			for _, sort := range []string{"severity", "id", "cvss", "risk", "hosts", "places", "seen", "package"} {
				for _, p := range []Page{{Size: 20}, {Page: 2, Size: 7, Order: "asc"}, {Page: 900, Size: 50}} {
					p.Sort = sort
					got, err := s.ListVulns(ctx, f, p)
					if err != nil {
						t.Fatal(err)
					}
					want, err := refListVulns(ctx, s, f, p)
					if err != nil {
						t.Fatal(err)
					}
					compared++
					found += len(want.Items)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("%s, %s, %+v:\n got %s\nwant %s", rules.name, name, p, fmt.Sprintf("%+v", got), fmt.Sprintf("%+v", want))
					}
				}
			}
		}
	}
	if found == 0 {
		t.Fatal("no filter matched anything")
	}
	t.Logf("%d lists, %d rows", compared, found)
}

// refHostCountsSQL and refImageVulnSQL are hostCountsSQL and imageVulnSQL as
// they were before they read stored scan totals, and each target only once.
const refHostCountsSQL = `
	SELECT host_id,
	  SUM(severity='Critical') c, SUM(severity='High') h, SUM(severity='Medium') m, SUM(severity='Low') l,
	  SUM(severity='Negligible') n, SUM(severity='Unknown') u, COUNT(*) t, SUM(fix_state='fixed') f,
	  COUNT(DISTINCT CASE WHEN kev=1 THEN vuln_id END) k
	FROM current_findings WHERE status IN ('open','acknowledged') GROUP BY host_id`

// refHostTargetsSQL is the count of HostTargets before the same change, printed
// like a TargetRow's name, whether it is retired, and Counts.
const refHostTargetsSQL = `SELECT printf('%s%s {%d %d %d %d %d %d %d %d}', t.name, iif(t.retired_at IS NULL,'false','true'),
	COALESCE(SUM(cf.severity='Critical'),0), COALESCE(SUM(cf.severity='High'),0), COALESCE(SUM(cf.severity='Medium'),0),
	COALESCE(SUM(cf.severity='Low'),0), COALESCE(SUM(cf.severity='Negligible'),0), COALESCE(SUM(cf.severity='Unknown'),0),
	COUNT(cf.id), COALESCE(SUM(cf.fix_state='fixed'),0))
	FROM targets t LEFT JOIN current_findings cf ON cf.target_id = t.id AND cf.status IN ('open','acknowledged')
	WHERE t.host_id=? GROUP BY t.id`

const refImageVulnSQL = `SELECT repository, tag, pinned_digest, gkey,
	SUM(sev_rank=5) c, SUM(sev_rank=4) h, SUM(sev_rank=3) m, SUM(sev_rank=2) l,
	SUM(sev_rank=1) n, SUM(sev_rank=0) u, COUNT(*) t, SUM(fixable) f,
	COUNT(DISTINCT vuln_id) vulns, COUNT(DISTINCT CASE WHEN kev=1 THEN vuln_id END) kev
	FROM (SELECT ci.repository, ci.tag, ci.pinned_digest,
	    CASE WHEN ci.repo_digest = '' THEN ci.image_id ELSE ci.repo_digest END AS gkey,
	    cf.vuln_id, cf.pkg_name, cf.pkg_type, cf.location,
	    MAX(cf.sev_rank) sev_rank, MAX(cf.kev) kev, MAX(cf.fix_state='fixed') fixable
	  FROM container_images ci JOIN hosts h ON h.id = ci.host_id
	  JOIN current_findings cf ON cf.target_id = ci.target_id AND cf.status IN ('open','acknowledged')%s
	  GROUP BY ci.repository, ci.tag, ci.pinned_digest, gkey, cf.vuln_id, cf.pkg_name, cf.pkg_type, cf.location)
	GROUP BY repository, tag, pinned_digest, gkey`

func TestHostAndImageCountsMatchReference(t *testing.T) {
	ctx := t.Context()
	s, scans := benchSmall.open(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	host := func(m IngestMeta) IngestMeta { m.Target = ""; return m }
	last, other := scans[len(scans)-1], scans[len(scans)-2]

	// A target that is retired, one that came back after that, and one whose
	// latest scan was recorded without a match.
	gone, back, kept := other, other, last
	gone.meta.Target, back.meta.Target, kept.meta.Target = "gone:1", "back:1", "kept:1"
	kept.meta.SBOMSHA = strings.Repeat("a", 64)
	for _, scan := range []benchScan{gone, back, kept} {
		if _, err := s.IngestReport(ctx, scan.meta, scan.rep); err != nil {
			t.Fatal(err)
		}
	}
	var names []string
	rows, err := s.r.QueryContext(ctx, `SELECT t.name FROM targets t JOIN hosts h ON h.id=t.host_id WHERE h.name=? AND t.name NOT IN ('gone:1','back:1')`, back.meta.Host)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	rows.Close()
	if n, err := s.CompleteRun(ctx, host(back.meta), "ok", names); err != nil || n != 2 {
		t.Fatalf("retired %d targets, want 2 (%v)", n, err)
	}
	if _, err := s.IngestReport(ctx, back.meta, back.rep); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE scans SET grype_version='1', db_built='2026-12-01T00:00:00Z' WHERE id=(SELECT latest_scan_id FROM targets WHERE name='kept:1')`)
	if res, err := s.RecordUnchanged(ctx, kept.meta, "1", "2026-12-01T00:00:00Z"); err != nil || res == nil {
		t.Fatalf("not recorded as unchanged: %+v, %v", res, err)
	}

	// Beside the fleet's own containers: one image on several targets and
	// hosts, a local build, a container without a target and one per odd target.
	exec(`INSERT INTO container_images(host_id, container, ref, registry, repository, tag, image_id, repo_digest, target_id, first_seen, last_seen)
		SELECT host_id, 'shared-'||id, 'r/shared:1', 'r', 'r/shared', '1', 'sha256:s', 'sha256:d', id, '', '' FROM targets WHERE retired_at IS NULL
		UNION ALL SELECT host_id, 'local-'||id, 'local:1', 'r', 'r/local', '1', 'sha256:l'||(id%2), '', id, '', '' FROM targets WHERE retired_at IS NULL
		UNION ALL SELECT host_id, 'none-'||id, 'none:1', 'r', 'r/none', '1', 'sha256:n', 'sha256:n', NULL, '', '' FROM targets`)

	read := func(q string, args ...any) []string {
		t.Helper()
		rows, err := s.r.QueryContext(ctx, q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		var out []string
		for rows.Next() {
			row, dest := make([]any, len(cols)), make([]any, len(cols))
			for i := range row {
				dest[i] = &row[i]
			}
			if err := rows.Scan(dest...); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprint(row...))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return out
	}
	images := map[string][]any{
		"": nil, " WHERE ci.host_id = ?": {1}, " WHERE ci.registry = ?": {"r"}, " WHERE (ci.repository LIKE ? OR h.name LIKE ?)": {"%shared%", "host-1"},
	}
	places := findingPlaces(t, s)
	for _, rules := range triageRuleSets {
		setTriageRules(t, s, places, rules.name, rules.every)
		// A host without active findings may have a row of zeros now.
		got, want := read(`SELECT * FROM (`+hostCountsSQL+`) WHERE t > 0`), read(refHostCountsSQL)
		if len(want) != benchSmall.hosts || !slices.Equal(got, want) {
			t.Errorf("%s, hosts:\n got %q\nwant %q", rules.name, got, want)
		}
		for id := range int64(benchSmall.hosts) {
			targets, err := s.HostTargets(ctx, id+1)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range targets {
				got = append(got, fmt.Sprint(r.Name, r.RetiredAt != "", r.Counts))
			}
			slices.Sort(got)
			want := read(refHostTargetsSQL, id+1)
			if len(want) == 0 || !slices.Equal(got, want) {
				t.Errorf("%s, targets of host %d:\n got %q\nwant %q", rules.name, id+1, got, want)
			}
		}
		for cond, args := range images {
			got, want := read(strings.Replace(imageVulnSQL, "%s", cond, 1), args...), read(strings.Replace(refImageVulnSQL, "%s", cond, 1), args...)
			if len(want) == 0 || !slices.Equal(got, want) {
				t.Errorf("%s, images%s:\n got %q\nwant %q", rules.name, cond, got, want)
			}
		}
		// Verify ListImages's Go-side aggregation (loadImageVulnsTx) matches refImageVulnSQL.
		imgList, err := s.ListImages(ctx, ImageFilter{}, Page{Size: 500})
		if err != nil {
			t.Fatal(err)
		}
		var gotList []string
		for _, r := range imgList.Items {
			if r.Total == 0 {
				continue
			}
			gkey := r.Digest
			if gkey == "" {
				gkey = r.ImageID
			}
			gotList = append(gotList, fmt.Sprint(r.Repository, r.Tag, r.PinnedDigest, gkey,
				r.Critical, r.High, r.Medium, r.Low, r.Negligible, r.Unknown,
				r.Total, r.Fixable, r.Vulns, r.KEV))
		}
		slices.Sort(gotList)
		wantList := read(strings.Replace(refImageVulnSQL, "%s", "", 1))
		if len(wantList) == 0 || !slices.Equal(gotList, wantList) {
			t.Errorf("%s, ListImages vs refImageVulnSQL:\n got %q\nwant %q", rules.name, gotList, wantList)
		}
	}

	// With everything triaged away, both pages show zeros.
	exec(`DELETE FROM triage_rules`)
	exec(`INSERT INTO triage_rules(vuln_id,scope,status,created_at,updated_at) SELECT id,'global','ignored','','' FROM vulns`)
	hosts, err := s.ListHosts(ctx, HostFilter{}, Page{})
	if err != nil || len(hosts.Items) != benchSmall.hosts {
		t.Fatalf("hosts = %+v, %v", hosts, err)
	}
	for _, h := range hosts.Items {
		if h.Counts != (Counts{}) || h.Score != 0 || h.KEV != 0 {
			t.Errorf("%s has %+v, score %d, kev %d with every finding ignored", h.Name, h.Counts, h.Score, h.KEV)
		}
	}
}
