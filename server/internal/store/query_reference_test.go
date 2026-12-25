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

	type place struct {
		vuln         string
		host, target int64
		grp          string
	}
	var places []place
	rows, err := s.r.QueryContext(ctx, `SELECT DISTINCT vuln_id, host_id, target_id, grp FROM current_findings ORDER BY 1,2,3`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var p place
		if err := rows.Scan(&p.vuln, &p.host, &p.target, &p.grp); err != nil {
			t.Fatal(err)
		}
		places = append(places, p)
	}
	rows.Close()

	setRules := func(name string, every int) {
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
	for _, rules := range []struct {
		name  string
		every int
	}{{"no rules", 0}, {"few rules", 40}, {"many rules", 2}} {
		setRules(rules.name, rules.every)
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
