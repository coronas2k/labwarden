package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strconv"
	"time"
)

type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type TopVuln struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	Risk     float64 `json:"risk"`
	EPSS     float64 `json:"epss"`
	KEV      bool    `json:"kev"`
	Hosts    int     `json:"hosts"`
	Packages string  `json:"packages"`
}

type TopHost struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Score int    `json:"score"`
	Counts
}

type Summary struct {
	Findings              Counts      `json:"findings"` // package instances
	Unique                Counts      `json:"unique"`   // distinct vulnerability IDs
	KEV                   int         `json:"kev"`      // distinct known-exploited vulns
	Hosts                 int         `json:"hosts"`
	StaleHosts            int         `json:"stale_hosts"`
	FailingHosts          int         `json:"failing_hosts"`
	Targets               int         `json:"targets"`
	EOLHosts              int         `json:"eol_hosts"`
	EOLTargets            int         `json:"eol_targets"`
	EOLApproachingHosts   int         `json:"eol_approaching_hosts"`
	EOLApproachingTargets int         `json:"eol_approaching_targets"`
	NewLast7d             int         `json:"new_last_7d"`
	Scans24h              int         `json:"scans_24h"`
	LastScan              string      `json:"last_scan"`
	ByFixState            []NameCount `json:"by_fix_state"`
	ByPkgType             []NameCount `json:"by_pkg_type"`
	ByGroup               []NameCount `json:"by_group"`
	ByStatus              []NameCount `json:"by_status"`
	TopVulns              []TopVuln   `json:"top_vulns"`
	TopHosts              []TopHost   `json:"top_hosts"`
	TopPackages           []NameCount `json:"top_packages"`
}

const activeCF = `current_findings WHERE status IN ('open','acknowledged')`

func (s *Store) Summary(ctx context.Context) (*Summary, error) {
	out, _, err := s.SummaryWithETag(ctx)
	return out, err
}

// SummaryWithETag returns the cached Summary paired atomically with its weak ETag.
func (s *Store) SummaryWithETag(ctx context.Context) (*Summary, string, error) {
	return s.summaryCache.get(ctx, s, "s", 60*time.Second, s.computeSummary)
}

func (s *Store) computeSummary(ctx context.Context) (*Summary, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	triage, err := loadActiveTriage(ctx, tx)
	if err != nil {
		return nil, err
	}

	var out Summary
	q := func(query string, dest ...any) error { return tx.QueryRowContext(ctx, query).Scan(dest...) }

	if err := q(`SELECT COUNT(*), COALESCE(SUM(`+hostStatusSQL+`='stale'),0), COALESCE(SUM(`+hostStatusSQL+`='failing'),0) FROM hosts h`,
		&out.Hosts, &out.StaleHosts, &out.FailingHosts); err != nil {
		return nil, err
	}
	var last sql.NullString
	if err := q(`SELECT (SELECT COUNT(*) FROM targets WHERE retired_at IS NULL),
		(SELECT COUNT(*) FROM scans WHERE received_at >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 day')),
		(SELECT MAX(received_at) FROM scans)`, &out.Targets, &out.Scans24h, &last); err != nil {
		return nil, err
	}
	out.LastScan = last.String

	lifecycle, err := eolOverviewQ(ctx, tx)
	if err != nil {
		return nil, err
	}
	out.EOLHosts, out.EOLTargets = lifecycle.expired()
	out.EOLApproachingHosts = len(lifecycle.Hosts) - out.EOLHosts
	out.EOLApproachingTargets = len(lifecycle.Targets) - out.EOLTargets

	// Single sequential scan over current findings replaces nine separate scans
	// through the current_findings view.
	weekAgo := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	fRows, err := tx.QueryContext(ctx, `SELECT f.vuln_id, f.sev_rank, f.pkg_name, f.pkg_type,
		f.fix_state, f.kev, f.first_seen >= ?, t.id, h.id, h.grp
		FROM findings f
		JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
		JOIN hosts h ON h.id = t.host_id
		WHERE f.is_current = 1`, weekAgo)
	if err != nil {
		return nil, err
	}
	type uniqueAgg struct {
		maxRank int
		fixable bool
		kev     bool
	}
	type freshKey struct {
		vulnID, pkgName string
		hostID          int64
	}
	type pkgVulnKey struct {
		pkgName, vulnID string
	}
	byFix := map[string]int{}
	byPkgType := map[string]int{}
	byGroup := map[string]int{}
	byStatus := map[string]int{}
	uniqueVulns := make(map[string]uniqueAgg, 4096)
	freshSet := map[freshKey]struct{}{}
	pkgVulnSeen := make(map[pkgVulnKey]struct{}, 4096)
	pkgVulnCount := map[string]int{}

	f := &out.Findings
	for fRows.Next() {
		var vid, pkgName, pkgType, fixState, grp string
		var rank int
		var kev, isFresh bool
		var tid, hid int64
		if err := fRows.Scan(&vid, &rank, &pkgName, &pkgType, &fixState, &kev, &isFresh, &tid, &hid, &grp); err != nil {
			fRows.Close()
			return nil, err
		}
		status := resolveTriage(triage, vid, tid, hid, grp)
		byStatus[status]++
		if status != "open" && status != "acknowledged" {
			continue
		}
		f.Total++
		switch rank {
		case 5:
			f.Critical++
		case 4:
			f.High++
		case 3:
			f.Medium++
		case 2:
			f.Low++
		case 1:
			f.Negligible++
		case 0:
			f.Unknown++
		}
		fixed := fixState == "fixed"
		if fixed {
			f.Fixable++
		}
		byFix[fixState]++
		byPkgType[pkgType]++
		byGroup[grp]++

		ua, ok := uniqueVulns[vid]
		if !ok || rank > ua.maxRank {
			ua.maxRank = rank
		}
		ua.fixable = ua.fixable || fixed
		ua.kev = ua.kev || kev
		uniqueVulns[vid] = ua

		if isFresh {
			freshSet[freshKey{vid, pkgName, hid}] = struct{}{}
		}
		pk := pkgVulnKey{pkgName, vid}
		if _, seen := pkgVulnSeen[pk]; !seen {
			pkgVulnSeen[pk] = struct{}{}
			pkgVulnCount[pkgName]++
		}
	}
	if err := fRows.Err(); err != nil {
		fRows.Close()
		return nil, err
	}
	fRows.Close()

	out.NewLast7d = len(freshSet)
	u := &out.Unique
	u.Total = len(uniqueVulns)
	for _, ua := range uniqueVulns {
		switch ua.maxRank {
		case 5:
			u.Critical++
		case 4:
			u.High++
		case 3:
			u.Medium++
		case 2:
			u.Low++
		case 1:
			u.Negligible++
		case 0:
			u.Unknown++
		}
		if ua.fixable {
			u.Fixable++
		}
		if ua.kev {
			out.KEV++
		}
	}

	out.ByFixState = sortedNameCounts(byFix, 0)
	out.ByPkgType = sortedNameCounts(byPkgType, 10)
	out.ByGroup = sortedNameCounts(byGroup, 10)
	out.ByStatus = sortedNameCounts(byStatus, 0)
	out.TopPackages = sortedNameCounts(pkgVulnCount, 10)

	// Top 10 active vulns ordered by v.risk DESC, MAX(cf.sev_rank) DESC.
	out.TopVulns = []TopVuln{}
	if len(uniqueVulns) > 0 {
		type rankedVuln struct {
			tv      TopVuln
			maxRank int
		}
		var top []rankedVuln
		vRows, err := tx.QueryContext(ctx, `SELECT id, severity, risk, epss, kev FROM vulns`)
		if err != nil {
			return nil, err
		}
		better := func(a, b rankedVuln) int {
			if c := cmp.Compare(b.tv.Risk, a.tv.Risk); c != 0 {
				return c
			}
			if c := cmp.Compare(b.maxRank, a.maxRank); c != 0 {
				return c
			}
			return cmp.Compare(a.tv.ID, b.tv.ID)
		}
		for vRows.Next() {
			var tv TopVuln
			if err := vRows.Scan(&tv.ID, &tv.Severity, &tv.Risk, &tv.EPSS, &tv.KEV); err != nil {
				vRows.Close()
				return nil, err
			}
			ua, ok := uniqueVulns[tv.ID]
			if !ok {
				continue
			}
			cand := rankedVuln{tv: tv, maxRank: ua.maxRank}
			if len(top) < 10 {
				top = append(top, cand)
				if len(top) == 10 {
					slices.SortFunc(top, better)
				}
			} else if better(cand, top[9]) < 0 {
				top[9] = cand
				slices.SortFunc(top, better)
			}
		}
		if err := vRows.Err(); err != nil {
			vRows.Close()
			return nil, err
		}
		vRows.Close()
		slices.SortFunc(top, better)

		if len(top) > 0 {
			ids := make([]string, len(top))
			for i, rv := range top {
				ids[i] = rv.tv.ID
			}
			var w where
			w.in("cf.vuln_id", ids)
			dRows, err := tx.QueryContext(ctx, `SELECT cf.vuln_id, COUNT(DISTINCT cf.host_id), GROUP_CONCAT(DISTINCT cf.pkg_name)
				FROM current_findings cf`+w.sql()+` AND cf.status IN ('open','acknowledged') GROUP BY cf.vuln_id`, w.args...)
			if err != nil {
				return nil, err
			}
			type detail struct {
				hosts int
				pkgs  string
			}
			details := make(map[string]detail, len(top))
			for dRows.Next() {
				var id, pkgs string
				var hosts int
				if err := dRows.Scan(&id, &hosts, &pkgs); err != nil {
					dRows.Close()
					return nil, err
				}
				details[id] = detail{hosts: hosts, pkgs: pkgs}
			}
			if err := dRows.Err(); err != nil {
				dRows.Close()
				return nil, err
			}
			dRows.Close()
			for _, rv := range top {
				if d, ok := details[rv.tv.ID]; ok {
					rv.tv.Hosts = d.hosts
					rv.tv.Packages = d.pkgs
				}
				out.TopVulns = append(out.TopVulns, rv.tv)
			}
		}
	}

	hosts, err := listHostsQ(ctx, tx, HostFilter{}, Page{Page: 1, Size: 8, Sort: "score", Order: "desc"}, false)
	if err != nil {
		return nil, err
	}
	out.TopHosts = []TopHost{}
	for _, h := range hosts.Items {
		if h.Total == 0 {
			continue
		}
		out.TopHosts = append(out.TopHosts, TopHost{ID: h.ID, Name: h.Name, Score: h.Score, Counts: h.Counts})
	}
	return &out, nil
}

func sortedNameCounts(m map[string]int, limit int) []NameCount {
	out := make([]NameCount, 0, len(m))
	for name, count := range m {
		out = append(out, NameCount{Name: name, Count: count})
	}
	slices.SortFunc(out, func(a, b NameCount) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

type DailyStat struct {
	Day string `json:"day"`
	Counts
	Hosts int `json:"hosts"`
	KEV   int `json:"kev"`
}

func (s *Store) Trends(ctx context.Context, days int) ([]DailyStat, error) {
	if days < 1 || days > 365 {
		days = 30
	}
	// Best-effort non-blocking refresh: if housekeeping already holds dailyMu or
	// the single writer is saturated, serve cached stats_daily rows immediately.
	rctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	s.tryRefreshDailyIfDirty(rctx)
	cancel()
	rows, err := s.r.QueryContext(ctx, `SELECT day, critical, high, medium, low, negligible, unknown, total, fixable, hosts, kev
		FROM stats_daily WHERE day >= date('now', ?) ORDER BY day`, "-"+strconv.Itoa(days)+" days")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DailyStat{}
	for rows.Next() {
		var d DailyStat
		if err := rows.Scan(&d.Day, &d.Critical, &d.High, &d.Medium, &d.Low, &d.Negligible, &d.Unknown, &d.Total,
			&d.Fixable, &d.Hosts, &d.KEV); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
