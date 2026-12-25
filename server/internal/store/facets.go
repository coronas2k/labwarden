package store

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"time"
)

// FacetBucket is one (name, distinct-vulnerability-count) entry for Findings filters.
type FacetBucket struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// FindingsQueues holds distinct active-vulnerability counts for the left rail queues.
type FindingsQueues struct {
	Needs   int `json:"needs"`
	KEV     int `json:"kev"`
	Fresh7d int `json:"fresh_7d"`
	Fixable int `json:"fixable"`
	NoFix   int `json:"no_fix"`
}

// FindingsFacets is returned by GET /api/v1/findings/facets.
type FindingsFacets struct {
	DataVersion uint64         `json:"data_version"`
	TotalVulns  int            `json:"total_vulns"`
	Queues      FindingsQueues `json:"queues"`
	Severity    map[string]int `json:"severity"`
	FixState    map[string]int `json:"fix_state"`
	PkgType     []FacetBucket  `json:"pkg_type"`
	Group       []FacetBucket  `json:"group"`
}

type statusFacetSlice struct {
	severity map[string]int
	fixState map[string]int
	pkgType  []FacetBucket
	group    []FacetBucket
}

type facetsSnapshot struct {
	gen        uint64
	totalVulns int
	queues     FindingsQueues
	byStatus   map[string]statusFacetSlice
}

type facetAccum struct {
	sev   map[string]map[string]struct{}
	fix   map[string]map[string]struct{}
	eco   map[string]map[string]struct{}
	group map[string]map[string]struct{}
}

func newFacetAccum() *facetAccum {
	return &facetAccum{
		sev:   map[string]map[string]struct{}{},
		fix:   map[string]map[string]struct{}{},
		eco:   map[string]map[string]struct{}{},
		group: map[string]map[string]struct{}{},
	}
}

func addFacetSet(m map[string]map[string]struct{}, key, vid string) {
	s, ok := m[key]
	if !ok {
		s = map[string]struct{}{}
		m[key] = s
	}
	s[vid] = struct{}{}
}

func (a *facetAccum) add(vid, sev, fixState, pkgType, group string) {
	addFacetSet(a.sev, sev, vid)
	addFacetSet(a.fix, fixState, vid)
	if pkgType != "" {
		addFacetSet(a.eco, pkgType, vid)
	}
	if group != "" {
		addFacetSet(a.group, group, vid)
	}
}

func (a *facetAccum) finalize() statusFacetSlice {
	sev := make(map[string]int, len(a.sev))
	for k, s := range a.sev {
		sev[k] = len(s)
	}
	fix := make(map[string]int, len(a.fix))
	for k, s := range a.fix {
		fix[k] = len(s)
	}
	ecos := make([]FacetBucket, 0, len(a.eco))
	for k, s := range a.eco {
		ecos = append(ecos, FacetBucket{Name: k, Count: len(s)})
	}
	sort.Slice(ecos, func(i, j int) bool {
		if ecos[i].Count != ecos[j].Count {
			return ecos[i].Count > ecos[j].Count
		}
		return ecos[i].Name < ecos[j].Name
	})
	groups := make([]FacetBucket, 0, len(a.group))
	for k, s := range a.group {
		groups = append(groups, FacetBucket{Name: k, Count: len(s)})
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	return statusFacetSlice{severity: sev, fixState: fix, pkgType: ecos, group: groups}
}

var validFacetStatuses = map[string]bool{
	"active":         true,
	"all":            true,
	"open":           true,
	"acknowledged":   true,
	"ignored":        true,
	"false_positive": true,
}

type activeTriageMap struct {
	global map[string]string
	group  map[[2]string]string
	host   map[triageIDKey]string
	target map[triageIDKey]string
}

type triageIDKey struct {
	vulnID string
	id     int64
}

func loadActiveTriage(ctx context.Context, tx *sql.Tx) (*activeTriageMap, error) {
	m := &activeTriageMap{
		global: map[string]string{},
		group:  map[[2]string]string{},
		host:   map[triageIDKey]string{},
		target: map[triageIDKey]string{},
	}
	rows, err := tx.QueryContext(ctx, `SELECT vuln_id, scope, host_id, target_id, grp, status FROM triage_rules WHERE `+activeNow)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var vid, scope, grp, status string
		var hid, tid int64
		if err := rows.Scan(&vid, &scope, &hid, &tid, &grp, &status); err != nil {
			return nil, err
		}
		switch scope {
		case "global":
			m.global[vid] = status
		case "group":
			m.group[[2]string{vid, grp}] = status
		case "host":
			m.host[triageIDKey{vid, hid}] = status
		case "target":
			m.target[triageIDKey{vid, tid}] = status
		}
	}
	return m, rows.Err()
}

func resolveTriage(m *activeTriageMap, vulnID string, targetID, hostID int64, grp string) string {
	if st, ok := m.target[triageIDKey{vulnID, targetID}]; ok {
		return st
	}
	if st, ok := m.host[triageIDKey{vulnID, hostID}]; ok {
		return st
	}
	if st, ok := m.group[[2]string{vulnID, grp}]; ok {
		return st
	}
	if st, ok := m.global[vulnID]; ok {
		return st
	}
	return "open"
}

func (m *activeTriageMap) active(vulnID string, targetID, hostID int64, grp string) bool {
	st := resolveTriage(m, vulnID, targetID, hostID, grp)
	return st == "open" || st == "acknowledged"
}

func (s *Store) getFacetsSnapshot(ctx context.Context) (*facetsSnapshot, string, error) {
	return s.facetsCache.get(ctx, s, "f", 5*time.Minute, s.computeFacetsSnapshot)
}

func (s *Store) computeFacetsSnapshot(ctx context.Context) (*facetsSnapshot, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return buildFacetsSnapshot(ctx, tx, s.DataVersion())
}

func buildFacetsSnapshot(ctx context.Context, tx *sql.Tx, gen uint64) (*facetsSnapshot, error) {
	triage, err := loadActiveTriage(ctx, tx)
	if err != nil {
		return nil, err
	}

	rows, err := tx.QueryContext(ctx, `SELECT f.vuln_id, f.severity, f.pkg_type, f.fix_state, f.kev, f.first_seen,
		t.id, h.id, h.grp
		FROM findings f
		JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
		JOIN hosts h ON h.id = t.host_id
		WHERE f.is_current = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	weekAgo := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	allVulns := map[string]struct{}{}
	needs := map[string]struct{}{}
	kevSet := map[string]struct{}{}
	fresh := map[string]struct{}{}
	fixable := map[string]struct{}{}
	noFix := map[string]struct{}{}

	accums := map[string]*facetAccum{
		"all":            newFacetAccum(),
		"active":         newFacetAccum(),
		"open":           newFacetAccum(),
		"acknowledged":   newFacetAccum(),
		"ignored":        newFacetAccum(),
		"false_positive": newFacetAccum(),
	}

	for rows.Next() {
		var vid, sev, pkgType, fixState, firstSeen, grp string
		var kev bool
		var tid, hid int64
		if err := rows.Scan(&vid, &sev, &pkgType, &fixState, &kev, &firstSeen, &tid, &hid, &grp); err != nil {
			return nil, err
		}
		status := resolveTriage(triage, vid, tid, hid, grp)
		sevLow := strings.ToLower(sev)

		allVulns[vid] = struct{}{}
		accums["all"].add(vid, sevLow, fixState, pkgType, grp)
		if a, ok := accums[status]; ok {
			a.add(vid, sevLow, fixState, pkgType, grp)
		}
		if status == "open" || status == "acknowledged" {
			accums["active"].add(vid, sevLow, fixState, pkgType, grp)
			needs[vid] = struct{}{}
			if kev {
				kevSet[vid] = struct{}{}
			}
			if firstSeen >= weekAgo {
				fresh[vid] = struct{}{}
			}
			if fixState == "fixed" {
				fixable[vid] = struct{}{}
			} else {
				noFix[vid] = struct{}{}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	byStatus := make(map[string]statusFacetSlice, len(accums))
	for k, a := range accums {
		byStatus[k] = a.finalize()
	}

	return &facetsSnapshot{
		gen:        gen,
		totalVulns: len(allVulns),
		queues: FindingsQueues{
			Needs:   len(needs),
			KEV:     len(kevSet),
			Fresh7d: len(fresh),
			Fixable: len(fixable),
			NoFix:   len(noFix),
		},
		byStatus: byStatus,
	}, nil
}

// FindingsFacets returns cached queue counts and status-scoped distinct-vulnerability facet counts.
func (s *Store) FindingsFacets(ctx context.Context, status string) (*FindingsFacets, error) {
	out, _, err := s.FindingsFacetsWithETag(ctx, status)
	return out, err
}

// FindingsFacetsWithETag returns FindingsFacets paired atomically with the weak ETag of its cached snapshot.
func (s *Store) FindingsFacetsWithETag(ctx context.Context, status string) (*FindingsFacets, string, error) {
	if !validFacetStatuses[status] {
		status = "active"
	}
	snap, etag, err := s.getFacetsSnapshot(ctx)
	if err != nil {
		return nil, "", err
	}
	sl := snap.byStatus[status]
	return &FindingsFacets{
		DataVersion: snap.gen,
		TotalVulns:  snap.totalVulns,
		Queues:      snap.queues,
		Severity:    sl.severity,
		FixState:    sl.fixState,
		PkgType:     sl.pkgType,
		Group:       sl.group,
	}, etag, nil
}
