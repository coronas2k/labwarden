package store

import (
	"cmp"
	"context"
	"database/sql"
	"math/bits"
	"slices"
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

type facetInterner struct {
	idx   map[string]int
	names []string
}

func newFacetInterner(capHint int) facetInterner {
	return facetInterner{idx: make(map[string]int, capHint), names: make([]string, 0, capHint)}
}

func (f *facetInterner) intern(s string) int {
	if i, ok := f.idx[s]; ok {
		return i
	}
	i := len(f.names)
	f.idx[s] = i
	f.names = append(f.names, s)
	return i
}

// Compact per-vulnerability facet bitmasks: 80 bytes per distinct vuln (zero
// heap allocations up to 64 distinct ecosystems/groups; rare indices >= 64
// spill into an external map on the builder).
type vulnFacetBits struct {
	sev    [4]uint8
	fix    [4]uint8
	eco    [4]uint64
	group  [4]uint64
	queues uint8
}

var facetSevByRank = [6]string{"unknown", "negligible", "low", "medium", "high", "critical"}

var facetStatusIndex = map[string]int{
	"open":           0,
	"acknowledged":   1,
	"ignored":        2,
	"false_positive": 3,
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

	weekAgo := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	rows, err := tx.QueryContext(ctx, `SELECT f.vuln_id, f.sev_rank, f.pkg_type, f.fix_state, f.kev, f.first_seen >= ?,
		t.id, h.id, h.grp
		FROM findings f
		JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
		JOIN hosts h ON h.id = t.host_id
		WHERE f.is_current = 1`, weekAgo)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	fixNames := newFacetInterner(8)
	ecoNames := newFacetInterner(16)
	grpNames := newFacetInterner(16)
	vulnIdx := make(map[string]int, 4096)
	vstats := make([]vulnFacetBits, 0, 4096)
	type extraKey struct {
		vi int
		si int
	}
	var fixExtra, ecoExtra, grpExtra map[extraKey][]int
	addExtra := func(m *map[extraKey][]int, vi, si, idx int) {
		if *m == nil {
			*m = map[extraKey][]int{}
		}
		k := extraKey{vi, si}
		if !slices.Contains((*m)[k], idx) {
			(*m)[k] = append((*m)[k], idx)
		}
	}

	const (
		qNeeds = 1 << iota
		qKEV
		qFresh
		qFixable
		qNoFix
	)

	for rows.Next() {
		var vid, pkgType, fixState, grp string
		var rank int
		var kev, isFresh bool
		var tid, hid int64
		if err := rows.Scan(&vid, &rank, &pkgType, &fixState, &kev, &isFresh, &tid, &hid, &grp); err != nil {
			return nil, err
		}
		status := resolveTriage(triage, vid, tid, hid, grp)
		vi, ok := vulnIdx[vid]
		if !ok {
			vi = len(vstats)
			vulnIdx[vid] = vi
			vstats = append(vstats, vulnFacetBits{})
		}
		vs := &vstats[vi]
		si := 0
		if status != "open" {
			if idx, ok := facetStatusIndex[status]; ok {
				si = idx
			}
		}
		if rank < 0 || rank > 5 {
			rank = 0
		}
		vs.sev[si] |= 1 << uint(rank)
		if fi := fixNames.intern(fixState); fi < 8 {
			vs.fix[si] |= 1 << uint(fi)
		} else {
			addExtra(&fixExtra, vi, si, fi)
		}
		if pkgType != "" {
			if ei := ecoNames.intern(pkgType); ei < 64 {
				vs.eco[si] |= 1 << uint(ei)
			} else {
				addExtra(&ecoExtra, vi, si, ei)
			}
		}
		if grp != "" {
			if gi := grpNames.intern(grp); gi < 64 {
				vs.group[si] |= 1 << uint(gi)
			} else {
				addExtra(&grpExtra, vi, si, gi)
			}
		}
		if si < 2 {
			vs.queues |= qNeeds
			if kev {
				vs.queues |= qKEV
			}
			if isFresh {
				vs.queues |= qFresh
			}
			if fixState == "fixed" {
				vs.queues |= qFixable
			} else {
				vs.queues |= qNoFix
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var queues FindingsQueues
	type tally struct {
		sev   [6]int
		fix   []int
		eco   []int
		group []int
	}
	// Indices 0..3: open, acknowledged, ignored, false_positive; 4: active; 5: all.
	var tallies [6]tally
	for i := range tallies {
		tallies[i] = tally{
			fix:   make([]int, len(fixNames.names)),
			eco:   make([]int, len(ecoNames.names)),
			group: make([]int, len(grpNames.names)),
		}
	}
	countBits64 := func(mask uint64, counts []int) {
		for ; mask != 0; mask &= mask - 1 {
			counts[bits.TrailingZeros64(mask)]++
		}
	}
	countBits8 := func(mask uint8, counts []int) {
		for ; mask != 0; mask &= mask - 1 {
			counts[bits.TrailingZeros8(mask)]++
		}
	}
	for i := range vstats {
		vs := &vstats[i]
		if vs.queues&qNeeds != 0 {
			queues.Needs++
		}
		if vs.queues&qKEV != 0 {
			queues.KEV++
		}
		if vs.queues&qFresh != 0 {
			queues.Fresh7d++
		}
		if vs.queues&qFixable != 0 {
			queues.Fixable++
		}
		if vs.queues&qNoFix != 0 {
			queues.NoFix++
		}
		for si := range 4 {
			countBits8(vs.sev[si], tallies[si].sev[:])
			countBits8(vs.fix[si], tallies[si].fix)
			countBits64(vs.eco[si], tallies[si].eco)
			countBits64(vs.group[si], tallies[si].group)
		}
		countBits8(vs.sev[0]|vs.sev[1], tallies[4].sev[:])
		countBits8(vs.fix[0]|vs.fix[1], tallies[4].fix)
		countBits64(vs.eco[0]|vs.eco[1], tallies[4].eco)
		countBits64(vs.group[0]|vs.group[1], tallies[4].group)
		countBits8(vs.sev[0]|vs.sev[1]|vs.sev[2]|vs.sev[3], tallies[5].sev[:])
		countBits8(vs.fix[0]|vs.fix[1]|vs.fix[2]|vs.fix[3], tallies[5].fix)
		countBits64(vs.eco[0]|vs.eco[1]|vs.eco[2]|vs.eco[3], tallies[5].eco)
		countBits64(vs.group[0]|vs.group[1]|vs.group[2]|vs.group[3], tallies[5].group)
	}
	applyExtra := func(m map[extraKey][]int, dst func(int) []int) {
		if len(m) == 0 {
			return
		}
		byVuln := map[int][4][]int{}
		for k, idxs := range m {
			arr := byVuln[k.vi]
			arr[k.si] = idxs
			byVuln[k.vi] = arr
		}
		for _, arr := range byVuln {
			var act, all []int
			for si, idxs := range arr {
				for _, idx := range idxs {
					dst(si)[idx]++
					if !slices.Contains(all, idx) {
						all = append(all, idx)
					}
					if si < 2 && !slices.Contains(act, idx) {
						act = append(act, idx)
					}
				}
			}
			for _, idx := range act {
				dst(4)[idx]++
			}
			for _, idx := range all {
				dst(5)[idx]++
			}
		}
	}
	applyExtra(fixExtra, func(i int) []int { return tallies[i].fix })
	applyExtra(ecoExtra, func(i int) []int { return tallies[i].eco })
	applyExtra(grpExtra, func(i int) []int { return tallies[i].group })

	buildSlice := func(t tally) statusFacetSlice {
		sev := make(map[string]int, 6)
		for i, c := range t.sev {
			if c > 0 {
				sev[facetSevByRank[i]] = c
			}
		}
		fix := make(map[string]int, len(t.fix))
		for i, c := range t.fix {
			if c > 0 {
				fix[fixNames.names[i]] = c
			}
		}
		ecos := make([]FacetBucket, 0, len(t.eco))
		for i, c := range t.eco {
			if c > 0 {
				ecos = append(ecos, FacetBucket{Name: ecoNames.names[i], Count: c})
			}
		}
		slices.SortFunc(ecos, func(a, b FacetBucket) int {
			if c := cmp.Compare(b.Count, a.Count); c != 0 {
				return c
			}
			return cmp.Compare(a.Name, b.Name)
		})
		groups := make([]FacetBucket, 0, len(t.group))
		for i, c := range t.group {
			if c > 0 {
				groups = append(groups, FacetBucket{Name: grpNames.names[i], Count: c})
			}
		}
		slices.SortFunc(groups, func(a, b FacetBucket) int { return cmp.Compare(a.Name, b.Name) })
		return statusFacetSlice{severity: sev, fixState: fix, pkgType: ecos, group: groups}
	}

	statusKeys := [6]string{"open", "acknowledged", "ignored", "false_positive", "active", "all"}
	byStatus := make(map[string]statusFacetSlice, 6)
	for i, k := range statusKeys {
		byStatus[k] = buildSlice(tallies[i])
	}

	return &facetsSnapshot{
		gen:        gen,
		totalVulns: len(vstats),
		queues:     queues,
		byStatus:   byStatus,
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
