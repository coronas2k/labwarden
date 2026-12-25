package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/registry"
	"github.com/coronas2k/labwarden/server/internal/version"
)

// PatchCounts mirrors frontend Counts (lowercase severity keys).
type PatchCounts struct {
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Negligible int `json:"negligible"`
	Unknown    int `json:"unknown"`
}

func (c *PatchCounts) add(sev string) {
	switch strings.ToLower(sev) {
	case "critical":
		c.Critical++
	case "high":
		c.High++
	case "medium":
		c.Medium++
	case "low":
		c.Low++
	case "negligible":
		c.Negligible++
	default:
		c.Unknown++
	}
}

// PatchHostCell holds per-host counts for one Fix or Block in HostGrid and HostPage.
type PatchHostCell struct {
	Count    int         `json:"count"`
	Critical int         `json:"critical"`
	KEV      bool        `json:"kev"`
	Counts   PatchCounts `json:"counts"`
}

// PatchPiece is one package version bump on one target.
type PatchPiece struct {
	Name      string `json:"name"`
	Installed string `json:"installed"`
	To        string `json:"to"`
	Stay      string `json:"stay,omitempty"`
	Path      string `json:"path"`
}

// PatchItem is one target's portion of a Fix (used to generate host runbooks).
type PatchItem struct {
	HostID   int64        `json:"host_id"`
	TargetID int64        `json:"target_id"`
	Target   string       `json:"target"`
	Count    int          `json:"count"`
	Pieces   []PatchPiece `json:"pieces"`
}

// PatchFix is one actionable remediation row across one or more hosts.
type PatchFix struct {
	ID            string                  `json:"id"`
	Kind          string                  `json:"kind"` // os | app | binary | image | rebuild
	Name          string                  `json:"name"`
	Type          string                  `json:"type"`
	From          string                  `json:"from"`
	To            string                  `json:"to"`
	Stay          string                  `json:"stay,omitempty"`
	Unconfirmed   bool                    `json:"unconfirmed"`
	ImageKey      string                  `json:"image_key,omitempty"`
	HostIDs       []int64                 `json:"host_ids"`
	Packages      []string                `json:"packages"`
	Count         int                     `json:"count"`
	StayCount     int                     `json:"stay_count"`
	KEV           int                     `json:"kev"`
	VulnCount     int                     `json:"vuln_count"`
	StayVulnCount int                     `json:"stay_vuln_count"`
	Counts        PatchCounts             `json:"counts"`
	StayCounts    PatchCounts             `json:"stay_counts"`
	ByHost        map[int64]PatchHostCell `json:"by_host"`
	StayByHost    map[int64]PatchHostCell `json:"stay_by_host,omitempty"`
	KEVClears     map[string]int          `json:"kev_clears,omitempty"`
	StayKEVClears map[string]int          `json:"stay_kev_clears,omitempty"`
	Items         []PatchItem             `json:"items"`
}

// PatchBlock groups active findings that have no installable fix yet.
type PatchBlock struct {
	ID        string                  `json:"id"`
	Reason    string                  `json:"reason"` // eol | image | waiting | wontfix | unknown
	Name      string                  `json:"name"`
	Detail    string                  `json:"detail"`
	HostIDs   []int64                 `json:"host_ids"`
	Packages  []string                `json:"packages"`
	Count     int                     `json:"count"`
	KEV       int                     `json:"kev"`
	VulnCount int                     `json:"vuln_count"`
	Counts    PatchCounts             `json:"counts"`
	ByHost    map[int64]PatchHostCell `json:"by_host"`
	EOL       *eol.Info               `json:"eol,omitempty"`
}

// PatchSummary holds exact fleet-wide and per-host active totals.
type PatchSummary struct {
	Active        int           `json:"active"`
	Fixable       int           `json:"fixable"`
	Waiting       int           `json:"waiting"`
	KEV           int           `json:"kev"`
	Fresh7d       int           `json:"fresh_7d"`
	ByHost        map[int64]int `json:"by_host"`
	FixableByHost map[int64]int `json:"fixable_by_host"`
	WaitingByHost map[int64]int `json:"waiting_by_host"`
}

// PatchWaitingVuln is one waiting vulnerability on a single host (for HostPage's Waiting tab).
type PatchWaitingVuln struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	CVSS     float64  `json:"cvss"`
	KEV      bool     `json:"kev"`
	Reason   string   `json:"reason"`
	Packages []string `json:"packages"`
}

// PatchResponse is the JSON payload for GET /api/v1/patch.
type PatchResponse struct {
	DataVersion  uint64             `json:"data_version"`
	Summary      PatchSummary       `json:"summary"`
	KEVTotals    map[string]int     `json:"kev_totals"`
	Fixes        []PatchFix         `json:"fixes"`
	Blocks       []PatchBlock       `json:"blocks"`
	WaitingVulns []PatchWaitingVuln `json:"waiting_vulns,omitempty"`
}

// PatchAdvisoryTarget identifies a non-root scan target affected by an advisory.
type PatchAdvisoryTarget struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	HostName string `json:"host_name"`
}

// PatchAdvisory is one deduplicated advisory returned by GET /api/v1/patch/advisories.
type PatchAdvisory struct {
	ID       string                `json:"id"`
	Label    string                `json:"label"`
	Title    string                `json:"title"`
	Severity string                `json:"severity"`
	CVSS     float64               `json:"cvss"`
	EPSS     float64               `json:"epss"`
	EPSSPct  float64               `json:"epss_pct"`
	Risk     float64               `json:"risk"`
	KEV      bool                  `json:"kev"`
	Aliases  []string              `json:"aliases"`
	HostIDs  []int64               `json:"host_ids,omitempty"`
	Targets  []PatchAdvisoryTarget `json:"targets,omitempty"`
}

// PatchAdvisoriesResponse is returned by GET /api/v1/patch/advisories.
type PatchAdvisoriesResponse struct {
	Advisories []PatchAdvisory `json:"advisories"`
	Remaining  []PatchAdvisory `json:"remaining,omitempty"`
}

// PatchVulnInfo summarizes which Fixes clear a vulnerability and any stuck findings.
type PatchVulnInfo struct {
	FixIDs        []string `json:"fix_ids"`
	StayFixIDs    []string `json:"stay_fix_ids"`
	StuckCount    int      `json:"stuck_count"`
	StuckPackages []string `json:"stuck_packages"`
}

type patchSnapshot struct {
	gen           uint64
	summary       PatchSummary
	kevTotals     map[string]int
	fixes         []PatchFix
	blocks        []PatchBlock
	fixSearch     []string
	blockSearch   []string
	fixAdvs       map[string][]PatchAdvisory
	fixStayAdvs   map[string][]PatchAdvisory
	blockAdvs     map[string][]PatchAdvisory
	imageRemAdvs  map[string][]PatchAdvisory
	waitingByHost map[int64][]PatchWaitingVuln
	vulnInfo      map[string]PatchVulnInfo
}

type patchRawFinding struct {
	id          int64
	vulnID      string
	severity    string
	pkgName     string
	pkgVersion  string
	pkgType     string
	purl        string
	location    string
	fixState    string
	fixVersions string
	risk        float64
	epss        float64
	kev         bool
	cvss        float64
	firstSeen   string
	targetID    int64
	targetName  string
	hostID      int64
	hostName    string
	hostGroup   string
	hostKind    string
	fixID       string
	stuck       string
}

type patchImageMeta struct {
	key           string
	name          string
	repository    string
	tag           string
	pinnedDigest  string
	digest        string
	imageID       string
	status        string
	newestTag     string
	newestInMajor string
	targetIDs     []int64
}

func (im *patchImageMeta) newest() string {
	if im.newestInMajor != "" {
		return im.newestInMajor
	}
	return im.newestTag
}

var reCVE = regexp.MustCompile(`CVE-\d{4}-\d+`)

var distroNames = map[string]string{
	"alpine-linux": "Alpine",
	"debian":       "Debian",
	"ubuntu":       "Ubuntu",
	"rhel":         "RHEL",
	"rocky-linux":  "Rocky Linux",
	"almalinux":    "AlmaLinux",
	"fedora":       "Fedora",
	"sles":         "SLES",
	"amazon-linux": "Amazon Linux",
	"oracle-linux": "Oracle Linux",
}

func distroLabel(product string) string {
	if s, ok := distroNames[product]; ok {
		return s
	}
	return product
}

// patchSourceName returns the source package a purl names in its upstream
// qualifier, without the version, or else pkgName.
func patchSourceName(purl, pkgName string) string {
	const key = "upstream="
	for i := 1; i < len(purl); i++ {
		if (purl[i-1] != '?' && purl[i-1] != '&') || !strings.HasPrefix(purl[i:], key) {
			continue
		}
		name, _, _ := strings.Cut(purl[i+len(key):], "&")
		if name == "" {
			continue
		}
		name, _, _ = strings.Cut(name, "@")
		name, _, _ = strings.Cut(name, "%40")
		return name
	}
	return pkgName
}

func patchTrimEpoch(v string) string {
	_, rest := version.SplitEpoch(v)
	return rest
}

func patchBasePath(p string) string {
	parts := strings.Split(p, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "" {
			return parts[i]
		}
	}
	return p
}

func patchSplitList(s string) []string {
	if s == "" {
		return nil
	}
	var arr []string
	if err := json.Unmarshal([]byte(s), &arr); err == nil {
		return arr
	}
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// collapseSpaces turns every run of ASCII white space into one space.
func collapseSpaces(s string) string {
	isSpace := func(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' }
	var out strings.Builder
	done := 0 // s[:done] is in out
	for i := 0; i < len(s); i++ {
		if !isSpace(s[i]) {
			continue
		}
		end := i + 1
		for end < len(s) && isSpace(s[end]) {
			end++
		}
		if end > i+1 || s[i] != ' ' {
			out.WriteString(s[done:i])
			out.WriteByte(' ')
			done = end
		}
		i = end - 1
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

func patchTitleOf(description, fallback string) string {
	const summary = "Issue summary:"
	if len(description) >= len(summary) && strings.EqualFold(description[:len(summary)], summary) {
		description = description[len(summary):]
	}
	text := strings.TrimSpace(collapseSpaces(description))
	if text == "" {
		return fallback
	}
	first := text
	// First sentence of >= 12 chars ending with . ! ? followed by space or end.
	for i := 11; i < len(text); i++ {
		c := text[i]
		if (c == '.' || c == '!' || c == '?') && (i+1 == len(text) || text[i+1] == ' ') {
			first = text[:i+1]
			if c == '.' {
				first = text[:i]
			}
			break
		}
	}
	if utf8.RuneCountInString(first) <= 130 {
		return first
	}
	runes := []rune(first)
	cut := string(runes[:127])
	if i := strings.LastIndexByte(cut, ' '); i >= 0 {
		cut = cut[:i]
	}
	return cut + "…"
}

func severalVersions(vs []string) string {
	seen := make(map[string]struct{}, len(vs))
	var first string
	for _, v := range vs {
		if _, ok := seen[v]; !ok {
			if len(seen) == 0 {
				first = v
			}
			seen[v] = struct{}{}
		}
	}
	if len(seen) == 1 {
		return first
	}
	return fmt.Sprintf("%d versions", len(seen))
}

func (s *Store) patchSnapshot(ctx context.Context) (*patchSnapshot, string, error) {
	return s.patchCache.get(ctx, s, "p", 5*time.Minute, s.computePatchSnapshot)
}

// Patch returns the server-computed Patch model, optionally filtered by hostID and q.
func (s *Store) Patch(ctx context.Context, hostID int64, q string) (*PatchResponse, error) {
	out, _, err := s.PatchWithETag(ctx, hostID, q)
	return out, err
}

// PatchWithETag returns the Patch model paired atomically with the weak ETag of its cached snapshot.
func (s *Store) PatchWithETag(ctx context.Context, hostID int64, q string) (*PatchResponse, string, error) {
	snap, etag, err := s.patchSnapshot(ctx)
	if err != nil {
		return nil, "", err
	}
	ql := strings.ToLower(strings.TrimSpace(q))

	out := &PatchResponse{
		DataVersion: snap.gen,
		Summary:     snap.summary,
		KEVTotals:   snap.kevTotals,
		Fixes:       []PatchFix{},
		Blocks:      []PatchBlock{},
	}

	if hostID == 0 && ql == "" {
		out.Fixes = snap.fixes
		out.Blocks = snap.blocks
		return out, etag, nil
	}

	for i, fx := range snap.fixes {
		if hostID > 0 {
			if _, ok := fx.ByHost[hostID]; !ok {
				continue
			}
		}
		if ql != "" && !strings.Contains(snap.fixSearch[i], ql) {
			continue
		}
		out.Fixes = append(out.Fixes, fx)
	}
	for i, bl := range snap.blocks {
		if hostID > 0 {
			if _, ok := bl.ByHost[hostID]; !ok {
				continue
			}
		}
		if ql != "" && !strings.Contains(snap.blockSearch[i], ql) {
			continue
		}
		out.Blocks = append(out.Blocks, bl)
	}
	if hostID > 0 {
		out.WaitingVulns = snap.waitingByHost[hostID]
		if out.WaitingVulns == nil {
			out.WaitingVulns = []PatchWaitingVuln{}
		}
	}
	return out, etag, nil
}

// PatchAdvisories returns the deduplicated advisories for a Fix ID, Block ID,
// or image key (for ImagesPage detail).
func (s *Store) PatchAdvisories(ctx context.Context, id string, stay bool, imageKey string) (*PatchAdvisoriesResponse, error) {
	out, _, err := s.PatchAdvisoriesWithETag(ctx, id, stay, imageKey)
	return out, err
}

// PatchAdvisoriesWithETag returns PatchAdvisories paired atomically with the weak ETag of its cached snapshot.
func (s *Store) PatchAdvisoriesWithETag(ctx context.Context, id string, stay bool, imageKey string) (*PatchAdvisoriesResponse, string, error) {
	snap, etag, err := s.patchSnapshot(ctx)
	if err != nil {
		return nil, "", err
	}
	if imageKey != "" {
		fixID := "image:" + imageKey
		advs := snap.fixAdvs[fixID]
		if advs == nil {
			advs = []PatchAdvisory{}
		}
		rem := snap.imageRemAdvs[imageKey]
		if rem == nil {
			rem = []PatchAdvisory{}
		}
		return &PatchAdvisoriesResponse{Advisories: advs, Remaining: rem}, etag, nil
	}
	if id == "" {
		return nil, "", fmt.Errorf("%w: id or image_key required", ErrInvalid)
	}
	if advs, ok := snap.fixAdvs[id]; ok {
		if stay {
			if sa, ok := snap.fixStayAdvs[id]; ok {
				advs = sa
			}
		}
		rem := []PatchAdvisory(nil)
		if strings.HasPrefix(id, "image:") {
			rem = snap.imageRemAdvs[strings.TrimPrefix(id, "image:")]
		}
		return &PatchAdvisoriesResponse{Advisories: advs, Remaining: rem}, etag, nil
	}
	if advs, ok := snap.blockAdvs[id]; ok {
		return &PatchAdvisoriesResponse{Advisories: advs}, etag, nil
	}
	return nil, "", ErrNotFound
}

func (s *Store) computePatchSnapshot(ctx context.Context) (*patchSnapshot, error) {
	gen := s.DataVersion()
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// 1. Load active triage rules into in-memory lookup maps (one small scan).
	type scopeKey struct {
		vuln string
		id   int64
	}
	type grpKey struct {
		vuln string
		grp  string
	}
	globalRules := map[string]string{}
	groupRules := map[grpKey]string{}
	hostRules := map[scopeKey]string{}
	targetRules := map[scopeKey]string{}

	trRows, err := tx.QueryContext(ctx, `SELECT vuln_id, scope, host_id, target_id, grp, status
		FROM triage_rules WHERE `+activeNow)
	if err != nil {
		return nil, err
	}
	for trRows.Next() {
		var vid, scope, grp, status string
		var hid, tid int64
		if err := trRows.Scan(&vid, &scope, &hid, &tid, &grp, &status); err != nil {
			trRows.Close()
			return nil, err
		}
		switch scope {
		case "global":
			globalRules[vid] = status
		case "group":
			groupRules[grpKey{vid, grp}] = status
		case "host":
			hostRules[scopeKey{vid, hid}] = status
		case "target":
			targetRules[scopeKey{vid, tid}] = status
		}
	}
	if err := trRows.Err(); err != nil {
		return nil, err
	}
	if err := trRows.Close(); err != nil {
		return nil, err
	}

	resolveStatus := func(vulnID string, targetID, hostID int64, grp string) string {
		if st, ok := targetRules[scopeKey{vulnID, targetID}]; ok {
			return st
		}
		if st, ok := hostRules[scopeKey{vulnID, hostID}]; ok {
			return st
		}
		if st, ok := groupRules[grpKey{vulnID, grp}]; ok {
			return st
		}
		if st, ok := globalRules[vulnID]; ok {
			return st
		}
		return "open"
	}

	// 2. Load EOL map for live targets.
	eIdx, err := eolIndexQ(ctx, tx)
	if err != nil {
		return nil, err
	}
	ended := map[int64]*eol.Info{}
	tRows, err := tx.QueryContext(ctx, `SELECT id, distro FROM targets WHERE retired_at IS NULL AND distro <> ''`)
	if err != nil {
		return nil, err
	}
	for tRows.Next() {
		var tid int64
		var distro string
		if err := tRows.Scan(&tid, &distro); err != nil {
			tRows.Close()
			return nil, err
		}
		if info := eIdx.lookup(eol.NormalizeDistro(distro)); info != nil && info.State == "eol" {
			ended[tid] = info
		}
	}
	if err := tRows.Err(); err != nil {
		return nil, err
	}
	if err := tRows.Close(); err != nil {
		return nil, err
	}

	// 3. Load all container image groups and link to target IDs (no 500-row cap, no vuln join).
	imgQ := `SELECT g.repository, g.tag, g.pinned_digest, g.digest, g.image_id, ` + imageStatusSQL + ` AS status,
		g.members, COALESCE(u.newest_tag, ''), COALESCE(u.newest_in_major, '')
		FROM (` + strings.Replace(imageGroupSQL, "%s", "", 1) + `) g
		LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag
		ORDER BY g.repository, g.tag, g.digest`
	iRows, err := tx.QueryContext(ctx, imgQ)
	if err != nil {
		return nil, err
	}
	imagesByTarget := map[int64][]*patchImageMeta{}
	allImages := map[string]*patchImageMeta{}
	for iRows.Next() {
		var im patchImageMeta
		var members string
		if err := iRows.Scan(&im.repository, &im.tag, &im.pinnedDigest, &im.digest, &im.imageID, &im.status,
			&members, &im.newestTag, &im.newestInMajor); err != nil {
			iRows.Close()
			return nil, err
		}
		im.name = registry.ShortName(im.repository)
		if im.repository == "" {
			im.name = shortID(im.imageID)
		}
		idPart := im.digest
		if idPart == "" {
			idPart = im.imageID
		}
		im.key = im.repository + "|" + im.tag + "|" + im.pinnedDigest + "|" + idPart
		ihs, err := imageHosts(members)
		if err != nil {
			iRows.Close()
			return nil, err
		}
		seenT := map[int64]struct{}{}
		for _, h := range ihs {
			if h.TargetID > 0 {
				if _, ok := seenT[h.TargetID]; !ok {
					seenT[h.TargetID] = struct{}{}
					im.targetIDs = append(im.targetIDs, h.TargetID)
					imagesByTarget[h.TargetID] = append(imagesByTarget[h.TargetID], &im)
				}
			}
		}
		allImages[im.key] = &im
	}
	if err := iRows.Err(); err != nil {
		return nil, err
	}
	if err := iRows.Close(); err != nil {
		return nil, err
	}

	// 4. Load vulnerability catalog metadata for currently active vuln IDs.
	advCatalog := map[string]PatchAdvisory{}
	vRows, err := tx.QueryContext(ctx, `SELECT v.id, v.severity, substr(v.description,1,300), v.aliases,
		v.cvss_score, v.epss, v.epss_pct, v.risk, v.kev
		FROM vulns v WHERE v.id IN (SELECT DISTINCT vuln_id FROM findings WHERE is_current = 1)`)
	if err != nil {
		return nil, err
	}
	for vRows.Next() {
		var id, sev, desc, aliasesRaw string
		var cvss, epss, epssPct, risk float64
		var kev bool
		if err := vRows.Scan(&id, &sev, &desc, &aliasesRaw, &cvss, &epss, &epssPct, &risk, &kev); err != nil {
			vRows.Close()
			return nil, err
		}
		label := id
		if !strings.HasPrefix(id, "CVE-") {
			if cve := reCVE.FindString(aliasesRaw); cve != "" {
				label = cve
			}
		}
		var aliases []string
		for _, a := range patchSplitList(aliasesRaw) {
			if a != id {
				aliases = append(aliases, a)
			}
		}
		advCatalog[id] = PatchAdvisory{
			ID:       id,
			Label:    label,
			Title:    patchTitleOf(desc, id),
			Severity: strings.ToLower(sev),
			CVSS:     cvss,
			EPSS:     epss,
			EPSSPct:  epssPct,
			Risk:     risk,
			KEV:      kev,
			Aliases:  aliases,
		}
	}
	if err := vRows.Err(); err != nil {
		return nil, err
	}
	if err := vRows.Close(); err != nil {
		return nil, err
	}

	advOf := func(f *patchRawFinding) PatchAdvisory {
		if a, ok := advCatalog[f.vulnID]; ok {
			return a
		}
		return PatchAdvisory{
			ID:       f.vulnID,
			Label:    f.vulnID,
			Title:    f.vulnID,
			Severity: strings.ToLower(f.severity),
			CVSS:     f.cvss,
			EPSS:     f.epss,
			Risk:     f.risk,
			KEV:      f.kev,
		}
	}

	// 5. Single sequential pass over live current findings (no triage LEFT JOIN, no ORDER BY).
	fRows, err := tx.QueryContext(ctx, `SELECT f.id, f.vuln_id, f.severity, f.pkg_name, f.pkg_version, f.pkg_type,
		f.purl, f.location, f.fix_state, f.fix_versions, f.risk, f.epss, f.kev, f.cvss_score, f.first_seen,
		t.id, t.name, h.id, h.name, h.grp, h.kind
		FROM findings f
		JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
		JOIN hosts h ON h.id = t.host_id
		WHERE f.is_current = 1`)
	if err != nil {
		return nil, err
	}

	weekAgo := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	summary := PatchSummary{
		ByHost:        map[int64]int{},
		FixableByHost: map[int64]int{},
		WaitingByHost: map[int64]int{},
	}
	kevTotals := map[string]int{}

	type fixGroup struct {
		image *patchImageMeta
		fs    []*patchRawFinding
	}
	fixGroups := map[string]*fixGroup{}
	var fixOrder []string
	blockGroups := map[string][]*patchRawFinding{}
	var blockOrder []string
	byTarget := map[int64][]*patchRawFinding{}

	for fRows.Next() {
		var f patchRawFinding
		if err := fRows.Scan(&f.id, &f.vulnID, &f.severity, &f.pkgName, &f.pkgVersion, &f.pkgType,
			&f.purl, &f.location, &f.fixState, &f.fixVersions, &f.risk, &f.epss, &f.kev, &f.cvss, &f.firstSeen,
			&f.targetID, &f.targetName, &f.hostID, &f.hostName, &f.hostGroup, &f.hostKind); err != nil {
			fRows.Close()
			return nil, err
		}
		status := resolveStatus(f.vulnID, f.targetID, f.hostID, f.hostGroup)
		if status != "open" && status != "acknowledged" {
			continue
		}

		fp := &f
		summary.Active++
		summary.ByHost[f.hostID]++
		if f.firstSeen >= weekAgo {
			summary.Fresh7d++
		}
		if f.kev {
			kevTotals[f.vulnID]++
		}
		byTarget[f.targetID] = append(byTarget[f.targetID], fp)

		linked := imagesByTarget[f.targetID]
		var actionable []*patchImageMeta
		for _, im := range linked {
			if im.status == "outdated" || im.status == "local" {
				actionable = append(actionable, im)
			}
		}

		fixed := f.fixState == "fixed" && f.fixVersions != ""
		if fixed && (len(linked) > 0 || f.hostKind == "central") {
			if len(actionable) > 0 {
				f.fixID = "image:" + actionable[0].key
				summary.Fixable++
				summary.FixableByHost[f.hostID]++
				for _, im := range actionable {
					id := "image:" + im.key
					g, ok := fixGroups[id]
					if !ok {
						g = &fixGroup{image: im}
						fixGroups[id] = g
						fixOrder = append(fixOrder, id)
					}
					g.fs = append(g.fs, fp)
				}
				continue
			}
			f.stuck = "image"
		} else if fixed {
			switch {
			case version.IsOSPackage(f.pkgType):
				f.fixID = "os:" + f.pkgType + ":" + patchSourceName(f.purl, f.pkgName)
			case f.pkgType == "go-module":
				f.fixID = "binary:" + f.location
			default:
				f.fixID = "app:" + f.pkgType + ":" + f.pkgName
			}
			summary.Fixable++
			summary.FixableByHost[f.hostID]++
			g, ok := fixGroups[f.fixID]
			if !ok {
				g = &fixGroup{}
				fixGroups[f.fixID] = g
				fixOrder = append(fixOrder, f.fixID)
			}
			g.fs = append(g.fs, fp)
			continue
		} else if ended[f.targetID] != nil && version.IsOSPackage(f.pkgType) {
			f.stuck = "eol"
		} else {
			switch f.fixState {
			case "wont-fix":
				f.stuck = "wontfix"
			case "not-fixed":
				f.stuck = "waiting"
			default:
				f.stuck = "unknown"
			}
		}

		summary.Waiting++
		summary.WaitingByHost[f.hostID]++
		var bid string
		switch f.stuck {
		case "eol":
			bid = fmt.Sprintf("eol:%d", f.targetID)
		case "image":
			bid = fmt.Sprintf("image:%d", f.targetID)
		default:
			bid = f.stuck + ":" + patchSourceName(f.purl, f.pkgName)
		}
		if _, ok := blockGroups[bid]; !ok {
			blockOrder = append(blockOrder, bid)
		}
		blockGroups[bid] = append(blockGroups[bid], fp)
	}
	if err := fRows.Err(); err != nil {
		return nil, err
	}
	if err := fRows.Close(); err != nil {
		return nil, err
	}
	summary.KEV = len(kevTotals)

	buildAdvs := func(fs []*patchRawFinding) []PatchAdvisory {
		type entry struct {
			adv       PatchAdvisory
			hostSeen  map[int64]struct{}
			tgtSeen   map[int64]struct{}
		}
		byID := map[string]*entry{}
		for _, f := range fs {
			e, ok := byID[f.vulnID]
			if !ok {
				a := advOf(f)
				e = &entry{adv: a, hostSeen: map[int64]struct{}{}, tgtSeen: map[int64]struct{}{}}
				byID[f.vulnID] = e
			}
			if _, ok := e.hostSeen[f.hostID]; !ok {
				e.hostSeen[f.hostID] = struct{}{}
				e.adv.HostIDs = append(e.adv.HostIDs, f.hostID)
			}
			if f.targetName != "/" {
				if _, ok := e.tgtSeen[f.targetID]; !ok {
					e.tgtSeen[f.targetID] = struct{}{}
					e.adv.Targets = append(e.adv.Targets, PatchAdvisoryTarget{
						ID: f.targetID, Name: f.targetName, HostName: f.hostName,
					})
				}
			}
		}
		out := make([]PatchAdvisory, 0, len(byID))
		for _, e := range byID {
			out = append(out, e.adv)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].KEV != out[j].KEV {
				return out[i].KEV
			}
			if out[i].EPSS != out[j].EPSS {
				return out[i].EPSS > out[j].EPSS
			}
			return out[i].ID < out[j].ID
		})
		return out
	}

	buildHostCells := func(fs []*patchRawFinding) (map[int64]PatchHostCell, PatchCounts, map[string]int, int) {
		byHost := make(map[int64]PatchHostCell)
		var total PatchCounts
		kevClears := map[string]int{}
		for _, f := range fs {
			sev := strings.ToLower(f.severity)
			total.add(sev)
			cell := byHost[f.hostID]
			cell.Count++
			if sev == "critical" {
				cell.Critical++
			}
			if f.kev {
				cell.KEV = true
				kevClears[f.vulnID]++
			}
			cell.Counts.add(sev)
			byHost[f.hostID] = cell
		}
		if len(kevClears) == 0 {
			kevClears = nil
		}
		return byHost, total, kevClears, len(kevClears)
	}

	buildSearch := func(name string, pkgs []string, fs []*patchRawFinding, imgName string) string {
		var b strings.Builder
		b.WriteString(name)
		for _, p := range pkgs {
			b.WriteByte(' ')
			b.WriteString(p)
		}
		seen := map[string]struct{}{}
		add := func(s string) {
			if s == "" {
				return
			}
			if _, ok := seen[s]; ok {
				return
			}
			seen[s] = struct{}{}
			b.WriteByte(' ')
			b.WriteString(s)
		}
		add(imgName)
		for _, f := range fs {
			add(f.hostName)
			add(f.vulnID)
			add(advOf(f).Label)
			add(f.targetName)
		}
		return strings.ToLower(b.String())
	}

	// 6. Build Fixes.
	type fixWithMeta struct {
		fx     PatchFix
		search string
	}
	builtFixes := make([]fixWithMeta, 0, len(fixOrder))
	fixAdvs := make(map[string][]PatchAdvisory, len(fixOrder))
	fixStayAdvs := make(map[string][]PatchAdvisory)
	fixClearedIDs := make(map[string]map[int64]struct{})

	for _, id := range fixOrder {
		g := fixGroups[id]
		fs := g.fs
		first := fs[0]
		im := g.image

		kind := "app"
		switch {
		case im != nil:
			if im.status == "local" {
				kind = "rebuild"
			} else {
				kind = "image"
			}
		case strings.HasPrefix(id, "os:"):
			kind = "os"
		case strings.HasPrefix(id, "binary:"):
			kind = "binary"
		}

		// Group findings into Items by targetID, then Pieces by (pkgName, pkgVersion, location).
		var itemOrder []int64
		itemMap := map[int64][]*patchRawFinding{}
		for _, f := range fs {
			if _, ok := itemMap[f.targetID]; !ok {
				itemOrder = append(itemOrder, f.targetID)
			}
			itemMap[f.targetID] = append(itemMap[f.targetID], f)
		}
		items := make([]PatchItem, 0, len(itemOrder))
		type pieceWithFs struct {
			piece PatchPiece
			fs    []*patchRawFinding
		}
		var allPieces []pieceWithFs

		for _, tid := range itemOrder {
			ofs := itemMap[tid]
			type pk struct{ name, ver, loc string }
			var pOrder []pk
			pMap := map[pk][]*patchRawFinding{}
			for _, f := range ofs {
				k := pk{f.pkgName, f.pkgVersion, f.location}
				if _, ok := pMap[k]; !ok {
					pOrder = append(pOrder, k)
				}
				pMap[k] = append(pMap[k], f)
			}
			pieces := make([]PatchPiece, 0, len(pOrder))
			for _, k := range pOrder {
				pfs := pMap[k]
				fixStrs := make([]string, len(pfs))
				for i, pf := range pfs {
					fixStrs[i] = pf.fixVersions
				}
				up := version.ResolveUpgrade(k.ver, fixStrs, pfs[0].pkgType)
				toVer := pfs[0].fixVersions
				stayVer := ""
				if up != nil {
					toVer = up.Full
					stayVer = up.Stay
				}
				pc := PatchPiece{Name: k.name, Installed: k.ver, To: toVer, Stay: stayVer, Path: k.loc}
				pieces = append(pieces, pc)
				allPieces = append(allPieces, pieceWithFs{piece: pc, fs: pfs})
			}
			items = append(items, PatchItem{
				HostID:   ofs[0].hostID,
				TargetID: tid,
				Target:   ofs[0].targetName,
				Count:    len(ofs),
				Pieces:   pieces,
			})
		}

		stayable := kind == "app" && len(allPieces) > 0
		for _, p := range allPieces {
			if p.piece.Stay == "" {
				stayable = false
				break
			}
		}
		stayLabel := ""
		var stayFs []*patchRawFinding
		if stayable {
			stays := make([]string, len(allPieces))
			for i, p := range allPieces {
				stays[i] = p.piece.Stay
				for _, pf := range p.fs {
					if version.Clears(p.piece.Stay, pf.fixVersions, pf.pkgType) {
						stayFs = append(stayFs, pf)
					}
				}
			}
			stayLabel = severalVersions(stays)
		}

		var name, typ, from, to, imgKey, imgName string
		if im != nil {
			name = im.name
			typ = "image"
			imgKey = im.key
			imgName = im.name
			if im.tag != "" {
				from = im.tag
			} else {
				from = "untagged"
			}
			if kind == "rebuild" {
				to = "Rebuild"
			} else if nw := im.newest(); nw != "" {
				to = nw
			} else {
				to = "Newer build"
			}
		} else {
			typ = first.pkgType
			switch kind {
			case "os":
				name = patchSourceName(first.purl, first.pkgName)
			case "binary":
				name = patchBasePath(first.location)
			default:
				name = first.pkgName
			}
			if kind == "binary" {
				modSet := map[string]struct{}{}
				for _, p := range allPieces {
					modSet[p.piece.Name] = struct{}{}
				}
				from = fmt.Sprintf("%d Go modules", len(modSet))
				to = "A newer build"
			} else {
				insts := make([]string, len(allPieces))
				tos := make([]string, len(allPieces))
				for i, p := range allPieces {
					insts[i] = patchTrimEpoch(p.piece.Installed)
					tos[i] = patchTrimEpoch(p.piece.To)
				}
				from = severalVersions(insts)
				to = severalVersions(tos)
			}
		}

		hostSeen := map[int64]struct{}{}
		var hostIDs []int64
		pkgSeen := map[string]struct{}{}
		var pkgs []string
		for _, f := range fs {
			if _, ok := hostSeen[f.hostID]; !ok {
				hostSeen[f.hostID] = struct{}{}
				hostIDs = append(hostIDs, f.hostID)
			}
			if _, ok := pkgSeen[f.pkgName]; !ok {
				pkgSeen[f.pkgName] = struct{}{}
				pkgs = append(pkgs, f.pkgName)
			}
		}

		byHost, counts, kevClears, kevCount := buildHostCells(fs)
		var stayByHost map[int64]PatchHostCell
		var stayCounts PatchCounts
		var stayKEVClears map[string]int
		if stayable {
			stayByHost, stayCounts, stayKEVClears, _ = buildHostCells(stayFs)
		}

		advs := buildAdvs(fs)
		fixAdvs[id] = advs
		stayVulnCount := 0
		if stayable {
			sAdvs := buildAdvs(stayFs)
			fixStayAdvs[id] = sAdvs
			stayVulnCount = len(sAdvs)
		}
		if im != nil {
			cm := make(map[int64]struct{}, len(fs))
			for _, f := range fs {
				cm[f.id] = struct{}{}
			}
			fixClearedIDs[im.key] = cm
		}

		builtFixes = append(builtFixes, fixWithMeta{
			fx: PatchFix{
				ID:            id,
				Kind:          kind,
				Name:          name,
				Type:          typ,
				From:          from,
				To:            to,
				Stay:          stayLabel,
				Unconfirmed:   im != nil,
				ImageKey:      imgKey,
				HostIDs:       hostIDs,
				Packages:      pkgs,
				Count:         len(fs),
				StayCount:     len(stayFs),
				KEV:           kevCount,
				VulnCount:     len(advs),
				StayVulnCount: stayVulnCount,
				Counts:        counts,
				StayCounts:    stayCounts,
				ByHost:        byHost,
				StayByHost:    stayByHost,
				KEVClears:     kevClears,
				StayKEVClears: stayKEVClears,
				Items:         items,
			},
			search: buildSearch(name, pkgs, fs, imgName),
		})
	}

	sort.Slice(builtFixes, func(i, j int) bool {
		a, b := builtFixes[i].fx, builtFixes[j].fx
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		if a.Counts.Critical != b.Counts.Critical {
			return a.Counts.Critical > b.Counts.Critical
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})

	fixes := make([]PatchFix, len(builtFixes))
	fixSearch := make([]string, len(builtFixes))
	for i, bf := range builtFixes {
		fixes[i] = bf.fx
		fixSearch[i] = bf.search
	}

	// 7. Build Blocks and per-host waiting vulnerability rows.
	type blockWithMeta struct {
		bl     PatchBlock
		search string
	}
	builtBlocks := make([]blockWithMeta, 0, len(blockOrder))
	blockAdvs := make(map[string][]PatchAdvisory, len(blockOrder))

	type waitKey struct {
		hostID int64
		vulnID string
		reason string
	}
	type waitAccum struct {
		hostID  int64
		wv      PatchWaitingVuln
		pkgSeen map[string]struct{}
	}
	waitMap := map[waitKey]*waitAccum{}

	for _, id := range blockOrder {
		fs := blockGroups[id]
		first := fs[0]
		var eolInfo *eol.Info
		if first.stuck == "eol" {
			eolInfo = ended[first.targetID]
		}
		whole := first.stuck == "eol" || first.stuck == "image"
		name := patchSourceName(first.purl, first.pkgName)
		if whole {
			if first.targetName == "/" {
				name = first.hostName
			} else {
				name = first.targetName
			}
		}
		var detail string
		if eolInfo != nil {
			detail = distroLabel(eolInfo.Product) + " " + eolInfo.Cycle
		} else {
			verSeen := map[string]struct{}{}
			var vers []string
			for _, f := range fs {
				if _, ok := verSeen[f.pkgVersion]; !ok {
					verSeen[f.pkgVersion] = struct{}{}
					vers = append(vers, f.pkgVersion)
				}
			}
			detail = strings.Join(vers, ", ")
		}

		hostSeen := map[int64]struct{}{}
		var hostIDs []int64
		pkgSeen := map[string]struct{}{}
		var pkgs []string
		for _, f := range fs {
			if _, ok := hostSeen[f.hostID]; !ok {
				hostSeen[f.hostID] = struct{}{}
				hostIDs = append(hostIDs, f.hostID)
			}
			if _, ok := pkgSeen[f.pkgName]; !ok {
				pkgSeen[f.pkgName] = struct{}{}
				pkgs = append(pkgs, f.pkgName)
			}
			wk := waitKey{f.hostID, f.vulnID, f.stuck}
			wa, ok := waitMap[wk]
			if !ok {
				adv := advOf(f)
				wa = &waitAccum{
					hostID: f.hostID,
					wv: PatchWaitingVuln{
						ID:       adv.ID,
						Label:    adv.Label,
						Title:    adv.Title,
						Severity: adv.Severity,
						CVSS:     adv.CVSS,
						KEV:      adv.KEV,
						Reason:   f.stuck,
					},
					pkgSeen: map[string]struct{}{},
				}
				waitMap[wk] = wa
			}
			if _, ok := wa.pkgSeen[f.pkgName]; !ok {
				wa.pkgSeen[f.pkgName] = struct{}{}
				wa.wv.Packages = append(wa.wv.Packages, f.pkgName)
			}
		}

		byHost, counts, _, kevCount := buildHostCells(fs)
		advs := buildAdvs(fs)
		blockAdvs[id] = advs

		builtBlocks = append(builtBlocks, blockWithMeta{
			bl: PatchBlock{
				ID:        id,
				Reason:    first.stuck,
				Name:      name,
				Detail:    detail,
				HostIDs:   hostIDs,
				Packages:  pkgs,
				Count:     len(fs),
				KEV:       kevCount,
				VulnCount: len(advs),
				Counts:    counts,
				ByHost:    byHost,
				EOL:       eolInfo,
			},
			search: buildSearch(name, pkgs, fs, ""),
		})
	}

	sort.Slice(builtBlocks, func(i, j int) bool {
		a, b := builtBlocks[i].bl, builtBlocks[j].bl
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		if a.Counts.Critical != b.Counts.Critical {
			return a.Counts.Critical > b.Counts.Critical
		}
		if a.Counts.High != b.Counts.High {
			return a.Counts.High > b.Counts.High
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})

	blocks := make([]PatchBlock, len(builtBlocks))
	blockSearch := make([]string, len(builtBlocks))
	for i, bb := range builtBlocks {
		blocks[i] = bb.bl
		blockSearch[i] = bb.search
	}

	waitingByHost := map[int64][]PatchWaitingVuln{}
	for _, wa := range waitMap {
		waitingByHost[wa.hostID] = append(waitingByHost[wa.hostID], wa.wv)
	}
	for hid := range waitingByHost {
		list := waitingByHost[hid]
		sort.Slice(list, func(i, j int) bool {
			if list[i].KEV != list[j].KEV {
				return list[i].KEV
			}
			if list[i].CVSS != list[j].CVSS {
				return list[i].CVSS > list[j].CVSS
			}
			return list[i].ID < list[j].ID
		})
	}

	// 8. Build remaining (unfixed) advisories per image key for ImagesPage detail.
	imageRemAdvs := make(map[string][]PatchAdvisory, len(allImages))
	for key, im := range allImages {
		cleared := fixClearedIDs[key]
		var rem []*patchRawFinding
		for _, tid := range im.targetIDs {
			for _, f := range byTarget[tid] {
				if _, ok := cleared[f.id]; !ok {
					rem = append(rem, f)
				}
			}
		}
		if len(rem) > 0 {
			imageRemAdvs[key] = buildAdvs(rem)
		}
	}

	// 9. Build per-vulnerability fix/stuck index for GET /api/v1/vulnerabilities/{id}.
	type vInfoAccum struct {
		fixIDs     []string
		stayFixIDs []string
		stuckCount int
		stuckSeen  map[string]struct{}
		stuckPkgs  []string
	}
	vAccum := map[string]*vInfoAccum{}
	getVA := func(vid string) *vInfoAccum {
		va, ok := vAccum[vid]
		if !ok {
			va = &vInfoAccum{stuckSeen: map[string]struct{}{}}
			vAccum[vid] = va
		}
		return va
	}
	for _, fx := range fixes {
		for _, a := range fixAdvs[fx.ID] {
			getVA(a.ID).fixIDs = append(getVA(a.ID).fixIDs, fx.ID)
		}
		for _, a := range fixStayAdvs[fx.ID] {
			getVA(a.ID).stayFixIDs = append(getVA(a.ID).stayFixIDs, fx.ID)
		}
	}
	for _, fs := range blockGroups {
		for _, f := range fs {
			va := getVA(f.vulnID)
			va.stuckCount++
			if _, ok := va.stuckSeen[f.pkgName]; !ok {
				va.stuckSeen[f.pkgName] = struct{}{}
				va.stuckPkgs = append(va.stuckPkgs, f.pkgName)
			}
		}
	}
	vulnInfo := make(map[string]PatchVulnInfo, len(vAccum))
	for vid, va := range vAccum {
		vulnInfo[vid] = PatchVulnInfo{
			FixIDs:        va.fixIDs,
			StayFixIDs:    va.stayFixIDs,
			StuckCount:    va.stuckCount,
			StuckPackages: va.stuckPkgs,
		}
	}

	return &patchSnapshot{
		gen:           gen,
		summary:       summary,
		kevTotals:     kevTotals,
		fixes:         fixes,
		blocks:        blocks,
		fixSearch:     fixSearch,
		blockSearch:   blockSearch,
		fixAdvs:       fixAdvs,
		fixStayAdvs:   fixStayAdvs,
		blockAdvs:     blockAdvs,
		imageRemAdvs:  imageRemAdvs,
		waitingByHost: waitingByHost,
		vulnInfo:      vulnInfo,
	}, nil
}

// PatchVulnInfo returns the remediation fix IDs and stuck summary for one vulnerability.
func (s *Store) PatchVulnInfo(ctx context.Context, vulnID string) (PatchVulnInfo, error) {
	snap, _, err := s.patchSnapshot(ctx)
	if err != nil {
		return PatchVulnInfo{}, err
	}
	info := snap.vulnInfo[vulnID]
	if info.FixIDs == nil {
		info.FixIDs = []string{}
	}
	if info.StayFixIDs == nil {
		info.StayFixIDs = []string{}
	}
	if info.StuckPackages == nil {
		info.StuckPackages = []string{}
	}
	return info, nil
}
