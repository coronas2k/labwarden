package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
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
	Held      bool   `json:"held,omitempty"` // the host's package manager holds it back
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
	// Effect compares the running image with a scan of the newer one. It is
	// nil until that scan is there; EffectError says why it failed.
	Effect      *PatchEffect `json:"effect,omitempty"`
	EffectError string       `json:"effect_error,omitempty"`
}

// PatchEffect counts open vulnerabilities before and after an image update.
type PatchEffect struct {
	Now   int `json:"now"`
	After int `json:"after"`
	Added int `json:"added"` // in After, but not in the running image
}

// PatchBlock groups active findings that have no installable fix yet.
type PatchBlock struct {
	ID        string                  `json:"id"`
	Reason    string                  `json:"reason"` // eol | image | unchecked | inexact | owned | unavailable | vendor | waiting | wontfix | unknown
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
	Origin    string                  `json:"origin,omitempty"` // vendor blocks: who published the package
	// ImageStatus says why an unchecked block's image has no known update. It is
	// empty when the image's references differ in status.
	ImageStatus string `json:"image_status,omitempty"`
	// NewerTag is the newer image that was scanned and still has these.
	NewerTag string `json:"newer_tag,omitempty"`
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
	// ByGroup has the host groups with open findings.
	ByGroup map[string]PatchGroupSummary `json:"by_group"`
}

// PatchGroupSummary is the part of a PatchSummary on the hosts of one group.
type PatchGroupSummary struct {
	Active  int `json:"active"`
	Fixable int `json:"fixable"`
	Waiting int `json:"waiting"`
	KEV     int `json:"kev"`
	Fresh7d int `json:"fresh_7d"`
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
	effectError   string // why the newer image could not be scanned
	targetIDs     []int64
}

func (im *patchImageMeta) newest() string {
	if im.newestInMajor != "" {
		return im.newestInMajor
	}
	return im.newestTag
}

// updateTo names what an image update moves to.
func (im *patchImageMeta) updateTo() string {
	return cmp.Or(im.newest(), "Newer build")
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

// patchSourceVersion returns the version of the source package the finding's
// package was built from. A deb's purl names it only when it differs; an rpm's
// purl has the source rpm's file name, which leaves out the epoch.
func patchSourceVersion(f *patchRawFinding) string {
	_, query, _ := strings.Cut(f.purl, "?")
	for _, kv := range strings.Split(query, "&") {
		up, ok := strings.CutPrefix(kv, "upstream=")
		if !ok {
			continue
		}
		if dec, err := url.PathUnescape(up); err == nil {
			up = dec
		}
		if _, v, ok := strings.Cut(up, "@"); ok && v != "" {
			return v
		}
		for _, ext := range []string{".nosrc.rpm", ".src.rpm"} {
			if nvr, ok := strings.CutSuffix(up, ext); ok {
				parts := strings.Split(nvr, "-")
				if n := len(parts); n > 2 && parts[n-2]+"-"+parts[n-1] != patchTrimEpoch(f.pkgVersion) {
					return parts[n-2] + "-" + parts[n-1]
				}
			}
		}
	}
	return f.pkgVersion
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
	if s[0] == '[' {
		var arr []string
		if err := json.Unmarshal([]byte(s), &arr); err == nil {
			return arr
		}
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

// patchContext is what decides, for any finding, whether it counts and how it
// is fixed. The Patch model and a single vulnerability's details both use it,
// so they always agree.
type patchContext struct {
	triage         *activeTriageMap
	ended          map[int64]*eol.Info
	images         map[string]*patchImageMeta
	imagesByTarget map[int64][]*patchImageMeta
	owners         map[patchPlace]patchOwner
	upgrades       map[patchPlace]bool // see findUpgrades
	offers         map[int64]*hostOffers
	effects        map[patchImageTarget]*imageEffect // see loadEffects
}

// patchPlace is one installed copy of a package on a target.
type patchPlace struct {
	targetID                     int64
	name, version, typ, location string
}

// patchOwner is the OS package that installed another package's files.
type patchOwner struct{ name, version string }

// owner returns the OS package the finding's files came with, if any.
func (c *patchContext) owner(f *patchRawFinding) patchOwner {
	return c.owners[f.place()]
}

func (f *patchRawFinding) place() patchPlace {
	return patchPlace{f.targetID, f.pkgName, f.pkgVersion, f.pkgType, f.location}
}

func (f *patchRawFinding) inexact() bool {
	return f.fixState == "fixed" && version.Inexact(f.pkgVersion, f.fixVersions, f.pkgType)
}

// findUpgrades must run before findings are classified. If any is inexact, it
// notes the copies that another finding gives a certain upgrade: moving "v4" to
// 5.0.0 also clears what 4.1.3 fixed.
func (c *patchContext) findUpgrades(ctx context.Context, tx *sql.Tx, findings []*patchRawFinding) error {
	if !slices.ContainsFunc(findings, (*patchRawFinding).inexact) {
		return nil
	}
	refs, err := patchFindings(ctx, tx, " AND f.fix_state = 'fixed' AND f.pkg_type IN ('github-action','github-action-workflow')")
	if err != nil {
		return err
	}
	c.upgrades = map[patchPlace]bool{}
	for _, f := range refs {
		if !f.inexact() && c.active(f) && version.ResolveUpgrade(f.pkgVersion, []string{f.fixVersions}, f.pkgType) != nil {
			c.upgrades[f.place()] = true
		}
	}
	return nil
}

// uncheckedStatus is the status the images share, or empty if they differ.
func uncheckedStatus(images []*patchImageMeta) string {
	for _, im := range images {
		if im.status != images[0].status {
			return ""
		}
	}
	return images[0].status
}

func loadPatchContext(ctx context.Context, q *sql.Tx) (*patchContext, error) {
	triage, err := loadActiveTriage(ctx, q)
	if err != nil {
		return nil, err
	}
	c := &patchContext{
		triage: triage,
		ended:  map[int64]*eol.Info{}, images: map[string]*patchImageMeta{}, imagesByTarget: map[int64][]*patchImageMeta{},
		owners: map[patchPlace]patchOwner{},
	}

	if c.offers, err = loadHostOffers(ctx, q); err != nil {
		return nil, err
	}

	// Live targets whose system gets no more updates.
	eIdx, err := eolIndexQ(ctx, q)
	if err != nil {
		return nil, err
	}
	tRows, err := q.QueryContext(ctx, `SELECT id, distro FROM targets WHERE retired_at IS NULL AND distro <> ''`)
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
			c.ended[tid] = info
		}
	}
	if err := tRows.Err(); err != nil {
		return nil, err
	}
	if err := tRows.Close(); err != nil {
		return nil, err
	}

	// All container image groups, linked to target IDs (no 500-row cap, no vuln join).
	imgQ := `SELECT g.repository, g.tag, g.pinned_digest, g.digest, g.image_id, ` + imageStatusSQL + ` AS status,
		g.members, COALESCE(u.newest_tag, ''), COALESCE(u.newest_in_major, ''), COALESCE(c.error, '')
		FROM (` + strings.Replace(imageGroupSQL, "%s", "", 1) + `) g
		LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag
		LEFT JOIN image_candidates c ON c.repository = g.repository AND c.tag = ` + imageCandidateTagSQL + `
		ORDER BY g.repository, g.tag, g.digest`
	iRows, err := q.QueryContext(ctx, imgQ)
	if err != nil {
		return nil, err
	}
	for iRows.Next() {
		var im patchImageMeta
		var members string
		if err := iRows.Scan(&im.repository, &im.tag, &im.pinnedDigest, &im.digest, &im.imageID, &im.status,
			&members, &im.newestTag, &im.newestInMajor, &im.effectError); err != nil {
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
					c.imagesByTarget[h.TargetID] = append(c.imagesByTarget[h.TargetID], &im)
				}
			}
		}
		c.images[im.key] = &im
	}
	if err := iRows.Err(); err != nil {
		return nil, err
	}
	if err := iRows.Close(); err != nil {
		return nil, err
	}

	// A new SBOM keeps the last indexed set until its own is ready.
	oRows, err := q.QueryContext(ctx, `SELECT ts.target_id, p.name, p.version, p.type, p.location, p.owner, p.owner_version
		FROM target_sboms ts JOIN targets t ON t.id = ts.target_id AND t.retired_at IS NULL
		JOIN sbom_packages p ON p.sha256 = ts.pkgs_sha AND p.owner <> ''
		WHERE ts.pkgs_sha <> ''`)
	if err != nil {
		return nil, err
	}
	defer oRows.Close()
	for oRows.Next() {
		var at patchPlace
		var o patchOwner
		if err := oRows.Scan(&at.targetID, &at.name, &at.version, &at.typ, &at.location, &o.name, &o.version); err != nil {
			return nil, err
		}
		c.owners[at] = o
	}
	return c, oRows.Err()
}

// active reports whether the finding counts: the narrowest triage rule decides.
func (c *patchContext) active(f *patchRawFinding) bool {
	return c.triage.active(f.vulnID, f.targetID, f.hostID, f.hostGroup)
}

// classify returns the fixes that clear the finding, or why there is none.
// Only an image's findings can have more than one fix: one per image to replace.
func (c *patchContext) classify(f *patchRawFinding) (fixes []patchFixRef, stuck string) {
	linked := c.imagesByTarget[f.targetID]
	fixed := f.fixState == "fixed" && f.fixVersions != ""
	for _, im := range linked {
		helps := fixed && (im.status == "outdated" || im.status == "local")
		if e := c.effect(im, f.targetID); e != nil {
			helps = e.clears(f.vulnID) // a scan of the newer image beats the guess
		}
		if helps {
			fixes = append(fixes, patchFixRef{"image:" + im.key, im})
		}
	}
	if len(fixes) > 0 {
		return fixes, ""
	}
	switch {
	case fixed && (len(linked) > 0 || f.hostKind == "central"):
		// Only a finished comparison can say that no newer image has the fix.
		if len(linked) > 0 && !slices.ContainsFunc(linked, func(im *patchImageMeta) bool {
			return im.status == "current" || c.effect(im, f.targetID) != nil
		}) {
			return nil, "unchecked"
		}
		return nil, "image"
	case c.foreign(f):
		return nil, "vendor"
	case fixed && version.IsOSPackage(f.pkgType):
		if c.offer(f).state == offerMissing {
			if c.ended[f.targetID] != nil {
				return nil, "eol"
			}
			return nil, "unavailable"
		}
		return []patchFixRef{{id: "os:" + f.pkgType + ":" + patchSourceName(f.purl, f.pkgName)}}, ""
	case fixed && c.owner(f).name != "":
		// Upstream's fix does not reach these files. Their OS package has to
		// bring it, which no longer happens on an ended system.
		if c.ended[f.targetID] != nil {
			return nil, "eol"
		}
		return nil, "owned"
	case fixed && f.pkgType == "go-module":
		return []patchFixRef{{id: "binary:" + f.location}}, ""
	case f.inexact() && !c.upgrades[f.place()]:
		return nil, "inexact"
	case fixed:
		return []patchFixRef{{id: patchAppFix(f)}}, ""
	case c.ended[f.targetID] != nil && version.IsOSPackage(f.pkgType):
		return nil, "eol"
	case f.fixState == "wont-fix":
		return nil, "wontfix"
	case f.fixState == "not-fixed":
		return nil, "waiting"
	default:
		return nil, "unknown"
	}
}

// foreign reports whether the finding judges another publisher's build by the
// distribution's data, and no newer build is on offer that might settle it.
func (c *patchContext) foreign(f *patchRawFinding) bool {
	if o := c.offer(f); o.origin == "" || f.fixState == "fixed" && o.to != "" {
		return false
	}
	return f.fixState == "fixed" || f.fixState == "not-fixed" || f.fixState == "wont-fix"
}

// patchFixRef names a fix; image is set when the fix replaces an image.
type patchFixRef struct {
	id    string
	image *patchImageMeta
}

func patchAppFix(f *patchRawFinding) string { return "app:" + f.pkgType + ":" + f.pkgName }

// patchFindings reads the live current findings that match the condition.
func patchFindings(ctx context.Context, tx *sql.Tx, cond string, args ...any) ([]*patchRawFinding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT f.id, f.vuln_id, f.severity, f.pkg_name, f.pkg_version, f.pkg_type,
		f.purl, f.location, f.fix_state, f.fix_versions, f.risk, f.epss, f.kev, f.cvss_score, f.first_seen,
		t.id, t.name, h.id, h.name, h.grp, h.kind
		FROM findings f
		JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
		JOIN hosts h ON h.id = t.host_id
		WHERE f.is_current = 1`+cond, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*patchRawFinding
	for rows.Next() {
		f := &patchRawFinding{}
		if err := rows.Scan(&f.id, &f.vulnID, &f.severity, &f.pkgName, &f.pkgVersion, &f.pkgType,
			&f.purl, &f.location, &f.fixState, &f.fixVersions, &f.risk, &f.epss, &f.kev, &f.cvss, &f.firstSeen,
			&f.targetID, &f.targetName, &f.hostID, &f.hostName, &f.hostGroup, &f.hostKind); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// patchItemFindings is one target's share of a fix.
type patchItemFindings struct {
	fs     []*patchRawFinding
	pieces []patchPieceFindings
}

type patchPieceFindings struct {
	piece    PatchPiece
	sourceTo string // source version of an offered OS package, if told
	fs       []*patchRawFinding
}

// patchItems groups a fix's findings by target, then by installed package, and
// picks the version each package goes to.
func patchItems(fs []*patchRawFinding) []patchItemFindings {
	var items []patchItemFindings
	itemAt := map[int64]int{}
	for _, f := range fs {
		i, ok := itemAt[f.targetID]
		if !ok {
			i = len(items)
			itemAt[f.targetID] = i
			items = append(items, patchItemFindings{})
		}
		items[i].fs = append(items[i].fs, f)
	}
	for i := range items {
		it := &items[i]
		type pk struct{ name, ver, loc string }
		pieceAt := map[pk]int{}
		for _, f := range it.fs {
			k := pk{f.pkgName, f.pkgVersion, f.location}
			at, ok := pieceAt[k]
			if !ok {
				at = len(it.pieces)
				pieceAt[k] = at
				it.pieces = append(it.pieces, patchPieceFindings{piece: PatchPiece{Name: k.name, Installed: k.ver, Path: k.loc}})
			}
			it.pieces[at].fs = append(it.pieces[at].fs, f)
		}
		for j := range it.pieces {
			p := &it.pieces[j]
			versions := make([]string, len(p.fs))
			for n, f := range p.fs {
				versions[n] = f.fixVersions
			}
			p.piece.To = p.fs[0].fixVersions
			if up := version.ResolveUpgrade(p.piece.Installed, versions, p.fs[0].pkgType); up != nil {
				p.piece.To, p.piece.Stay = up.Full, up.Stay
			}
		}
	}
	return items
}

// applyOffers makes the pieces of an OS fix name the version their host would
// really install. It reports whether any host left that open.
func (c *patchContext) applyOffers(items []patchItemFindings) (unconfirmed bool) {
	for i := range items {
		for j := range items[i].pieces {
			p := &items[i].pieces[j]
			for _, f := range p.fs {
				o := c.offer(f)
				if o.to != "" {
					p.piece.To, p.sourceTo = o.to, o.source
				}
				p.piece.Held = p.piece.Held || o.held
				unconfirmed = unconfirmed || o.state != offerReady
			}
		}
	}
	return unconfirmed
}

// patchStay returns the findings an app fix clears without a new major version.
// The fix offers that choice only when every installed copy has it.
func patchStay(items []patchItemFindings) (cleared []*patchRawFinding, ok bool) {
	for _, it := range items {
		for _, p := range it.pieces {
			if p.piece.Stay == "" {
				return nil, false
			}
			for _, f := range p.fs {
				if version.Clears(p.piece.Stay, f.fixVersions, f.pkgType) {
					cleared = append(cleared, f)
				}
			}
		}
	}
	return cleared, len(items) > 0
}

func (s *Store) computePatchSnapshot(ctx context.Context) (*patchSnapshot, error) {
	gen := s.DataVersion()
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// 1. Load what decides each finding's fix.
	c, err := loadPatchContext(ctx, tx)
	if err != nil {
		return nil, err
	}

	// 2. Load vulnerability catalog metadata for currently active vuln IDs.
	advCatalog := make(map[string]*PatchAdvisory, 1024)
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
		advCatalog[id] = &PatchAdvisory{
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

	advOf := func(f *patchRawFinding) *PatchAdvisory {
		if a, ok := advCatalog[f.vulnID]; ok {
			return a
		}
		return &PatchAdvisory{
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

	// 3. Single sequential pass over live current findings (no triage LEFT JOIN, no ORDER BY).
	findings, err := patchFindings(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	if err := c.findUpgrades(ctx, tx, findings); err != nil {
		return nil, err
	}
	if err := c.loadEffects(ctx, tx, findings); err != nil {
		return nil, err
	}

	weekAgo := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	summary := PatchSummary{
		ByHost:        map[int64]int{},
		FixableByHost: map[int64]int{},
		WaitingByHost: map[int64]int{},
		ByGroup:       map[string]PatchGroupSummary{},
	}
	kevTotals := map[string]int{}
	groupKEV := map[[2]string]struct{}{} // group and vulnerability

	type fixGroup struct {
		image *patchImageMeta
		fs    []*patchRawFinding
	}
	fixGroups := map[string]*fixGroup{}
	var fixOrder []string
	blockGroups := map[string][]*patchRawFinding{}
	var blockOrder []string
	byTarget := map[int64][]*patchRawFinding{}

	for _, f := range findings {
		if !c.active(f) {
			continue
		}
		group := summary.ByGroup[f.hostGroup]
		summary.Active++
		group.Active++
		summary.ByHost[f.hostID]++
		if f.firstSeen >= weekAgo {
			summary.Fresh7d++
			group.Fresh7d++
		}
		if f.kev {
			kevTotals[f.vulnID]++
			key := [2]string{f.hostGroup, f.vulnID}
			if _, seen := groupKEV[key]; !seen {
				groupKEV[key] = struct{}{}
				group.KEV++
			}
		}
		byTarget[f.targetID] = append(byTarget[f.targetID], f)

		var refs []patchFixRef
		if refs, f.stuck = c.classify(f); f.stuck == "" {
			summary.Fixable++
			summary.FixableByHost[f.hostID]++
			group.Fixable++
			summary.ByGroup[f.hostGroup] = group
			for _, ref := range refs {
				g, ok := fixGroups[ref.id]
				if !ok {
					g = &fixGroup{image: ref.image}
					fixGroups[ref.id] = g
					fixOrder = append(fixOrder, ref.id)
				}
				g.fs = append(g.fs, f)
			}
			continue
		}

		summary.Waiting++
		summary.WaitingByHost[f.hostID]++
		group.Waiting++
		summary.ByGroup[f.hostGroup] = group
		var bid string
		switch f.stuck {
		case "eol":
			bid = fmt.Sprintf("eol:%d", f.targetID)
		case "image", "unchecked":
			bid = fmt.Sprintf("%s:%d", f.stuck, f.targetID)
		case "owned":
			bid = "owned:" + c.owner(f).name
		case "vendor":
			bid = "vendor:" + c.offer(f).origin + ":" + patchSourceName(f.purl, f.pkgName)
		default:
			bid = f.stuck + ":" + patchSourceName(f.purl, f.pkgName)
		}
		if _, ok := blockGroups[bid]; !ok {
			blockOrder = append(blockOrder, bid)
		}
		blockGroups[bid] = append(blockGroups[bid], f)
	}
	summary.KEV = len(kevTotals)

	buildAdvs := func(fs []*patchRawFinding) []PatchAdvisory {
		type accum struct {
			base    *PatchAdvisory
			hostIDs []int64
			targets []PatchAdvisoryTarget
		}
		idx := make(map[string]int, min(len(fs), 16))
		acc := make([]accum, 0, min(len(fs), 16))
		for _, f := range fs {
			i, ok := idx[f.vulnID]
			if !ok {
				i = len(acc)
				idx[f.vulnID] = i
				acc = append(acc, accum{base: advOf(f)})
			}
			a := &acc[i]
			if !slices.Contains(a.hostIDs, f.hostID) {
				a.hostIDs = append(a.hostIDs, f.hostID)
			}
			if f.targetName != "/" {
				seenTgt := false
				for _, t := range a.targets {
					if t.ID == f.targetID {
						seenTgt = true
						break
					}
				}
				if !seenTgt {
					a.targets = append(a.targets, PatchAdvisoryTarget{
						ID: f.targetID, Name: f.targetName, HostName: f.hostName,
					})
				}
			}
		}
		out := make([]PatchAdvisory, len(acc))
		for i, a := range acc {
			adv := *a.base
			adv.HostIDs = a.hostIDs
			adv.Targets = a.targets
			out[i] = adv
		}
		slices.SortFunc(out, func(a, b PatchAdvisory) int {
			if a.KEV != b.KEV {
				if a.KEV {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(b.EPSS, a.EPSS); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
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

	// 4. Build Fixes.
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

		grouped := patchItems(fs)
		unconfirmed := im != nil || kind == "binary"
		if kind == "os" {
			unconfirmed = c.applyOffers(grouped)
		}
		var effect *PatchEffect
		var effectError string
		if kind == "image" {
			if effect, unconfirmed = c.fixEffect(im, fs); effect == nil {
				effectError = im.effectError
			}
		}
		items := make([]PatchItem, 0, len(grouped))
		var allPieces []PatchPiece
		for _, it := range grouped {
			pieces := make([]PatchPiece, len(it.pieces))
			for i, p := range it.pieces {
				pieces[i] = p.piece
			}
			allPieces = append(allPieces, pieces...)
			items = append(items, PatchItem{
				HostID:   it.fs[0].hostID,
				TargetID: it.fs[0].targetID,
				Target:   it.fs[0].targetName,
				Count:    len(it.fs),
				Pieces:   pieces,
			})
		}

		stayable, stayLabel := false, ""
		var stayFs []*patchRawFinding
		if kind == "app" {
			stayFs, stayable = patchStay(grouped)
		}
		if stayable {
			stays := make([]string, len(allPieces))
			for i, p := range allPieces {
				stays[i] = p.Stay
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
			} else {
				to = im.updateTo()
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
					modSet[p.Name] = struct{}{}
				}
				from = fmt.Sprintf("%d Go modules", len(modSet))
				to = "A newer build"
			} else {
				insts := make([]string, len(allPieces))
				tos := make([]string, len(allPieces))
				for i, p := range allPieces {
					insts[i] = patchTrimEpoch(p.Installed)
					tos[i] = patchTrimEpoch(p.To)
				}
				if kind == "os" {
					// The fix is named after the source package, so show its
					// version: a library can have a number of its own.
					insts, tos = insts[:0], tos[:0]
					for _, it := range grouped {
						for _, p := range it.pieces {
							insts = append(insts, patchTrimEpoch(patchSourceVersion(p.fs[0])))
							tos = append(tos, patchTrimEpoch(cmp.Or(p.sourceTo, p.piece.To)))
						}
					}
				}
				from, to = severalVersions(insts), severalVersions(tos)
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
				Unconfirmed:   unconfirmed,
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
				Effect:        effect,
				EffectError:   effectError,
			},
			search: buildSearch(name, pkgs, fs, imgName),
		})
	}

	slices.SortFunc(builtFixes, func(x, y fixWithMeta) int {
		a, b := x.fx, y.fx
		if c := cmp.Compare(b.KEV, a.KEV); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Counts.Critical, a.Counts.Critical); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})

	fixes := make([]PatchFix, len(builtFixes))
	fixSearch := make([]string, len(builtFixes))
	for i, bf := range builtFixes {
		fixes[i] = bf.fx
		fixSearch[i] = bf.search
	}

	// 5. Build Blocks and per-host waiting vulnerability rows.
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
			eolInfo = c.ended[first.targetID]
		}
		whole := first.stuck == "eol" || first.stuck == "image" || first.stuck == "unchecked"
		var imageStatus string
		if first.stuck == "unchecked" {
			imageStatus = uncheckedStatus(c.imagesByTarget[first.targetID])
		}
		var newerTag string
		if first.stuck == "image" {
			for _, im := range c.imagesByTarget[first.targetID] {
				if newerTag == "" && c.effect(im, first.targetID) != nil {
					newerTag = im.updateTo()
				}
			}
		}
		name := patchSourceName(first.purl, first.pkgName)
		if whole {
			if first.targetName == "/" {
				name = first.hostName
			} else {
				name = first.targetName
			}
		} else if first.stuck == "owned" {
			name = c.owner(first).name
		}
		var origin string
		if first.stuck == "vendor" {
			origin = c.offer(first).origin
		}
		var detail string
		if eolInfo != nil {
			detail = distroLabel(eolInfo.Product) + " " + eolInfo.Cycle
		} else {
			verSeen := map[string]struct{}{}
			var vers []string
			for _, f := range fs {
				v := f.pkgVersion
				if first.stuck == "owned" {
					v = c.owner(f).version
				}
				if _, ok := verSeen[v]; !ok {
					verSeen[v] = struct{}{}
					vers = append(vers, v)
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
				Origin:    origin,

				ImageStatus: imageStatus,
				NewerTag:    newerTag,
			},
			search: buildSearch(name, pkgs, fs, ""),
		})
	}

	slices.SortFunc(builtBlocks, func(x, y blockWithMeta) int {
		a, b := x.bl, y.bl
		if c := cmp.Compare(b.KEV, a.KEV); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Counts.Critical, a.Counts.Critical); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Counts.High, a.Counts.High); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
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
		slices.SortFunc(list, func(a, b PatchWaitingVuln) int {
			if a.KEV != b.KEV {
				if a.KEV {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(b.CVSS, a.CVSS); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})
	}

	// 6. Build remaining (unfixed) advisories per image key for ImagesPage detail.
	imageRemAdvs := make(map[string][]PatchAdvisory, len(c.images))
	for key, im := range c.images {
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
	}, nil
}

// PatchVulnInfo returns the fixes that clear one vulnerability and its findings
// without one, both in the Patch model's terms but read without building it.
func (s *Store) PatchVulnInfo(ctx context.Context, vulnID string) (PatchVulnInfo, error) {
	info := PatchVulnInfo{FixIDs: []string{}, StayFixIDs: []string{}, StuckPackages: []string{}}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return info, err
	}
	defer tx.Rollback()
	c, err := loadPatchContext(ctx, tx)
	if err != nil {
		return info, err
	}
	findings, err := patchFindings(ctx, tx, " AND f.vuln_id = ?", vulnID)
	if err != nil {
		return info, err
	}
	if err := c.findUpgrades(ctx, tx, findings); err != nil {
		return info, err
	}
	if err := c.loadEffects(ctx, tx, findings); err != nil {
		return info, err
	}

	hasApp := false
	for _, f := range findings {
		if !c.active(f) {
			continue
		}
		refs, stuck := c.classify(f)
		if stuck != "" {
			info.StuckCount++
			info.StuckPackages = append(info.StuckPackages, f.pkgName)
		}
		for _, ref := range refs {
			info.FixIDs = append(info.FixIDs, ref.id)
			hasApp = hasApp || ref.id == patchAppFix(f)
		}
	}
	tx.Rollback() // hold one read connection at a time

	if hasApp {
		stays, _, err := s.appStayCache.get(ctx, s, "", 5*time.Minute, s.computeAppStays)
		if err != nil {
			return info, err
		}
		info.StayFixIDs = append(info.StayFixIDs, stays[vulnID]...)
	}
	for _, list := range []*[]string{&info.FixIDs, &info.StayFixIDs, &info.StuckPackages} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return info, nil
}

// computeAppStays returns, for each vulnerability, the app fixes that clear it
// without a new major version. That depends on every installed copy of a
// package, and thousands of vulnerabilities can share one (a kernel), so it is
// worked out for all of them at once and cached.
func (s *Store) computeAppStays(ctx context.Context) (map[string][]string, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	c, err := loadPatchContext(ctx, tx)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT f.vuln_id, f.pkg_name, f.pkg_version, f.pkg_type,
		f.location, f.fix_versions, t.id, h.id, h.grp, h.kind
		FROM findings f
		JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
		JOIN hosts h ON h.id = t.host_id
		WHERE f.is_current = 1 AND f.fix_state = 'fixed' AND f.fix_versions <> ''
		  AND h.kind <> 'central'
		  AND f.pkg_type NOT IN ('deb','apk','rpm','alpm','go-module')
		  AND NOT EXISTS (SELECT 1 FROM container_images ci WHERE ci.target_id = t.id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var findings []*patchRawFinding
	for rows.Next() {
		f := &patchRawFinding{fixState: "fixed"}
		if err := rows.Scan(&f.vulnID, &f.pkgName, &f.pkgVersion, &f.pkgType,
			&f.location, &f.fixVersions, &f.targetID, &f.hostID, &f.hostGroup, &f.hostKind); err != nil {
			return nil, err
		}
		if !version.IsOSPackage(f.pkgType) && c.active(f) {
			findings = append(findings, f)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := c.findUpgrades(ctx, tx, findings); err != nil {
		return nil, err
	}
	apps := map[string][]*patchRawFinding{}
	for _, f := range findings {
		if refs, _ := c.classify(f); len(refs) == 1 && refs[0].id == patchAppFix(f) {
			apps[refs[0].id] = append(apps[refs[0].id], f)
		}
	}
	stays := map[string][]string{}
	for id, fs := range apps {
		cleared, _ := patchStay(patchItems(fs))
		for _, f := range cleared {
			if !slices.Contains(stays[f.vulnID], id) {
				stays[f.vulnID] = append(stays[f.vulnID], id)
			}
		}
	}
	return stays, nil
}
