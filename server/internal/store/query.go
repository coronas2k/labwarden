package store

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/coronas2k/labwarden/server/internal/grype"
)

// Page is a request for one page of a list, plus its sort.
type Page struct {
	Page  int
	Size  int
	Sort  string
	Order string // asc | desc
}

// List is one page of results.
type List[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
	Page  int `json:"page"`
	Size  int `json:"size"`
}

func (p *Page) norm() {
	if p.Page < 1 {
		p.Page = 1
	}
	if p.Size < 1 {
		p.Size = 25
	}
	if p.Size > 500 {
		p.Size = 500
	}
	if p.Order != "asc" {
		p.Order = "desc"
	}
}

func (p Page) limit() string {
	off := int64(math.MaxInt64)
	if p.Page-1 <= math.MaxInt64/p.Size {
		off = int64(p.Page-1) * int64(p.Size)
	}
	return fmt.Sprintf(" LIMIT %d OFFSET %d", p.Size, off)
}

// orderBy resolves a user-supplied sort key against a whitelist; unknown keys
// fall back to def. Values are SQL expressions, never user input.
func (p Page) orderBy(allowed map[string]string, def string, tiebreak string) string {
	expr, ok := allowed[p.Sort]
	if !ok {
		expr = allowed[def]
	}
	return " ORDER BY " + expr + " " + strings.ToUpper(p.Order) + ", " + tiebreak
}

// where accumulates SQL conditions with their arguments.
type where struct {
	conds []string
	args  []any
}

func (w *where) add(cond string, args ...any) {
	w.conds = append(w.conds, cond)
	w.args = append(w.args, args...)
}

func (w *where) in(col string, vals []string) {
	if len(vals) == 0 {
		return
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")
	args := make([]any, len(vals))
	for i, v := range vals {
		args[i] = v
	}
	w.add(col+" IN ("+ph+")", args...)
}

func (w *where) sql() string {
	if len(w.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.conds, " AND ")
}

func like(q string) string {
	q = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
	return "%" + q + "%"
}

// statusFilter maps the UI triage filter onto statuses. "active" (default)
// hides ignored and false-positive findings.
func statusFilter(w *where, col, status string) {
	switch status {
	case "all":
	case "open", "acknowledged", "ignored", "false_positive":
		w.add(col+" = ?", status)
	default:
		w.add(col + " IN ('open','acknowledged')")
	}
}

// FindingFilter narrows current findings.
type FindingFilter struct {
	Q        string
	Severity []string
	Fix      string // fixed | not-fixed | wont-fix | unknown
	HostID   int64
	TargetID int64
	VulnID   string
	Location string // exact package path; "" = any
	Group    string
	Groups   []string
	PkgType    string
	PkgName    string
	PkgVersion string
	NewDays    int // only findings first seen within this many days; 0 = any
	KEV      bool
	Status   string
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cfView(triaged bool) string {
	if triaged {
		return "current_findings"
	}
	return "current_findings_raw"
}

func emptyWithoutTriage(status string) bool {
	return status == "acknowledged" || status == "ignored" || status == "false_positive"
}

func (f FindingFilter) apply(w *where) {
	f.applyFor(w, true)
}

func normSeverities(sevs []string) []string {
	if len(sevs) == 0 {
		return nil
	}
	out := make([]string, len(sevs))
	for i, s := range sevs {
		switch strings.ToLower(s) {
		case "critical":
			out[i] = "Critical"
		case "high":
			out[i] = "High"
		case "medium":
			out[i] = "Medium"
		case "low":
			out[i] = "Low"
		case "negligible":
			out[i] = "Negligible"
		case "unknown":
			out[i] = "Unknown"
		default:
			out[i] = s
		}
	}
	return out
}

func (f FindingFilter) applyFor(w *where, triaged bool) {
	if f.Q != "" {
		q := like(f.Q)
		w.add(`(cf.pkg_name LIKE ? ESCAPE '\' OR cf.host_name LIKE ? ESCAPE '\' OR cf.target_name LIKE ? ESCAPE '\' OR cf.vuln_id IN (
			SELECT id FROM vulns WHERE id LIKE ? ESCAPE '\' OR aliases LIKE ? ESCAPE '\' OR description LIKE ? ESCAPE '\'))`,
			q, q, q, q, q, q)
	}
	if len(f.Severity) > 0 { // by rank: it is in the index that the list reads
		ranks := make([]string, len(f.Severity))
		for i, sev := range normSeverities(f.Severity) {
			ranks[i] = "-1" // an unknown name matches nothing
			if slices.Contains(grype.Severities, sev) {
				ranks[i] = strconv.Itoa(grype.SeverityRank(sev))
			}
		}
		w.add("cf.sev_rank IN (" + strings.Join(ranks, ",") + ")")
	}
	if f.Fix != "" {
		w.in("cf.fix_state", splitCSV(f.Fix))
	}
	if f.HostID > 0 {
		w.add("cf.host_id = ?", f.HostID)
	}
	if f.TargetID > 0 {
		w.add("cf.target_id = ?", f.TargetID)
	}
	if f.VulnID != "" {
		w.add("cf.vuln_id = ?", f.VulnID)
	}
	if f.Location != "" {
		w.add("cf.location = ?", f.Location)
	}
	if len(f.Groups) > 0 {
		w.in("cf.grp", f.Groups)
	} else if f.Group != "" {
		w.add("cf.grp = ?", f.Group)
	}
	if f.PkgType != "" {
		w.in("cf.pkg_type", splitCSV(f.PkgType))
	}
	if f.PkgName != "" {
		w.add("cf.pkg_name = ?", f.PkgName)
	}
	if f.PkgVersion != "" {
		w.add("cf.pkg_version = ?", f.PkgVersion)
	}
	if f.NewDays > 0 {
		if f.NewDays > 365 {
			f.NewDays = 365
		}
		w.add("cf.first_seen >= strftime('%Y-%m-%dT%H:%M:%SZ','now',?)", fmt.Sprintf("-%d days", f.NewDays))
	}
	if f.KEV {
		w.add("cf.kev = 1")
	}
	if triaged {
		statusFilter(w, "cf.status", f.Status)
	}
}

// VulnRow is one vulnerability aggregated across all affected hosts.
type VulnRow struct {
	ID          string  `json:"id"`
	Severity    string  `json:"severity"`
	Description string  `json:"description"`
	Aliases     string  `json:"aliases"`
	CVSS        float64 `json:"cvss"`
	EPSS        float64 `json:"epss"`
	EPSSPct     float64 `json:"epss_pct"`
	KEV         bool    `json:"kev"`
	Risk        float64 `json:"risk"`
	Hosts       int     `json:"hosts"`
	HostNames   string  `json:"host_names,omitempty"`
	Instances   int     `json:"instances"`
	Open        int     `json:"open"`
	Packages    string  `json:"packages"`
	Fixable     bool    `json:"fixable"`
	FirstSeen   string  `json:"first_seen"`
	Status      string  `json:"status"`
}

// vulnSorts holds catalog columns ("v.") and aggregates over the findings.
var vulnSorts = map[string]string{
	"severity":   "(MAX(cf.kev)*10 + MAX(cf.sev_rank))",
	"id":         "v.id",
	"cvss":       "v.cvss_score",
	"epss":       "v.epss",
	"risk":       "v.risk",
	"hosts":      "COUNT(DISTINCT cf.host_id)",
	"instances":  "COUNT(*)",
	"places":     "COUNT(*)",
	"first_seen": "MIN(cf.first_seen)",
	"seen":       "MIN(cf.first_seen)",
	"package":    "MIN(cf.pkg_name)",
}

// ListVulns returns one page of vulnerabilities. It ranks them on the few
// columns the sort needs, and reads the rest for the rows of the page only.
func (s *Store) ListVulns(ctx context.Context, f FindingFilter, p Page) (*List[VulnRow], error) {
	p.norm()
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	out := &List[VulnRow]{Items: []VulnRow{}, Page: p.Page, Size: p.Size}
	triaged, err := hasActiveTriage(ctx, tx)
	if err != nil {
		return nil, err
	}
	if !triaged && emptyWithoutTriage(f.Status) {
		return out, nil
	}

	var w where
	f.applyFor(&w, triaged)
	from := ` FROM ` + cfView(triaged) + ` cf`
	openExpr := `COUNT(*)`
	statusExpr := `'open'`
	if triaged {
		openExpr = `SUM(cf.status IN ('open','acknowledged'))`
		globalStatus := `COALESCE((SELECT status FROM triage_rules t WHERE t.vuln_id=v.id AND t.scope='global' AND t.target_id=0 AND t.host_id=0 AND t.grp='' AND (t.expires_at IS NULL OR t.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))),'open')`
		statusExpr = `CASE WHEN COUNT(DISTINCT cf.status) = 1 THEN MIN(cf.status) ELSE ` + globalStatus + ` END`
	}
	sortKey, ok := vulnSorts[p.Sort]
	if !ok {
		sortKey = vulnSorts["severity"]
	}
	groupKey := "0"
	if !strings.HasPrefix(sortKey, "v.") {
		groupKey, sortKey = sortKey, "g.k"
	}
	const tiebreak = ", v.epss DESC, v.risk DESC, v.id"
	order := strings.ToUpper(p.Order) + tiebreak
	onPage := w
	onPage.conds = append([]string{"cf.vuln_id = p.id"}, w.conds...)
	q := `WITH g AS MATERIALIZED (SELECT cf.vuln_id AS id, ` + groupKey + ` AS k` + from + w.sql() + ` GROUP BY cf.vuln_id),
	      p AS MATERIALIZED (SELECT v.id, ` + sortKey + ` AS k, (SELECT COUNT(*) FROM g) AS total
	        FROM g JOIN vulns v ON v.id = g.id ORDER BY ` + sortKey + ` ` + order + p.limit() + `)
	      SELECT v.id, v.severity, substr(v.description,1,300), v.aliases, v.cvss_score, v.epss, v.epss_pct, v.kev, v.risk,
	        COUNT(DISTINCT cf.host_id), GROUP_CONCAT(DISTINCT cf.host_name ORDER BY cf.host_name), COUNT(*), ` + openExpr + `,
	        GROUP_CONCAT(DISTINCT cf.pkg_name ORDER BY cf.pkg_name), MAX(cf.fix_state='fixed'), MIN(cf.first_seen), ` + statusExpr + `, p.total
	      FROM p CROSS JOIN vulns v ON v.id = p.id CROSS JOIN ` + cfView(triaged) + ` cf` + onPage.sql() + `
	      GROUP BY p.id ORDER BY p.k ` + order
	rows, err := tx.QueryContext(ctx, q, append(w.args[:len(w.args):len(w.args)], w.args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r VulnRow
		if err := rows.Scan(&r.ID, &r.Severity, &r.Description, &r.Aliases, &r.CVSS, &r.EPSS, &r.EPSSPct, &r.KEV, &r.Risk,
			&r.Hosts, &r.HostNames, &r.Instances, &r.Open, &r.Packages, &r.Fixable, &r.FirstSeen, &r.Status, &out.Total); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out.Items) == 0 && p.Page > 1 { // past the last page: no row to carry the total
		err = tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT cf.vuln_id)`+from+w.sql(), w.args...).Scan(&out.Total)
	}
	return out, err
}

// FindingRow is one vulnerable package on one target.
type FindingRow struct {
	ID          int64   `json:"id"`
	VulnID      string  `json:"vuln_id"`
	Aliases     string  `json:"aliases,omitempty"`
	Description string  `json:"description,omitempty"`
	Severity    string  `json:"severity"`
	PkgName     string  `json:"pkg_name"`
	PkgVersion  string  `json:"pkg_version"`
	PkgType     string  `json:"pkg_type"`
	PURL        string  `json:"purl"`
	Location    string  `json:"location"`
	FixState    string  `json:"fix_state"`
	FixVersions string  `json:"fix_versions"`
	Risk        float64 `json:"risk"`
	EPSS        float64 `json:"epss"`
	KEV         bool    `json:"kev"`
	CVSS        float64 `json:"cvss"`
	FirstSeen   string  `json:"first_seen"`
	TargetID    int64   `json:"target_id"`
	TargetName  string  `json:"target_name"`
	HostID      int64   `json:"host_id"`
	HostName    string  `json:"host_name"`
	Group       string  `json:"group"`
	Status      string  `json:"status"`
}

var findingSorts = map[string]string{
	"severity":   "(cf.kev*10 + cf.sev_rank)",
	"vuln_id":    "cf.vuln_id",
	"id":         "cf.vuln_id",
	"package":    "cf.pkg_name",
	"pkg_type":   "cf.pkg_type",
	"fix_state":  "cf.fix_state",
	"risk":       "cf.risk",
	"epss":       "cf.epss",
	"cvss":       "cf.cvss_score",
	"host":       "cf.host_name",
	"target":     "cf.target_name",
	"first_seen": "cf.first_seen",
	"seen":       "cf.first_seen",
}

func findingOrderBy(p Page) string {
	if p.Sort == "" || p.Sort == "severity" {
		if p.Order == "asc" {
			return " ORDER BY cf.kev ASC, cf.sev_rank ASC, cf.epss ASC, cf.risk ASC, cf.id ASC"
		}
		return " ORDER BY cf.kev DESC, cf.sev_rank DESC, cf.epss DESC, cf.risk DESC, cf.id ASC"
	}
	return p.orderBy(findingSorts, "severity", "cf.kev DESC, cf.sev_rank DESC, cf.epss DESC, cf.risk DESC, cf.id")
}

const findingSelectCols = `SELECT cf.id, cf.vuln_id, cf.severity, cf.pkg_name, cf.pkg_version, cf.pkg_type, cf.purl, cf.location,
	cf.fix_state, cf.fix_versions, cf.risk, cf.epss, cf.kev, cf.cvss_score, cf.first_seen, cf.target_id, cf.target_name,
	cf.host_id, cf.host_name, cf.grp, cf.status`

const findingFastSelect = `SELECT f.id, f.vuln_id, f.severity, f.pkg_name, f.pkg_version, f.pkg_type, f.purl, f.location,
	f.fix_state, f.fix_versions, f.risk, f.epss, f.kev, f.cvss_score, f.first_seen, t.id, t.name,
	h.id, h.name, h.grp, 'open'
	FROM findings f
	CROSS JOIN targets t ON t.latest_scan_id = f.scan_id AND t.retired_at IS NULL
	CROSS JOIN hosts h ON h.id = t.host_id
	WHERE f.is_current = 1
	ORDER BY f.kev DESC, f.sev_rank DESC, f.epss DESC, f.risk DESC, f.id ASC`

func scanFinding(rows *sql.Rows) (FindingRow, error) {
	var r FindingRow
	err := rows.Scan(&r.ID, &r.VulnID, &r.Severity, &r.PkgName, &r.PkgVersion, &r.PkgType, &r.PURL, &r.Location,
		&r.FixState, &r.FixVersions, &r.Risk, &r.EPSS, &r.KEV, &r.CVSS, &r.FirstSeen, &r.TargetID, &r.TargetName,
		&r.HostID, &r.HostName, &r.Group, &r.Status)
	return r, err
}

func (s *Store) ListFindings(ctx context.Context, f FindingFilter, p Page) (*List[FindingRow], error) {
	p.norm()
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	out := &List[FindingRow]{Items: []FindingRow{}, Page: p.Page, Size: p.Size}
	triaged, err := hasActiveTriage(ctx, tx)
	if err != nil {
		return nil, err
	}
	if !triaged && emptyWithoutTriage(f.Status) {
		return out, nil
	}

	var w where
	f.applyFor(&w, triaged)
	base := ` FROM ` + cfView(triaged) + ` cf` + w.sql()
	countQ := `SELECT COUNT(*)` + base
	if !triaged && len(w.conds) == 0 {
		countQ = `SELECT COUNT(*) FROM findings WHERE is_current = 1`
	}
	if err := tx.QueryRowContext(ctx, countQ, w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	if out.Total == 0 {
		return out, nil
	}
	var query string
	if !triaged && len(w.conds) == 0 && (p.Sort == "" || p.Sort == "severity") && p.Order == "desc" {
		query = findingFastSelect + p.limit()
	} else {
		query = findingSelectCols + base + findingOrderBy(p) + p.limit()
	}
	rows, err := tx.QueryContext(ctx, query, w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := enrichFindingVulnMeta(ctx, tx, out.Items); err != nil {
		return nil, err
	}
	return out, nil
}

func enrichFindingVulnMeta(ctx context.Context, tx *sql.Tx, items []FindingRow) error {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	var ids []string
	for _, it := range items {
		if _, ok := seen[it.VulnID]; !ok {
			seen[it.VulnID] = struct{}{}
			ids = append(ids, it.VulnID)
		}
	}
	var w where
	w.in("id", ids)
	rows, err := tx.QueryContext(ctx, `SELECT id, aliases, substr(description,1,300) FROM vulns`+w.sql(), w.args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	type meta struct{ aliases, desc string }
	byID := make(map[string]meta, len(ids))
	for rows.Next() {
		var id, aliases, desc string
		if err := rows.Scan(&id, &aliases, &desc); err != nil {
			return err
		}
		byID[id] = meta{aliases: aliases, desc: desc}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range items {
		if m, ok := byID[items[i].VulnID]; ok {
			items[i].Aliases = m.aliases
			items[i].Description = m.desc
		}
	}
	return nil
}

// StreamFindings iterates every finding matching f in a single read-only
// transaction, calling fn for each row in p's sort order. Returning a non-nil
// error from fn stops iteration and returns that error.
func (s *Store) StreamFindings(ctx context.Context, f FindingFilter, p Page, fn func(FindingRow) error) error {
	p.norm()
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	triaged, err := hasActiveTriage(ctx, tx)
	if err != nil {
		return err
	}
	if !triaged && emptyWithoutTriage(f.Status) {
		return nil
	}

	var w where
	f.applyFor(&w, triaged)
	base := ` FROM ` + cfView(triaged) + ` cf` + w.sql()
	rows, err := tx.QueryContext(ctx, findingSelectCols+base+findingOrderBy(p), w.args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		r, err := scanFinding(rows)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// VulnDetail is the full catalog record plus its triage state.
type VulnDetail struct {
	ID          string  `json:"id"`
	Severity    string  `json:"severity"`
	Description string  `json:"description"`
	DataSource  string  `json:"data_source"`
	Namespace   string  `json:"namespace"`
	URLs        string  `json:"urls"` // JSON array
	CVSS        float64 `json:"cvss"`
	CVSSVector  string  `json:"cvss_vector"`
	EPSS        float64 `json:"epss"`
	EPSSPct     float64 `json:"epss_pct"`
	KEV         bool    `json:"kev"`
	CWEs        string  `json:"cwes"`
	Aliases     string  `json:"aliases"`
	Risk        float64 `json:"risk"`
	FirstSeen   string  `json:"first_seen"`
	UpdatedAt   string  `json:"updated_at"`
	Status      string  `json:"status"`
	Note        string  `json:"note"`
	ExpiresAt   string  `json:"expires_at"` // active global rule's expiry; "" when none
}

var ErrNotFound = sql.ErrNoRows

func (s *Store) GetVuln(ctx context.Context, id string) (*VulnDetail, error) {
	d, err := s.getVulnByID(ctx, id)
	if err != ErrNotFound || id == "" {
		return d, err
	}
	// Resolve alias links (e.g. CVE-2024-xxxx when catalog primary ID is GHSA-xxxx).
	rows, qErr := s.r.QueryContext(ctx, `SELECT id, aliases FROM vulns WHERE aliases LIKE ? ESCAPE '\' LIMIT 50`, like(id))
	if qErr != nil {
		return nil, qErr
	}
	var canonical string
	for rows.Next() {
		var vid, aliases string
		if scanErr := rows.Scan(&vid, &aliases); scanErr != nil {
			rows.Close()
			return nil, scanErr
		}
		for _, a := range patchSplitList(aliases) {
			if a == id {
				canonical = vid
				break
			}
		}
		if canonical != "" {
			break
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if canonical == "" {
		return nil, ErrNotFound
	}
	return s.getVulnByID(ctx, canonical)
}

func (s *Store) getVulnByID(ctx context.Context, id string) (*VulnDetail, error) {
	var d VulnDetail
	var exp sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT v.id, v.severity, v.description, v.data_source, v.namespace, v.urls, v.cvss_score, v.cvss_vector,
		v.epss, v.epss_pct, v.kev, v.cwes, v.aliases, v.risk, v.first_seen, v.updated_at,
		COALESCE(t.status,'open'), COALESCE(t.note,''), t.expires_at
		FROM vulns v LEFT JOIN triage_rules t
		  ON t.vuln_id=v.id AND t.scope='global' AND t.target_id=0 AND t.host_id=0 AND t.grp=''
		 AND (t.expires_at IS NULL OR t.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now'))
		WHERE v.id=?`, id).Scan(
		&d.ID, &d.Severity, &d.Description, &d.DataSource, &d.Namespace, &d.URLs, &d.CVSS, &d.CVSSVector,
		&d.EPSS, &d.EPSSPct, &d.KEV, &d.CWEs, &d.Aliases, &d.Risk, &d.FirstSeen, &d.UpdatedAt, &d.Status, &d.Note, &exp)
	if err != nil {
		return nil, err
	}
	d.ExpiresAt = exp.String
	return &d, nil
}

var TriageStatuses = map[string]bool{"open": true, "acknowledged": true, "ignored": true, "false_positive": true}

// VulnScopeHost identifies an affected host for triage scope selection and exposure calculation.
type VulnScopeHost struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group"`
}

// VulnScopeTarget identifies a non-root affected target (e.g. container image) for triage scope selection.
type VulnScopeTarget struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	HostName string `json:"host_name"`
}

// VulnScopes holds the deduplicated host and non-root target scopes across one or more vulnerabilities.
type VulnScopes struct {
	Hosts   []VulnScopeHost   `json:"hosts"`
	Targets []VulnScopeTarget `json:"targets"`
}

// VulnDetailMeta holds unbounded scope and status summaries for GET /api/v1/vulnerabilities/{id}.
type VulnDetailMeta struct {
	Hosts           []VulnScopeHost
	Targets         []VulnScopeTarget
	ActiveCount     int
	EffectiveStatus string
}

const maxScopeVulnIDs = 200

func queryVulnScopesTx(ctx context.Context, tx *sql.Tx, vulnIDs []string) (*VulnScopes, error) {
	out := &VulnScopes{Hosts: []VulnScopeHost{}, Targets: []VulnScopeTarget{}}
	if len(vulnIDs) == 0 {
		return out, nil
	}
	var hw where
	hw.in("cf.vuln_id", vulnIDs)
	hRows, err := tx.QueryContext(ctx, `SELECT DISTINCT cf.host_id, cf.host_name, cf.grp
		FROM current_findings_raw cf`+hw.sql()+` ORDER BY cf.host_name, cf.host_id`, hw.args...)
	if err != nil {
		return nil, err
	}
	for hRows.Next() {
		var h VulnScopeHost
		if err := hRows.Scan(&h.ID, &h.Name, &h.Group); err != nil {
			hRows.Close()
			return nil, err
		}
		out.Hosts = append(out.Hosts, h)
	}
	if err := hRows.Err(); err != nil {
		return nil, err
	}
	if err := hRows.Close(); err != nil {
		return nil, err
	}

	var tw where
	tw.in("cf.vuln_id", vulnIDs)
	tw.add("cf.target_name <> '/'")
	tRows, err := tx.QueryContext(ctx, `SELECT DISTINCT cf.target_id, cf.target_name, cf.host_name
		FROM current_findings_raw cf`+tw.sql()+` ORDER BY cf.host_name, cf.target_name, cf.target_id`, tw.args...)
	if err != nil {
		return nil, err
	}
	for tRows.Next() {
		var t VulnScopeTarget
		if err := tRows.Scan(&t.ID, &t.Name, &t.HostName); err != nil {
			tRows.Close()
			return nil, err
		}
		out.Targets = append(out.Targets, t)
	}
	if err := tRows.Err(); err != nil {
		return nil, err
	}
	if err := tRows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

// VulnDetailMeta returns complete affected host/target summaries, active count
// (open + acknowledged), and effective status across all current findings of vulnID.
func (s *Store) VulnDetailMeta(ctx context.Context, vulnID, globalStatus string) (*VulnDetailMeta, error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	scopes, err := queryVulnScopesTx(ctx, tx, []string{vulnID})
	if err != nil {
		return nil, err
	}
	meta := &VulnDetailMeta{
		Hosts:           scopes.Hosts,
		Targets:         scopes.Targets,
		EffectiveStatus: globalStatus,
	}
	triaged, err := hasActiveTriage(ctx, tx)
	if err != nil {
		return nil, err
	}
	if !triaged {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM current_findings_raw WHERE vuln_id = ?`, vulnID).Scan(&meta.ActiveCount); err != nil {
			return nil, err
		}
		return meta, nil
	}
	var total, distinctStatus int
	var minStatus string
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(status IN ('open','acknowledged')), 0),
		COUNT(DISTINCT status), COALESCE(MIN(status), '')
		FROM current_findings WHERE vuln_id = ?`, vulnID).Scan(&total, &meta.ActiveCount, &distinctStatus, &minStatus); err != nil {
		return nil, err
	}
	if total > 0 && distinctStatus == 1 && minStatus != "" {
		meta.EffectiveStatus = minStatus
	}
	return meta, nil
}

// VulnScopes returns the deduplicated affected hosts and non-root targets across up to 200 vulnerabilities.
func (s *Store) VulnScopes(ctx context.Context, vulnIDs []string) (*VulnScopes, error) {
	seen := make(map[string]struct{}, len(vulnIDs))
	ids := make([]string, 0, len(vulnIDs))
	for _, raw := range vulnIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) > maxScopeVulnIDs {
		return nil, fmt.Errorf("%w: at most %d vulnerability IDs per request", ErrInvalid, maxScopeVulnIDs)
	}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return queryVulnScopesTx(ctx, tx, ids)
}
