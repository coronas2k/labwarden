package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/coronas2k/labwarden/server/internal/eol"
)

// staleAfterSec is the fallback silence threshold for hosts that never
// declared a scan interval.
const staleAfterSec = 26 * 3600

// hostStatusSQL classifies a host: failing (last run reported an error),
// stale (silent for 2.5x its interval) or ok.
var hostStatusSQL = fmt.Sprintf(`CASE
	WHEN (julianday('now') - julianday(h.last_seen)) * 86400 >
	     (CASE WHEN h.interval_sec > 0 THEN h.interval_sec * 2.5 ELSE %d END) THEN 'stale'
	WHEN h.last_run_status = 'error' THEN 'failing'
	ELSE 'ok' END`, staleAfterSec)

type Counts struct {
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Negligible int `json:"negligible"`
	Unknown    int `json:"unknown"`
	Total      int `json:"total"`
	Fixable    int `json:"fixable"`
}

func (c *Counts) addRank(rank int) {
	switch rank {
	case 5:
		c.Critical++
	case 4:
		c.High++
	case 3:
		c.Medium++
	case 2:
		c.Low++
	case 1:
		c.Negligible++
	case 0:
		c.Unknown++
	}
}

func (c Counts) count(sev string) (int, bool) {
	switch sev {
	case "Critical":
		return c.Critical, true
	case "High":
		return c.High, true
	case "Medium":
		return c.Medium, true
	case "Low":
		return c.Low, true
	case "Negligible":
		return c.Negligible, true
	case "Unknown":
		return c.Unknown, true
	default:
		return 0, false
	}
}

type HostRow struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Kind          string    `json:"kind"`
	Group         string    `json:"group"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	IP            string    `json:"ip"`
	AgentVersion  string    `json:"agent_version"`
	Notes         string    `json:"notes"`
	IntervalSec   int       `json:"interval_sec"`
	FirstSeen     string    `json:"first_seen"`
	LastSeen      string    `json:"last_seen"`
	LastRunStatus string    `json:"last_run_status"`
	Status        string    `json:"status"`
	Targets               int       `json:"targets"`
	Score                 int       `json:"score"`
	KEV                   int       `json:"kev"`
	EOL                   *eol.Info `json:"eol,omitempty"`
	EOLTargets            int       `json:"eol_targets,omitempty"`
	EOLApproachingTargets int       `json:"eol_approaching_targets,omitempty"`
	Counts
}

// activeTotalsSQL gives rows that add up to each live target's active findings:
// the totals that its latest scan was stored with, less one row for every
// finding that triage hides. Whatever deletes findings of a live target's latest
// scan must therefore store a new scan as well.
const activeTotalsSQL = `
	SELECT t.id target_id, t.host_id, s.critical c, s.high h, s.medium m, s.low l, s.negligible n, s.unknown u, s.total t, s.fixable f
	  FROM targets t JOIN scans s ON s.id = t.latest_scan_id WHERE t.retired_at IS NULL
	UNION ALL
	SELECT target_id, host_id, -(severity='Critical'), -(severity='High'), -(severity='Medium'), -(severity='Low'),
	  -(severity='Negligible'), -(severity='Unknown'), -1, -(fix_state='fixed')
	  FROM current_findings
	  WHERE vuln_id IN (SELECT vuln_id FROM triage_rules WHERE ` + activeNow + `) AND status NOT IN ('open','acknowledged')`

// hostCountsSQL counts the active findings per host, and the distinct
// known-exploited vulnerabilities among them (k).
const hostCountsSQL = `
	SELECT host_id, SUM(c) c, SUM(h) h, SUM(m) m, SUM(l) l, SUM(n) n, SUM(u) u, SUM(t) t, SUM(f) f, SUM(k) k FROM (
	  SELECT host_id, c, h, m, l, n, u, t, f, 0 k FROM (` + activeTotalsSQL + `)
	  UNION ALL
	  SELECT host_id, 0, 0, 0, 0, 0, 0, 0, 0, COUNT(DISTINCT vuln_id)
	    FROM current_findings WHERE kev = 1 AND status IN ('open','acknowledged') GROUP BY host_id
	) GROUP BY host_id`

// score weights severities so the "most exposed" sort is meaningful.
const scoreSQL = `(COALESCE(c.c,0)*100 + COALESCE(c.h,0)*20 + COALESCE(c.m,0)*5 + COALESCE(c.l,0))`

var hostSorts = map[string]string{
	"name":      "h.name",
	"group":     "h.grp",
	"kind":      "h.kind",
	"last_seen": "h.last_seen",
	"critical":  "COALESCE(c.c,0)",
	"high":      "COALESCE(c.h,0)",
	"total":     "COALESCE(c.t,0)",
	"score":     scoreSQL,
	"status":    "status",
	"targets":   "targets",
}

type HostFilter struct {
	Q      string
	Group  string
	Groups []string
	Kind   string
	Status string
	EOL    string
}

func (s *Store) ListHosts(ctx context.Context, f HostFilter, p Page) (*List[HostRow], error) {
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return listHostsQ(ctx, tx, f, p, true)
}

func listHostsQ(ctx context.Context, q sqler, f HostFilter, p Page, withEOL bool) (*List[HostRow], error) {
	p.norm()
	var idx eolIndex
	var targetEOL map[int64][2]int
	if withEOL || f.EOL != "" {
		var err error
		idx, err = eolIndexQ(ctx, q)
		if err != nil {
			return nil, err
		}
		targetEOL, err = hostTargetEOLCountsQ(ctx, q, idx)
		if err != nil {
			return nil, err
		}
	}
	var w where
	if f.Q != "" {
		w.add(`(h.name LIKE ? ESCAPE '\' OR h.ip LIKE ? ESCAPE '\' OR h.os LIKE ? ESCAPE '\' OR h.grp LIKE ? ESCAPE '\')`,
			like(f.Q), like(f.Q), like(f.Q), like(f.Q))
	}
	if len(f.Groups) > 0 {
		w.in("h.grp", f.Groups)
	} else if f.Group != "" {
		w.add("h.grp = ?", f.Group)
	}
	if f.Kind != "" {
		w.add("h.kind = ?", f.Kind)
	}
	if f.Status != "" {
		w.add(hostStatusSQL+" = ?", f.Status)
	}
	from := ` FROM hosts h LEFT JOIN (` + hostCountsSQL + `) c ON c.host_id = h.id` + w.sql()
	out := &List[HostRow]{Items: []HostRow{}, Page: p.Page, Size: p.Size}
	limit := ""
	if f.EOL == "" {
		// All HostFilter predicates reference hosts h only, so COUNT(*) skips hostCountsSQL.
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts h`+w.sql(), w.args...).Scan(&out.Total); err != nil {
			return nil, err
		}
		limit = p.limit()
	}
	query := `SELECT h.id, h.name, h.kind, h.grp, h.os, h.arch, h.ip, h.agent_version, h.notes, h.interval_sec, h.first_seen, h.last_seen,
		h.last_run_status, ` + hostStatusSQL + ` AS status,
		(SELECT COUNT(*) FROM targets t WHERE t.host_id=h.id AND t.retired_at IS NULL) AS targets, ` + scoreSQL + `, COALESCE(c.k,0),
		COALESCE(c.c,0), COALESCE(c.h,0), COALESCE(c.m,0), COALESCE(c.l,0), COALESCE(c.n,0), COALESCE(c.u,0), COALESCE(c.t,0), COALESCE(c.f,0)` +
		from + p.orderBy(hostSorts, "score", "h.name") + limit
	rows, err := q.QueryContext(ctx, query, w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		if withEOL || f.EOL != "" {
			r.EOL = idx.host(r.Kind, r.OS)
			tc := targetEOL[r.ID]
			r.EOLTargets, r.EOLApproachingTargets = tc[0], tc[1]
		}
		if f.EOL != "" {
			// Count and paginate after matching, keeping only the requested page.
			if !matchesHostEOL(r.EOL, r.EOLTargets, r.EOLApproachingTargets, f.EOL) {
				continue
			}
			out.Total++
			if (out.Total-1)/p.Size != p.Page-1 {
				continue
			}
		}
		out.Items = append(out.Items, *r)
	}
	return out, rows.Err()
}

type scanner interface{ Scan(...any) error }

func scanHost(sc scanner) (*HostRow, error) {
	var r HostRow
	err := sc.Scan(&r.ID, &r.Name, &r.Kind, &r.Group, &r.OS, &r.Arch, &r.IP, &r.AgentVersion, &r.Notes, &r.IntervalSec,
		&r.FirstSeen, &r.LastSeen, &r.LastRunStatus, &r.Status, &r.Targets, &r.Score, &r.KEV,
		&r.Critical, &r.High, &r.Medium, &r.Low, &r.Negligible, &r.Unknown, &r.Total, &r.Fixable)
	return &r, err
}

func (s *Store) GetHost(ctx context.Context, id int64) (*HostRow, error) {
	row := s.r.QueryRowContext(ctx, `SELECT h.id, h.name, h.kind, h.grp, h.os, h.arch, h.ip, h.agent_version, h.notes, h.interval_sec,
		h.first_seen, h.last_seen, h.last_run_status, `+hostStatusSQL+`,
		(SELECT COUNT(*) FROM targets t WHERE t.host_id=h.id AND t.retired_at IS NULL), `+scoreSQL+`, COALESCE(c.k,0),
		COALESCE(c.c,0), COALESCE(c.h,0), COALESCE(c.m,0), COALESCE(c.l,0), COALESCE(c.n,0), COALESCE(c.u,0), COALESCE(c.t,0), COALESCE(c.f,0)
		FROM hosts h LEFT JOIN (`+hostCountsSQL+`) c ON c.host_id = h.id WHERE h.id=?`, id)
	h, err := scanHost(row)
	if err != nil {
		return nil, err
	}
	idx, err := s.eolIndex(ctx)
	if err != nil {
		return nil, err
	}
	h.EOL = idx.host(h.Kind, h.OS)
	eolN, appN, err := s.hostTargetEOLCountsFor(ctx, idx, h.ID)
	if err != nil {
		return nil, err
	}
	h.EOLTargets, h.EOLApproachingTargets = eolN, appN
	return h, nil
}

func (s *Store) UpdateHost(ctx context.Context, id int64, group, notes *string) error {
	var sets []string
	var args []any
	if group != nil {
		g := strings.TrimSpace(*group)
		if g == "" {
			g = "default"
		}
		sets, args = append(sets, "grp=?"), append(args, g)
	}
	if notes != nil {
		sets, args = append(sets, "notes=?"), append(args, *notes)
	}
	if len(sets) == 0 {
		return nil
	}
	res, err := s.w.ExecContext(ctx, `UPDATE hosts SET `+strings.Join(sets, ",")+` WHERE id=?`, append(args, id)...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if group != nil {
		s.markDailyDirty()
	}
	s.bumpGen()
	return nil
}

// DeleteHost removes a host with all its scans and ends its agent credential.
func (s *Store) DeleteHost(ctx context.Context, id int64) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE agent_credentials SET revoked_at=? WHERE revoked_at IS NULL
		AND host=(SELECT name FROM hosts WHERE id=?)`, now(), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM triage_rules
		WHERE (scope='host' AND host_id=?)
		   OR (scope='target' AND target_id IN (SELECT id FROM targets WHERE host_id=?))`, id, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := pruneOrphanSBOMPackagesTx(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.markDailyDirty()
	s.bumpGen()
	return nil
}

type TargetRow struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Distro      string    `json:"distro"`
	FirstSeen   string    `json:"first_seen"`
	LastScanned string    `json:"last_scanned"`
	RetiredAt   string    `json:"retired_at"`
	HasSBOM     bool      `json:"has_sbom"`
	EOL         *eol.Info `json:"eol,omitempty"`
	Counts
}

func (s *Store) HostTargets(ctx context.Context, hostID int64) ([]TargetRow, error) {
	idx, err := s.eolIndex(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT t.id, t.name, t.type, t.distro, t.first_seen, t.last_scanned, COALESCE(t.retired_at,''),
		COALESCE(c.c,0), COALESCE(c.h,0), COALESCE(c.m,0), COALESCE(c.l,0), COALESCE(c.n,0), COALESCE(c.u,0), COALESCE(c.t,0), COALESCE(c.f,0),
		ts.target_id IS NOT NULL
		FROM targets t LEFT JOIN (
		  SELECT target_id, SUM(c) c, SUM(h) h, SUM(m) m, SUM(l) l, SUM(n) n, SUM(u) u, SUM(t) t, SUM(f) f
		  FROM (`+activeTotalsSQL+`) GROUP BY target_id) c ON c.target_id = t.id
		LEFT JOIN target_sboms ts ON ts.target_id = t.id
		WHERE t.host_id=? ORDER BY t.retired_at IS NOT NULL, t.name`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TargetRow{}
	for rows.Next() {
		var r TargetRow
		if err := rows.Scan(&r.ID, &r.Name, &r.Type, &r.Distro, &r.FirstSeen, &r.LastScanned, &r.RetiredAt,
			&r.Critical, &r.High, &r.Medium, &r.Low, &r.Negligible, &r.Unknown, &r.Total, &r.Fixable, &r.HasSBOM); err != nil {
			return nil, err
		}
		r.EOL = idx.lookup(eol.NormalizeDistro(r.Distro))
		out = append(out, r)
	}
	return out, rows.Err()
}

type GroupRow struct {
	Name  string `json:"name"`
	Hosts int    `json:"hosts"`
	Stale int    `json:"stale"`
	Counts
}

func (s *Store) ListGroups(ctx context.Context) ([]GroupRow, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT h.grp, COUNT(*), SUM(`+hostStatusSQL+` = 'stale'),
		COALESCE(SUM(c.c),0), COALESCE(SUM(c.h),0), COALESCE(SUM(c.m),0), COALESCE(SUM(c.l),0), COALESCE(SUM(c.n),0),
		COALESCE(SUM(c.u),0), COALESCE(SUM(c.t),0), COALESCE(SUM(c.f),0)
		FROM hosts h LEFT JOIN (`+hostCountsSQL+`) c ON c.host_id = h.id GROUP BY h.grp ORDER BY h.grp`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GroupRow{}
	for rows.Next() {
		var r GroupRow
		if err := rows.Scan(&r.Name, &r.Hosts, &r.Stale, &r.Critical, &r.High, &r.Medium, &r.Low, &r.Negligible,
			&r.Unknown, &r.Total, &r.Fixable); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type ScanRow struct {
	ID           int64  `json:"id"`
	HostID       int64  `json:"host_id"`
	HostName     string `json:"host_name"`
	TargetID     int64  `json:"target_id"`
	TargetName   string `json:"target_name"`
	TargetType   string `json:"target_type"`
	Source       string `json:"source"`
	RunID        string `json:"run_id"`
	GrypeVersion string `json:"grype_version"`
	DBBuilt      string `json:"db_built"`
	ScannedAt    string `json:"scanned_at"`
	ReceivedAt   string `json:"received_at"`
	DurationMS   int64  `json:"duration_ms"`
	New          int    `json:"new"`
	FixedCount   int    `json:"fixed"`
	Counts
}

var scanSorts = map[string]string{
	"received_at": "s.id",
	"host":        "h.name",
	"target":      "t.name",
	"total":       "s.total",
	"critical":    "s.critical",
	"duration":    "s.duration_ms",
}

type ScanFilter struct {
	HostID   int64
	TargetID int64
	Q        string
	Source   string
}

func (s *Store) ListScans(ctx context.Context, f ScanFilter, p Page) (*List[ScanRow], error) {
	p.norm()
	var w where
	if f.HostID > 0 {
		w.add("s.host_id = ?", f.HostID)
	}
	if f.TargetID > 0 {
		w.add("s.target_id = ?", f.TargetID)
	}
	w.in("s.source", splitCSV(f.Source))
	if f.Q != "" {
		w.add(`(h.name LIKE ? ESCAPE '\' OR t.name LIKE ? ESCAPE '\')`, like(f.Q), like(f.Q))
	}
	from := ` FROM scans s JOIN hosts h ON h.id=s.host_id JOIN targets t ON t.id=s.target_id` + w.sql()
	out := &List[ScanRow]{Items: []ScanRow{}, Page: p.Page, Size: p.Size}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*)`+from, w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT s.id, s.host_id, h.name, s.target_id, t.name, t.type, s.source, s.run_id, s.grype_version,
		s.db_built, s.scanned_at, s.received_at, s.duration_ms, s.new_count, s.fixed_count,
		s.critical, s.high, s.medium, s.low, s.negligible, s.unknown, s.total, s.fixable`+
		from+p.orderBy(scanSorts, "received_at", "s.id DESC")+p.limit(), w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r ScanRow
		if err := rows.Scan(&r.ID, &r.HostID, &r.HostName, &r.TargetID, &r.TargetName, &r.TargetType, &r.Source, &r.RunID,
			&r.GrypeVersion, &r.DBBuilt, &r.ScannedAt, &r.ReceivedAt, &r.DurationMS, &r.New, &r.FixedCount,
			&r.Critical, &r.High, &r.Medium, &r.Low, &r.Negligible, &r.Unknown, &r.Total, &r.Fixable); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	return out, rows.Err()
}

// DiffFinding is one finding row in a scan diff.
type DiffFinding struct {
	VulnID      string  `json:"vuln_id"`
	Severity    string  `json:"severity"`
	PkgName     string  `json:"pkg_name"`
	PkgVersion  string  `json:"pkg_version"`
	PkgType     string  `json:"pkg_type"`
	Location    string  `json:"location"`
	FixState    string  `json:"fix_state"`
	FixVersions string  `json:"fix_versions"`
	KEV         bool    `json:"kev"`
	CVSS        float64 `json:"cvss"`
	EPSS        float64 `json:"epss"`
	Risk        float64 `json:"risk"`
	FirstSeen   string  `json:"first_seen"`
}

// ScanDiff compares a scan with the previous scan of the same target.
// Available is false when there is no previous scan or its findings were
// pruned by the two-scan retention policy.
type ScanDiff struct {
	Scan           ScanRow       `json:"scan"`
	PreviousScanID int64         `json:"previous_scan_id"`
	Available      bool          `json:"available"`
	Reason         string        `json:"reason,omitempty"`
	Added          []DiffFinding `json:"added"`
	Resolved       []DiffFinding `json:"resolved"`
}

// diffCols lists the finding columns that make up a DiffFinding.
const diffCols = `vuln_id, severity, pkg_name, pkg_version, pkg_type, location,
	fix_state, fix_versions, kev, cvss_score, epss, risk, first_seen`

const diffOrder = ` ORDER BY kev DESC, sev_rank DESC, risk DESC, vuln_id, pkg_name`

func (s *Store) scanDiffFindings(ctx context.Context, scanID, otherID int64, inOther bool) ([]DiffFinding, error) {
	q := `SELECT ` + diffCols + ` FROM findings f WHERE f.scan_id=? AND `
	if !inOther {
		q += `NOT `
	}
	q += `EXISTS (SELECT 1 FROM findings p WHERE p.scan_id=? AND p.vuln_id=f.vuln_id
		AND p.pkg_name=f.pkg_name AND p.pkg_type=f.pkg_type AND p.location=f.location)` + diffOrder
	rows, err := s.r.QueryContext(ctx, q, scanID, otherID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DiffFinding{}
	for rows.Next() {
		var d DiffFinding
		if err := rows.Scan(&d.VulnID, &d.Severity, &d.PkgName, &d.PkgVersion, &d.PkgType, &d.Location,
			&d.FixState, &d.FixVersions, &d.KEV, &d.CVSS, &d.EPSS, &d.Risk, &d.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ScanDiff returns the findings added and resolved between scanID and the
// previous scan of its target.
func (s *Store) ScanDiff(ctx context.Context, scanID int64) (*ScanDiff, error) {
	d := &ScanDiff{Added: []DiffFinding{}, Resolved: []DiffFinding{}}
	var latest sql.NullInt64
	var retiredAt sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT s.id, s.host_id, h.name, s.target_id, t.name, t.type, s.source, s.run_id, s.grype_version,
		s.db_built, s.scanned_at, s.received_at, s.duration_ms, s.new_count, s.fixed_count,
		s.critical, s.high, s.medium, s.low, s.negligible, s.unknown, s.total, s.fixable, t.latest_scan_id, t.retired_at
		FROM scans s JOIN hosts h ON h.id=s.host_id JOIN targets t ON t.id=s.target_id WHERE s.id=?`, scanID).Scan(
		&d.Scan.ID, &d.Scan.HostID, &d.Scan.HostName, &d.Scan.TargetID, &d.Scan.TargetName, &d.Scan.TargetType,
		&d.Scan.Source, &d.Scan.RunID, &d.Scan.GrypeVersion, &d.Scan.DBBuilt, &d.Scan.ScannedAt, &d.Scan.ReceivedAt,
		&d.Scan.DurationMS, &d.Scan.New, &d.Scan.FixedCount,
		&d.Scan.Critical, &d.Scan.High, &d.Scan.Medium, &d.Scan.Low, &d.Scan.Negligible, &d.Scan.Unknown,
		&d.Scan.Total, &d.Scan.Fixable, &latest, &retiredAt)
	if err != nil {
		return nil, err
	}
	var prevTotal int
	err = s.r.QueryRowContext(ctx, `SELECT id, total FROM scans WHERE target_id=? AND id<? ORDER BY id DESC LIMIT 1`,
		d.Scan.TargetID, scanID).Scan(&d.PreviousScanID, &prevTotal)
	if errors.Is(err, sql.ErrNoRows) {
		d.Reason = "First scan of this target"
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	if retiredAt.Valid && retiredAt.String != "" {
		d.Reason = "Findings for retired targets are no longer retained"
		return d, nil
	}
	if !latest.Valid || scanID != latest.Int64 {
		d.Reason = "Findings for earlier scans are no longer retained (only the latest two scans per target keep per-finding details)"
		return d, nil
	}
	if d.Scan.Total > 0 {
		var has bool
		if err := s.r.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE scan_id=?)`, scanID).Scan(&has); err != nil {
			return nil, err
		}
		if !has {
			d.Reason = "Findings for this scan are no longer retained"
			return d, nil
		}
	}
	if prevTotal > 0 {
		var has bool
		if err := s.r.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE scan_id=?)`, d.PreviousScanID).Scan(&has); err != nil {
			return nil, err
		}
		if !has {
			d.Reason = "Findings for the previous scan are no longer retained"
			return d, nil
		}
	}
	if d.Added, err = s.scanDiffFindings(ctx, scanID, d.PreviousScanID, false); err != nil {
		return nil, err
	}
	if d.Resolved, err = s.scanDiffFindings(ctx, d.PreviousScanID, scanID, false); err != nil {
		return nil, err
	}
	d.Available = true
	return d, nil
}
