package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/coronas2k/labwarden/server/internal/packages"
)

type PackageEntry = packages.Package

// ReplaceTargetPackages checks the pointer in the same write transaction as
// the replacement. A slow job can never overwrite a newer SBOM's inventory,
// and an SBOM SHA already stored in sbom_package_sets is reused without
// duplicating rows.
func (s *Store) ReplaceTargetPackages(ctx context.Context, targetID int64, expectedSHA string, pkgs []PackageEntry) (bool, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var current, alreadyIndexed bool
	var oldSHA string
	err = tx.QueryRowContext(ctx, `SELECT t.retired_at IS NULL AND ts.sha256=?,
		  ts.pkgs_status='indexed' AND ts.pkgs_sha=?
		    AND NOT EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=ts.pkgs_sha AND stale=1), ts.pkgs_sha
		FROM targets t JOIN target_sboms ts ON ts.target_id=t.id WHERE t.id=?`,
		expectedSHA, expectedSHA, targetID).Scan(&current, &alreadyIndexed, &oldSHA)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!current || alreadyIndexed)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cached bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=? AND stale=0)`, expectedSHA).Scan(&cached); err != nil {
		return false, err
	}
	if !cached {
		// Replaces a stale set; deleting it deletes its packages.
		if _, err := tx.ExecContext(ctx, `DELETE FROM sbom_package_sets WHERE sha256=?`, expectedSHA); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sbom_package_sets(sha256) VALUES(?)`, expectedSHA); err != nil {
			return false, err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO sbom_packages(sha256,seq,name,version,type,purl,location,owner,owner_version)
			VALUES(?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return false, err
		}
		defer stmt.Close()
		for i, p := range pkgs {
			if _, err := stmt.ExecContext(ctx, expectedSHA, i+1, p.Name, p.Version, p.Type, p.PURL, p.Location, p.Owner, p.OwnerVersion); err != nil {
				return false, err
			}
		}
	}
	owners, err := ownersInvolvedTx(ctx, tx, expectedSHA)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE target_sboms SET pkgs_sha=?, pkgs_status='indexed', pkgs_error=''
		WHERE sha256=? AND target_id IN (SELECT id FROM targets WHERE retired_at IS NULL)`,
		expectedSHA, expectedSHA); err != nil {
		return false, err
	}
	if oldSHA != "" && oldSHA != expectedSHA {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sbom_package_sets
			WHERE sha256=? AND NOT EXISTS (
				SELECT 1 FROM target_sboms ts JOIN targets t ON t.id=ts.target_id
				WHERE t.retired_at IS NULL AND ts.pkgs_status='indexed' AND ts.pkgs_sha=?
			)`, oldSHA, oldSHA); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if owners {
		s.bumpGen()
	}
	return true, nil
}

// ownersInvolvedTx reports whether switching the SBOM's targets to its package
// set changes the owners the Patch page goes by: the new set or one it replaces
// has some. Call it before the switch.
func ownersInvolvedTx(ctx context.Context, tx *sql.Tx, sha string) (yes bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sbom_packages WHERE owner<>''
		AND (sha256=?1 OR sha256 IN (SELECT pkgs_sha FROM target_sboms WHERE sha256=?1)))`, sha).Scan(&yes)
	return yes, err
}

// MarkTargetPackagesIndexedIfCached marks targetID indexed without parsing the
// SBOM when expectedSHA is already present in sbom_package_sets.
func (s *Store) MarkTargetPackagesIndexedIfCached(ctx context.Context, targetID int64, expectedSHA string) (bool, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var cached bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=? AND stale=0)`, expectedSHA).Scan(&cached); err != nil {
		return false, err
	}
	if !cached {
		return false, nil
	}
	owners, err := ownersInvolvedTx(ctx, tx, expectedSHA)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE target_sboms SET pkgs_sha=?, pkgs_status='indexed', pkgs_error=''
		WHERE target_id=? AND sha256=? AND target_id IN (SELECT id FROM targets WHERE retired_at IS NULL)`,
		expectedSHA, targetID, expectedSHA); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if owners {
		s.bumpGen()
	}
	return true, nil
}

// PruneOrphanSBOMPackages removes cached SBOM package sets no longer referenced
// by any live indexed target.
func (s *Store) PruneOrphanSBOMPackages(ctx context.Context) (int64, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := pruneOrphanSBOMPackagesTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

func pruneOrphanSBOMPackagesTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM sbom_package_sets
		WHERE sha256 NOT IN (
			SELECT ts.pkgs_sha FROM target_sboms ts
			JOIN targets t ON t.id = ts.target_id
			WHERE t.retired_at IS NULL AND ts.pkgs_status = 'indexed' AND ts.pkgs_sha <> ''
		)`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// MarkTargetPackagesFailed ends the attempts to index an SBOM. A stale set of
// it stays in use as it is.
func (s *Store) MarkTargetPackagesFailed(ctx context.Context, targetID int64, expectedSHA, errMsg string) error {
	if _, err := s.w.ExecContext(ctx, `UPDATE sbom_package_sets SET stale=0 WHERE sha256=? AND stale=1`, expectedSHA); err != nil {
		return err
	}
	_, err := s.w.ExecContext(ctx, `UPDATE target_sboms SET pkgs_status='failed', pkgs_error=?
		WHERE target_id=? AND sha256=? AND NOT (pkgs_status='indexed' AND pkgs_sha=sha256)`, errMsg, targetID, expectedSHA)
	return err
}

type pendingPackageTarget = struct {
	TargetID int64
	SHA256   string
}

const packagePending = `(ts.pkgs_status='pending' OR (ts.pkgs_sha<>ts.sha256 AND ts.pkgs_status<>'failed'))`

func (s *Store) PendingPackageTargets(ctx context.Context, limit int) ([]pendingPackageTarget, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT ts.target_id, ts.sha256
		FROM target_sboms ts JOIN targets t ON t.id=ts.target_id
		WHERE t.retired_at IS NULL AND (`+packagePending+`
			OR (ts.pkgs_status<>'failed' AND ts.pkgs_sha IN (SELECT sha256 FROM sbom_package_sets WHERE stale=1))) ORDER BY ts.target_id LIMIT ?`, max(0, limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pendingPackageTarget
	for rows.Next() {
		var p pendingPackageTarget
		if err := rows.Scan(&p.TargetID, &p.SHA256); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

type PackageIndexStats struct {
	Indexed int `json:"indexed"`
	Pending int `json:"pending"`
	Failed  int `json:"failed"`
}

const packageStatusSQL = `SELECT
	COUNT(*) FILTER (WHERE ts.pkgs_status='indexed' AND ts.pkgs_sha=ts.sha256),
	COUNT(*) FILTER (WHERE ` + packagePending + `),
	COUNT(*) FILTER (WHERE ts.pkgs_status='failed')
	FROM target_sboms ts JOIN targets t ON t.id=ts.target_id WHERE t.retired_at IS NULL`

func (s *Store) PackageIndexStatus(ctx context.Context) (PackageIndexStats, error) {
	var stats PackageIndexStats
	err := s.r.QueryRowContext(ctx, packageStatusSQL).Scan(&stats.Indexed, &stats.Pending, &stats.Failed)
	return stats, err
}

type PackageFilter struct {
	Q, Name, Version, PkgType, Group string
	Groups                           []string
	HostID, TargetID                 int64
	HostIDs                          []int64
	Vulnerable                       bool
}

type PackageTarget struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	HostID   int64  `json:"host_id"`
	HostName string `json:"host_name"`
	Group    string `json:"group"`
	Location string `json:"location"`
}

type PackageInventoryRow struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	PkgType string          `json:"pkg_type"`
	PURL    string          `json:"purl"`
	Hosts   int             `json:"hosts"`
	Targets []PackageTarget `json:"targets"`
	Vulns   int             `json:"vulns"`
	KEV     int             `json:"kev"`
	Counts
}

type PackageList struct {
	Items       []PackageInventoryRow `json:"items"`
	Total       int                   `json:"total"`
	Page        int                   `json:"page"`
	Size        int                   `json:"size"`
	IndexStatus PackageIndexStats     `json:"index_status"`
}

func (f PackageFilter) inventorySQL() (string, []any) {
	var w where
	if f.Name != "" {
		w.add("sp.name=?", f.Name)
	}
	if f.Version != "" {
		w.add("sp.version=?", f.Version)
	}
	if f.PkgType != "" {
		w.in("sp.type", splitCSV(f.PkgType))
	}
	var hostIDs []int64
	if f.HostID > 0 {
		hostIDs = append(hostIDs, f.HostID)
	}
	for _, id := range f.HostIDs {
		if id > 0 {
			hostIDs = append(hostIDs, id)
		}
	}
	if len(hostIDs) > 0 {
		ph := strings.Repeat("?,", len(hostIDs))
		args := make([]any, len(hostIDs))
		for i, id := range hostIDs {
			args[i] = id
		}
		w.add("t.host_id IN ("+ph[:len(ph)-1]+")", args...)
	}
	if f.TargetID > 0 {
		w.add("ts.target_id=?", f.TargetID)
	}
	if len(f.Groups) > 0 {
		w.in("h.grp", f.Groups)
	} else if f.Group != "" {
		w.add("h.grp = ?", f.Group)
	}
	if f.Q != "" {
		q := like(f.Q)
		w.add(`(sp.name LIKE ? ESCAPE '\' OR sp.version LIKE ? ESCAPE '\' OR sp.purl LIKE ? ESCAPE '\'
			OR h.name LIKE ? ESCAPE '\' OR t.name LIKE ? ESCAPE '\')`, q, q, q, q, q)
	}
	// Drive from sbom_packages when an exact name filter is present so SQLite
	// uses sbom_packages_name even inside the materialized CTE.
	tsJoin := "JOIN"
	if f.Name != "" {
		tsJoin = "CROSS JOIN"
	}
	return `WITH inventory AS MATERIALIZED (
		SELECT sp.name, sp.version, sp.type, sp.purl, ts.target_id, t.latest_scan_id AS scan_id, sp.location,
		       t.name target_name, h.id host_id, h.name host_name, h.grp
		FROM sbom_packages sp
		` + tsJoin + ` target_sboms ts ON ts.pkgs_sha=sp.sha256 AND ts.pkgs_status='indexed' AND ts.pkgs_sha=ts.sha256
		JOIN targets t ON t.id=ts.target_id AND t.retired_at IS NULL
		JOIN hosts h ON h.id=t.host_id` + w.sql() + `)`, w.args
}

// packageCountsCTE matches active findings to the distinct (target, package)
// rows in srcCTE without multiplying them by installation paths. Each active
// CVE is counted once per (name, version, type) across matching targets using
// its highest reported severity. INDEXED BY findings_pkg_lookup keeps SQLite
// off a full automatic partial index over all current findings when ANALYZE
// statistics exist; findings_pkg_lookup and triage_rules_vuln must stay.
func packageCountsCTE(srcCTE string, triaged bool) string {
	triageWhere := ""
	if triaged {
		triageWhere = ` WHERE ` + activeFindingSQL("i.target_id", "i.host_id", "i.grp")
	}
	return `,
	active AS (
		SELECT i.name, i.version, i.type, f.vuln_id,
		       MAX(f.sev_rank) sev, MAX(f.kev) kev, MAX(f.fix_state='fixed') fixable
		FROM ` + srcCTE + ` i
		CROSS JOIN findings f INDEXED BY findings_pkg_lookup
		  ON f.pkg_name=i.name AND f.pkg_version=i.version AND f.pkg_type=i.type AND f.scan_id=i.scan_id AND f.is_current=1` + triageWhere + `
		GROUP BY i.name, i.version, i.type, f.vuln_id
	), counts AS (
		SELECT name, version, type, COUNT(*) vulns, SUM(kev) kev, SUM(fixable) fixable,
		       SUM(sev=5) critical, SUM(sev=4) high, SUM(sev=3) medium,
		       SUM(sev=2) low, SUM(sev=1) negligible, SUM(sev=0) unknown
		FROM active GROUP BY name, version, type
	)`
}

const packageTargetsSubquery = `(SELECT json_group_array(json_object('id',inv.target_id,'name',inv.target_name,'host_id',inv.host_id,
	'host_name',inv.host_name,'group',inv.grp,'location',inv.location) ORDER BY inv.host_name,inv.target_name,inv.location)
	FROM inventory inv WHERE inv.name=i.name AND inv.version=i.version AND inv.type=i.type)`

var packageSorts = map[string]string{
	"name": "i.name", "version": "i.version", "type": "i.type", "hosts": "hosts", "vulns": "vulns",
}

func (s *Store) ListPackages(ctx context.Context, f PackageFilter, p Page) (*PackageList, error) {
	if p.Order == "" {
		p.Order = "asc"
	}
	p.norm()
	out := &PackageList{Items: []PackageInventoryRow{}, Page: p.Page, Size: p.Size}
	tx, err := s.r.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stats := &out.IndexStatus
	if err := tx.QueryRowContext(ctx, packageStatusSQL).Scan(&stats.Indexed, &stats.Pending, &stats.Failed); err != nil {
		return nil, err
	}
	triaged, err := hasActiveTriage(ctx, tx)
	if err != nil {
		return nil, err
	}
	inventory, args := f.inventorySQL()
	orderBy := p.orderBy(packageSorts, "name", "i.name,i.version,i.type")
	queryArgs := append([]any{}, args...)
	hasQSort := f.Q != "" && (p.Sort == "" || p.Sort == "name")
	if hasQSort {
		orderBy = ` ORDER BY CASE WHEN LOWER(i.name)=LOWER(?) THEN 0 WHEN LOWER(i.version)=LOWER(?) THEN 1 ELSE 2 END, ` +
			strings.TrimPrefix(orderBy, " ORDER BY ")
		// orderBy appears twice (page CTE + outer SELECT), so duplicate Q sort args.
		queryArgs = append(queryArgs, f.Q, f.Q, f.Q, f.Q)
	}
	var q string
	if !f.Vulnerable && p.Sort != "vulns" {
		// Paginate first so findings and targets JSON are computed only for the
		// rows on the requested page rather than the entire package inventory.
		q = inventory + `,
			page AS MATERIALIZED (
				SELECT i.name, i.version, i.type, MAX(i.purl) purl, COUNT(DISTINCT i.host_id) hosts,
				       COUNT(*) OVER() AS total
				FROM inventory i GROUP BY i.name, i.version, i.type` + orderBy + p.limit() + `
			), page_inv AS MATERIALIZED (
				SELECT DISTINCT inv.target_id, inv.scan_id, inv.host_id, inv.grp, inv.name, inv.version, inv.type
				FROM page p JOIN inventory inv ON inv.name=p.name AND inv.version=p.version AND inv.type=p.type
			)` + packageCountsCTE("page_inv", triaged) + `
			SELECT i.name, i.version, i.type, i.purl, i.hosts, ` + packageTargetsSubquery + `,
			       COALESCE(c.vulns,0) vulns, COALESCE(c.kev,0), COALESCE(c.critical,0), COALESCE(c.high,0),
			       COALESCE(c.medium,0), COALESCE(c.low,0), COALESCE(c.negligible,0), COALESCE(c.unknown,0), COALESCE(c.fixable,0), i.total
			FROM page i LEFT JOIN counts c USING(name,version,type)` + orderBy
	} else {
		join := ` LEFT JOIN counts c USING(name,version,type)`
		if f.Vulnerable {
			join = ` JOIN counts c USING(name,version,type)`
		}
		q = inventory + `,
			inv_pkg AS MATERIALIZED (
				SELECT DISTINCT target_id, scan_id, host_id, grp, name, version, type FROM inventory
			)` + packageCountsCTE("inv_pkg", triaged) + `,
			page AS MATERIALIZED (
				SELECT i.name, i.version, i.type, MAX(i.purl) purl, COUNT(DISTINCT i.host_id) hosts,
				       COALESCE(c.vulns,0) vulns, COALESCE(c.kev,0) kev, COALESCE(c.critical,0) critical, COALESCE(c.high,0) high,
				       COALESCE(c.medium,0) medium, COALESCE(c.low,0) low, COALESCE(c.negligible,0) negligible, COALESCE(c.unknown,0) unknown,
				       COALESCE(c.fixable,0) fixable, COUNT(*) OVER() AS total
				FROM inventory i` + join + ` GROUP BY i.name, i.version, i.type` + orderBy + p.limit() + `
			)
			SELECT i.name, i.version, i.type, i.purl, i.hosts, ` + packageTargetsSubquery + `,
			       i.vulns, i.kev, i.critical, i.high, i.medium, i.low, i.negligible, i.unknown, i.fixable, i.total
			FROM page i` + orderBy
	}
	rows, err := tx.QueryContext(ctx, q, queryArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r PackageInventoryRow
		var targets []byte
		if err := rows.Scan(&r.Name, &r.Version, &r.PkgType, &r.PURL, &r.Hosts, &targets, &r.Vulns, &r.KEV,
			&r.Critical, &r.High, &r.Medium, &r.Low, &r.Negligible, &r.Unknown, &r.Fixable, &out.Total); err != nil {
			return nil, err
		}
		r.Total = r.Vulns
		if err := json.Unmarshal(targets, &r.Targets); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out.Items) == 0 && p.Page > 1 { // past the last page: no row to carry the total
		countSQL := ` SELECT COUNT(*) FROM (SELECT 1 FROM inventory GROUP BY name, version, type)`
		if f.Vulnerable {
			countSQL = `, inv_pkg AS MATERIALIZED (
				SELECT DISTINCT target_id, scan_id, host_id, grp, name, version, type FROM inventory
			)` + packageCountsCTE("inv_pkg", triaged) + ` SELECT COUNT(*) FROM counts`
		}
		if err := tx.QueryRowContext(ctx, inventory+countSQL, args...).Scan(&out.Total); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) PackageEcosystems(ctx context.Context) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT sp.type FROM sbom_packages sp
		WHERE sp.type<>'' AND sp.sha256 IN (
			SELECT ts.pkgs_sha FROM target_sboms ts
			JOIN targets t ON t.id=ts.target_id AND t.retired_at IS NULL
			WHERE ts.pkgs_status='indexed' AND ts.pkgs_sha=ts.sha256 AND ts.pkgs_sha<>''
		)
		ORDER BY sp.type`)
}
