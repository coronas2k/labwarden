package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RecordUnchanged stores a scan whose result is already known: the target is
// live, m.SBOMSHA is its stored SBOM, and its latest scan used the same Grype
// version and DB build. The new scan takes over that scan's findings, so
// history and diffs look as if Grype had run and found the same. It returns
// nil, having written nothing, when the SBOM has to be matched.
//
// An upload older than the target's stored SBOM is Superseded, and nothing is
// written.
//
// A retired target is always matched, because its findings were deleted.
func (s *Store) RecordUnchanged(ctx context.Context, m IngestMeta, grypeVersion, dbBuilt string) (*IngestResult, error) {
	built, err := time.Parse(time.RFC3339, dbBuilt)
	if err != nil || grypeVersion == "" || m.SBOMSHA == "" || m.Rematch {
		return nil, nil
	}
	ts := now()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if old, err := olderUploadTx(ctx, tx, m, m.Target); err != nil {
		return nil, err
	} else if old {
		return &IngestResult{Target: m.Target, Superseded: true}, nil
	}
	res := &IngestResult{Target: m.Target}
	var prevScan int64
	var targetType, prevBuilt string
	err = tx.QueryRowContext(ctx, `SELECT t.id, t.type, sc.id, sc.db_built, sc.total
		FROM hosts h
		JOIN targets t ON t.host_id = h.id AND t.retired_at IS NULL
		JOIN target_sboms ts ON ts.target_id = t.id
		JOIN scans sc ON sc.id = t.latest_scan_id
		WHERE h.name = ? AND t.name = ? AND ts.sha256 = ? AND sc.grype_version = ?`,
		m.Host, m.Target, m.SBOMSHA, grypeVersion).Scan(&res.TargetID, &targetType, &prevScan, &prevBuilt, &res.Findings)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up latest scan: %w", err)
	}
	if t, err := time.Parse(time.RFC3339, prevBuilt); err != nil || !t.Equal(built) {
		return nil, nil
	}

	if res.HostID, err = upsertHost(ctx, tx, m, ts); err != nil {
		return nil, fmt.Errorf("upsert host: %w", err)
	}
	err = tx.QueryRowContext(ctx, `
		INSERT INTO scans(target_id, host_id, source, run_id, grype_version, db_built, scanned_at, received_at, duration_ms,
		  critical, high, medium, low, negligible, unknown, total, fixable, new_count, fixed_count,
		  dedup_critical, dedup_high, dedup_medium, dedup_low, dedup_negligible, dedup_unknown, dedup_total, dedup_fixable, dedup_vulns)
		SELECT target_id, host_id, ?, ?, grype_version, db_built, ?, ?, ?,
		  critical, high, medium, low, negligible, unknown, total, fixable, 0, 0,
		  dedup_critical, dedup_high, dedup_medium, dedup_low, dedup_negligible, dedup_unknown, dedup_total, dedup_fixable, dedup_vulns
		FROM scans WHERE id = ? RETURNING id`,
		m.Source, m.RunID, ts, ts, m.DurationMS, prevScan).Scan(&res.ScanID)
	if err != nil {
		return nil, fmt.Errorf("insert scan: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO findings(scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current)
		SELECT ?, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, 1
		FROM findings WHERE scan_id = ? ORDER BY id`, res.ScanID, prevScan); err != nil {
		return nil, fmt.Errorf("copy findings: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET is_current = 0 WHERE scan_id = ? AND is_current = 1`, prevScan); err != nil {
		return nil, fmt.Errorf("clear previous current findings: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE targets SET latest_scan_id = ?, last_scanned = ? WHERE id = ?`,
		res.ScanID, ts, res.TargetID); err != nil {
		return nil, err
	}
	if err := linkContainerImagesTx(ctx, tx, res.HostID, res.TargetID, m.Target, targetType); err != nil {
		return nil, err
	}
	if err := pruneTargetFindingsTx(ctx, tx, res.TargetID); err != nil {
		return nil, err
	}
	// Also stores m, which a later re-match reports the host with.
	if res.NeedsPackageIndex, err = upsertTargetSBOMTx(ctx, tx, res.TargetID, m.SBOMSHA, m.SBOMSize, m, ts); err != nil {
		return nil, fmt.Errorf("record target sbom: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	// No bumpGen: findings are the same, so the cached Patch page and facets
	// stay valid through a run without changes. The run's start and end bump it
	// for the host's own details.
	return res, nil
}
