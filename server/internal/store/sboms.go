package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// SetTargetSBOM records sha as the latest SBOM of a target, with the
// metadata to re-ingest it with.
func (s *Store) SetTargetSBOM(ctx context.Context, targetID int64, sha string, size int64, m IngestMeta) error {
	_, err := upsertTargetSBOM(ctx, s.w, targetID, sha, size, m, now())
	return err
}

func upsertTargetSBOMTx(ctx context.Context, tx *sql.Tx, targetID int64, sha string, size int64, m IngestMeta, ts string) (bool, error) {
	return upsertTargetSBOM(ctx, tx, targetID, sha, size, m, ts)
}

type sqlQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func upsertTargetSBOM(ctx context.Context, q sqlQueryer, targetID int64, sha string, size int64, m IngestMeta, ts string) (bool, error) {
	meta, err := json.Marshal(m)
	if err != nil {
		return false, err
	}
	var needsIndex bool
	err = q.QueryRowContext(ctx, `INSERT INTO target_sboms(target_id, sha256, size_bytes, meta, received_at, pkgs_sha, pkgs_status, pkgs_error)
		VALUES(?,?,?,?,?,
		  CASE WHEN EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=?) THEN ? ELSE '' END,
		  CASE WHEN EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=?) THEN 'indexed' ELSE 'pending' END,
		  '')
		ON CONFLICT(target_id) DO UPDATE SET
		  sha256=excluded.sha256, size_bytes=excluded.size_bytes, meta=excluded.meta, received_at=excluded.received_at,
		  pkgs_sha=CASE
		    WHEN EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=excluded.sha256) THEN excluded.sha256
		    WHEN EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=target_sboms.pkgs_sha) THEN target_sboms.pkgs_sha
		    ELSE '' END,
		  pkgs_status=CASE
		    WHEN EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=excluded.sha256) THEN 'indexed'
		    ELSE 'pending' END,
		  pkgs_error=CASE
		    WHEN target_sboms.pkgs_sha=excluded.sha256 AND target_sboms.pkgs_status='indexed'
		      AND EXISTS(SELECT 1 FROM sbom_package_sets WHERE sha256=excluded.sha256)
		    THEN target_sboms.pkgs_error ELSE '' END
		RETURNING pkgs_status <> 'indexed' OR pkgs_sha <> sha256`,
		targetID, sha, size, string(meta), ts, sha, sha, sha).Scan(&needsIndex)
	return needsIndex, err
}

// TargetSBOM returns the latest SBOM of a target and its metadata.
func (s *Store) TargetSBOM(ctx context.Context, targetID int64) (sha string, m IngestMeta, err error) {
	var meta string
	err = s.r.QueryRowContext(ctx, `SELECT sha256, meta FROM target_sboms WHERE target_id=?`, targetID).Scan(&sha, &meta)
	if errors.Is(err, sql.ErrNoRows) {
		return "", m, ErrNotFound
	}
	if err != nil {
		return "", m, err
	}
	return sha, m, json.Unmarshal([]byte(meta), &m)
}

// TargetSBOMInfo is what the SBOM download endpoint needs: who the target
// belongs to, whether it is retired, and the SHA-256 of its stored SBOM
// ("" when none is stored).
type TargetSBOMInfo struct {
	HostName   string
	TargetName string
	SHA256     string
	Retired    bool
}

// TargetSBOMExport looks up a target for the SBOM download. It returns
// ErrNotFound when the target does not exist; a target without a stored
// SBOM answers with SHA256 == "".
func (s *Store) TargetSBOMExport(ctx context.Context, targetID int64) (*TargetSBOMInfo, error) {
	var info TargetSBOMInfo
	var sha, retired sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT h.name, t.name, ts.sha256, t.retired_at
		FROM targets t JOIN hosts h ON h.id = t.host_id
		LEFT JOIN target_sboms ts ON ts.target_id = t.id
		WHERE t.id = ?`, targetID).Scan(&info.HostName, &info.TargetName, &sha, &retired)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	info.SHA256 = sha.String
	info.Retired = retired.Valid
	return &info, nil
}

// HeldSBOM is an SBOM of a live target that needs no new upload.
type HeldSBOM struct {
	TargetName string
	SHA256     string
}

// HostSBOMs lists the SBOMs of a host's live targets, by target name, that
// another upload would not improve: the latest scan used this Grype version
// and DB build (as in RecordUnchanged), and the packages could be indexed. An
// SBOM is recorded together with its first match, so one that is still queued,
// or that could not be matched, is not listed either.
func (s *Store) HostSBOMs(ctx context.Context, host, grypeVersion, dbBuilt string) ([]HeldSBOM, error) {
	built, err := time.Parse(time.RFC3339, dbBuilt)
	if err != nil || grypeVersion == "" {
		return nil, nil
	}
	rows, err := s.r.QueryContext(ctx, `SELECT t.name, ts.sha256, sc.db_built FROM hosts h
		JOIN targets t ON t.host_id = h.id AND t.retired_at IS NULL
		JOIN target_sboms ts ON ts.target_id = t.id AND ts.pkgs_status <> 'failed'
		JOIN scans sc ON sc.id = t.latest_scan_id
		WHERE h.name = ? AND sc.grype_version = ? ORDER BY t.name`, host, grypeVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []HeldSBOM
	for rows.Next() {
		var h HeldSBOM
		var scanBuilt string
		if err := rows.Scan(&h.TargetName, &h.SHA256, &scanBuilt); err != nil {
			return nil, err
		}
		if t, err := time.Parse(time.RFC3339, scanBuilt); err == nil && t.Equal(built) {
			held = append(held, h)
		}
	}
	return held, rows.Err()
}

// LiveSBOMTargets lists targets that are not retired and have an SBOM.
func (s *Store) LiveSBOMTargets(ctx context.Context) ([]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT ts.target_id FROM target_sboms ts
		JOIN targets t ON t.id = ts.target_id WHERE t.retired_at IS NULL ORDER BY ts.target_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// SBOMRefs is the set of SBOM files still referenced by a target or a newer
// image on offer.
func (s *Store) SBOMRefs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT sha256 FROM target_sboms UNION SELECT sbom_sha FROM image_candidate_scans`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := map[string]bool{}
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, err
		}
		refs[sha] = true
	}
	return refs, rows.Err()
}
