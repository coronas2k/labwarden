package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/coronas2k/labwarden/server/internal/grype"
)

// IngestMeta describes where a report came from.
type IngestMeta struct {
	Host         string
	Kind         string // vm | docker | central
	Group        string
	OS           string
	Arch         string
	IP           string
	HostFacts    bool // a run report sent OS and IP: an empty one is unknown, not left out
	AgentVersion string
	IntervalSec  int
	Target       string // overrides the name derived from the report
	Source       string // agent | server
	RunID        string
	DurationMS   int64
	// CentralID is the central target that is scanned. Nothing is stored, and
	// ErrCentralRemoved returned, once it is gone.
	CentralID int64 `json:"-"`
	// Rematch marks a re-match of a stored SBOM: the host was not heard
	// from, so its last_seen and details stay.
	Rematch bool `json:"-"`
	// ExpectedTargetID and ExpectedSBOMSHA guard re-match ingestion so a
	// slow re-match cannot overwrite a newer SBOM's scan and distro.
	ExpectedTargetID int64  `json:"-"`
	ExpectedSBOMSHA  string `json:"-"`
	// SBOMSHA and SBOMSize, when set on a fresh scan, record target_sboms
	// in the same write transaction as the scan and findings.
	SBOMSHA  string `json:"-"`
	SBOMSize int64  `json:"-"`
	// HostSince is the first_seen of the host this scan was made for. A host
	// deleted since does not come back, and one created again under the name
	// does not get the old one's scan. Empty: the host was not known.
	HostSince string `json:"-"`
	// Outdated reports whether something newer took this scan's place while it
	// waited or ran. It is asked inside the write transaction, so that no
	// newer result can be written between the answer and this one.
	Outdated func(context.Context) (bool, error) `json:"-"`
}

type IngestResult struct {
	HostID            int64  `json:"host_id"`
	TargetID          int64  `json:"target_id"`
	ScanID            int64  `json:"scan_id"`
	Target            string `json:"target"`
	Findings          int    `json:"findings"`
	New               int    `json:"new"`
	Fixed             int    `json:"fixed"`
	Superseded        bool   `json:"-"`
	NeedsPackageIndex bool   `json:"-"`
	// NewFindings lists findings absent from the previous scan of the target
	// (every finding on a first scan). Used for notifications.
	NewFindings []NewFinding `json:"-"`
}

type NewFinding struct {
	VulnID     string `json:"id"`
	Severity   string `json:"severity"`
	KEV        bool   `json:"kev"`
	PkgName    string `json:"package"`
	PkgVersion string `json:"version"`
	FixVersion string `json:"fix,omitempty"`
	FixState   string `json:"fix_state,omitempty"`
}

// OnIngest registers fn to run after each stored report. Set it before serving.
func (s *Store) OnIngest(fn func(IngestMeta, *IngestResult)) { s.onIngest = fn }

var ErrInvalid = errors.New("invalid input")

// IngestReport stores one Grype report as the newest scan of its target.
func (s *Store) IngestReport(ctx context.Context, m IngestMeta, rep *grype.Report) (*IngestResult, error) {
	if m.Host == "" {
		return nil, fmt.Errorf("%w: host is required", ErrInvalid)
	}
	targetName := m.Target
	if targetName == "" {
		targetName = rep.TargetName()
	}
	if m.Source == "" {
		m.Source = "agent"
	}
	vulns, findings := grype.Normalize(rep)
	ts := now()

	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if m.Rematch && m.ExpectedSBOMSHA != "" {
		var currentSHA string
		if m.ExpectedTargetID > 0 {
			err = tx.QueryRowContext(ctx, `SELECT ts.sha256 FROM target_sboms ts
				JOIN targets t ON t.id = ts.target_id WHERE ts.target_id = ? AND t.retired_at IS NULL`,
				m.ExpectedTargetID).Scan(&currentSHA)
		} else {
			err = tx.QueryRowContext(ctx, `SELECT ts.sha256 FROM hosts h
				JOIN targets t ON t.host_id = h.id
				JOIN target_sboms ts ON ts.target_id = t.id
				WHERE h.name = ? AND t.name = ? AND t.retired_at IS NULL`,
				m.Host, targetName).Scan(&currentSHA)
		}
		if errors.Is(err, sql.ErrNoRows) || (err == nil && currentSHA != m.ExpectedSBOMSHA) {
			return &IngestResult{TargetID: m.ExpectedTargetID, Target: targetName, Superseded: true}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("check rematch sbom: %w", err)
		}
	}

	if outdated, err := outdatedTx(ctx, tx, m); err != nil {
		return nil, fmt.Errorf("check for a newer scan: %w", err)
	} else if outdated {
		return &IngestResult{Target: targetName, Superseded: true}, nil
	}

	hostID, err := upsertHost(ctx, tx, m, ts)
	if err != nil {
		return nil, fmt.Errorf("upsert host: %w", err)
	}

	imageID := rep.ImageID()
	var returned bool // the target was retired until now
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM targets WHERE host_id = ? AND name = ? AND retired_at IS NOT NULL)`,
		hostID, targetName).Scan(&returned); err != nil {
		return nil, fmt.Errorf("look up target: %w", err)
	}
	var targetID int64
	var prevScan sql.NullInt64
	var isLive bool
	err = tx.QueryRowContext(ctx, `
		INSERT INTO targets(host_id, name, type, distro, first_seen, last_scanned)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(host_id, name) DO UPDATE SET
		  type=excluded.type, distro=excluded.distro, last_scanned=excluded.last_scanned,
		  retired_at=CASE WHEN ? THEN targets.retired_at ELSE NULL END
		RETURNING id, latest_scan_id, retired_at IS NULL`,
		hostID, targetName, rep.TargetType(), rep.DistroString(), ts, ts, m.Rematch).Scan(&targetID, &prevScan, &isLive)
	if err != nil {
		return nil, fmt.Errorf("upsert target: %w", err)
	}

	// Carry first_seen forward and compute new/fixed against the previous scan.
	prev := make(map[findingKey]string, len(findings))
	if prevScan.Valid {
		rows, err := tx.QueryContext(ctx, `SELECT vuln_id, pkg_name, pkg_type, location, first_seen FROM findings WHERE scan_id=?`, prevScan.Int64)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k findingKey
			var fs string
			if err := rows.Scan(&k.vulnID, &k.pkgName, &k.pkgType, &k.location, &fs); err != nil {
				rows.Close()
				return nil, err
			}
			prev[k] = fs
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}

	known, knownFrom, err := s.knownFindings(ctx, tx, hostID, targetName, imageID, prevScan, returned, m.Kind)
	if err != nil {
		return nil, fmt.Errorf("look up known findings: %w", err)
	}
	for k, fs := range prev {
		if was, ok := known[k]; !ok || fs < was {
			known[k] = fs
		}
	}

	type dedupVal struct {
		maxRank int
		fixable bool
	}
	counts := map[string]int{}
	fixable, newCount := 0, 0
	current := make(map[findingKey]dedupVal, len(findings))
	var fresh []NewFinding
	for _, f := range findings {
		counts[f.Severity]++
		fixed := f.FixState == "fixed"
		if fixed {
			fixable++
		}
		k := findingKey{f.VulnID, f.PkgName, f.PkgType, f.Location}
		rank := grype.SeverityRank(f.Severity)
		v, seen := current[k]
		if !seen || rank > v.maxRank {
			v.maxRank = rank
		}
		v.fixable = v.fixable || fixed
		current[k] = v
		if _, ok := known[k]; !ok {
			if prevScan.Valid {
				newCount++
			}
			fresh = append(fresh, NewFinding{VulnID: f.VulnID, Severity: f.Severity, KEV: f.KEV,
				PkgName: f.PkgName, PkgVersion: f.PkgVersion, FixVersion: f.FixVersions, FixState: f.FixState})
		}
	}
	var dedup Counts
	dedupVulns := make(map[string]struct{}, len(vulns))
	for k, v := range current {
		dedup.Total++
		dedup.addRank(v.maxRank)
		if v.fixable {
			dedup.Fixable++
		}
		dedupVulns[k.vulnID] = struct{}{}
	}
	fixedCount := 0
	for k := range prev {
		if _, ok := current[k]; !ok {
			fixedCount++
		}
	}

	scannedAt := rep.Descriptor.Timestamp
	if t, err := time.Parse(time.RFC3339Nano, scannedAt); err == nil {
		scannedAt = t.UTC().Format(time.RFC3339)
	} else {
		scannedAt = ts
	}
	var scanID int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO scans(target_id, host_id, source, run_id, grype_version, db_built, scanned_at, received_at, duration_ms,
		  critical, high, medium, low, negligible, unknown, total, fixable, new_count, fixed_count,
		  dedup_critical, dedup_high, dedup_medium, dedup_low, dedup_negligible, dedup_unknown, dedup_total, dedup_fixable, dedup_vulns, image_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		targetID, hostID, m.Source, m.RunID, rep.Descriptor.Version, rep.DBBuilt(), scannedAt, ts, m.DurationMS,
		counts["Critical"], counts["High"], counts["Medium"], counts["Low"], counts["Negligible"], counts["Unknown"],
		len(findings), fixable, newCount, fixedCount,
		dedup.Critical, dedup.High, dedup.Medium, dedup.Low, dedup.Negligible, dedup.Unknown, dedup.Total, dedup.Fixable, len(dedupVulns), imageID).Scan(&scanID)
	if err != nil {
		return nil, fmt.Errorf("insert scan: %w", err)
	}

	vstmt, err := tx.PrepareContext(ctx, `
		INSERT INTO vulns(id, severity, description, data_source, namespace, urls, cvss_score, cvss_vector, epss, epss_pct, kev, cwes, aliases, risk, first_seen, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  severity=excluded.severity,
		  description=CASE WHEN excluded.description <> '' THEN excluded.description ELSE vulns.description END,
		  data_source=excluded.data_source, namespace=excluded.namespace, urls=excluded.urls,
		  cvss_score=excluded.cvss_score, cvss_vector=excluded.cvss_vector,
		  epss=excluded.epss, epss_pct=excluded.epss_pct, kev=excluded.kev,
		  cwes=excluded.cwes, aliases=excluded.aliases, risk=excluded.risk, updated_at=excluded.updated_at`)
	if err != nil {
		return nil, err
	}
	defer vstmt.Close()
	for _, v := range vulns {
		urls, _ := json.Marshal(v.URLs)
		if _, err := vstmt.ExecContext(ctx, v.ID, v.Severity, v.Description, v.DataSource, v.Namespace, string(urls),
			v.CVSSScore, v.CVSSVector, v.EPSS, v.EPSSPct, b2i(v.KEV), strings.Join(v.CWEs, ","), strings.Join(v.Aliases, ","),
			v.Risk, ts, ts); err != nil {
			return nil, fmt.Errorf("upsert vuln %s: %w", v.ID, err)
		}
	}

	if prevScan.Valid {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET is_current = 0 WHERE scan_id = ? AND is_current = 1`, prevScan.Int64); err != nil {
			return nil, fmt.Errorf("clear previous current findings: %w", err)
		}
	}

	isCurrent := b2i(isLive)
	fstmt, err := tx.PrepareContext(ctx, `
		INSERT INTO findings(scan_id, vuln_id, severity, sev_rank, pkg_name, pkg_version, pkg_type, purl, location, fix_state, fix_versions, risk, epss, kev, cvss_score, first_seen, is_current)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return nil, err
	}
	defer fstmt.Close()
	for _, f := range findings {
		fs := ts
		if p, ok := known[findingKey{f.VulnID, f.PkgName, f.PkgType, f.Location}]; ok {
			fs = p
		}
		if _, err := fstmt.ExecContext(ctx, scanID, f.VulnID, f.Severity, grype.SeverityRank(f.Severity), f.PkgName, f.PkgVersion,
			f.PkgType, f.PURL, f.Location, f.FixState, f.FixVersions, f.Risk, f.EPSS, b2i(f.KEV), f.CVSSScore, fs, isCurrent); err != nil {
			return nil, fmt.Errorf("insert finding: %w", err)
		}
	}

	// Queue every fresh finding for alerting; the flush job coalesces them.
	kind := "scan"
	if m.Rematch {
		kind = "rematch"
	}
	if len(fresh) > 0 && s.notifyEnabled.Load() {
		pstmt, err := tx.PrepareContext(ctx, `
			INSERT INTO notify_pending(host_id, host, target_id, target, kind, vuln_id, severity, kev,
			  pkg_name, pkg_version, fix_state, fix_versions, attempts, created_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,?)`)
		if err != nil {
			return nil, err
		}
		defer pstmt.Close()
		for _, f := range fresh {
			if _, err := pstmt.ExecContext(ctx, hostID, m.Host, targetID, targetName, kind, f.VulnID, f.Severity,
				b2i(f.KEV), f.PkgName, f.PkgVersion, f.FixState, f.FixVersion, ts); err != nil {
				return nil, fmt.Errorf("queue alert: %w", err)
			}
		}
	}
	if err := carryAlertsTx(ctx, tx, targetID, targetName, scanID, prevScan.Int64, knownFrom); err != nil {
		return nil, fmt.Errorf("carry alerts: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `UPDATE targets SET latest_scan_id=? WHERE id=?`, scanID, targetID); err != nil {
		return nil, err
	}
	if err := linkContainerImagesTx(ctx, tx, hostID, targetID, targetName, rep.TargetType()); err != nil {
		return nil, err
	}
	if err := pruneTargetFindingsTx(ctx, tx, targetID); err != nil {
		return nil, err
	}
	var needsPackageIndex bool
	if !m.Rematch && m.SBOMSHA != "" {
		sm := m
		sm.Target = targetName
		needsPackageIndex, err = upsertTargetSBOMTx(ctx, tx, targetID, m.SBOMSHA, m.SBOMSize, sm, ts)
		if err != nil {
			return nil, fmt.Errorf("record target sbom: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.markDailyDirty()
	s.bumpGen()
	res := &IngestResult{HostID: hostID, TargetID: targetID, ScanID: scanID, Target: targetName,
		Findings: len(findings), New: newCount, Fixed: fixedCount, NeedsPackageIndex: needsPackageIndex, NewFindings: fresh}
	if s.onIngest != nil {
		s.onIngest(m, res)
	}
	return res, nil
}

type findingKey struct {
	vulnID, pkgName, pkgType, location string
}

// knownFindings returns what is already known about the image of an upload
// under other names, with the oldest first_seen, and the targets that is from.
// An image changes its target's name when its tag moves to another image and
// when it is alone again (see splitImageTarget); its findings then keep their
// age and do not alert again.
//
// Within one engine an image has one target per run, so another target with a
// scan of the same image had it before. That is not so for registry scans,
// where someone added the second one. They are told by the kind of their host:
// the server matches agents' SBOMs too, so the source is "server" for both.
func (s *Store) knownFindings(ctx context.Context, tx *sql.Tx, hostID int64, target, imageID string, prevScan sql.NullInt64, returned bool, hostKind string) (map[findingKey]string, []int64, error) {
	known := map[findingKey]string{}
	if hostKind == "central" {
		return known, nil, nil
	}
	var prevImage string
	if prevScan.Valid {
		if err := tx.QueryRowContext(ctx, `SELECT image_id FROM scans WHERE id = ?`, prevScan.Int64).Scan(&prevImage); err != nil {
			return nil, nil, err
		}
	}
	name, short, label := splitImageTarget(target)
	q, args := []string{}, []any{}
	if imageID != "" && (imageID != prevImage || returned) {
		q = append(q, `SELECT s.id, t.id AS target_id, t.name FROM scans s JOIN targets t ON t.id = s.target_id
			WHERE s.host_id = ? AND s.image_id = ? AND s.image_id <> ''`)
		args = append(args, hostID, imageID)
	}
	// Without an image ID on one side the name has to do: the scan was made
	// before LabWarden kept the ID, or is of a container whose image was
	// deleted. With both IDs, another image's findings are not this one's.
	if short != "" && !prevScan.Valid {
		q = append(q, `SELECT s.id, t.id AS target_id, t.name FROM targets t JOIN scans s ON s.target_id = t.id
			WHERE t.host_id = ? AND t.name = ? AND (s.image_id = '' OR ? = '')`)
		args = append(args, hostID, engineTarget(name, label), imageID)
	}
	if len(q) == 0 {
		return known, nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT x.target_id, x.name, f.vuln_id, f.pkg_name, f.pkg_type, f.location, MIN(f.first_seen)
		FROM (`+strings.Join(q, " UNION ")+`) x JOIN findings f ON f.scan_id = x.id GROUP BY 1, 2, 3, 4, 5, 6`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var targets []int64
	for rows.Next() {
		var targetID int64
		var from, fs string
		var k findingKey
		if err := rows.Scan(&targetID, &from, &k.vulnID, &k.pkgName, &k.pkgType, &k.location, &fs); err != nil {
			return nil, nil, err
		}
		if _, _, l := splitImageTarget(from); l != label {
			continue // another engine's
		}
		if !slices.Contains(targets, targetID) {
			targets = append(targets, targetID)
		}
		if was, ok := known[k]; !ok || fs < was {
			known[k] = fs
		}
	}
	return known, targets, rows.Err()
}

// carryAlertsTx lets alerts that still wait for delivery follow their image to
// the target of a new scan. Known findings do not alert again, and under the
// old name the alert is dropped once another image has that name. Each channel
// keeps its own queue, so one that delivered the alert does not repeat it.
// Findings the target had before (prevScan) have alerted for it already.
func carryAlertsTx(ctx context.Context, tx *sql.Tx, targetID int64, target string, scanID, prevScan int64, from []int64) error {
	if len(from) == 0 {
		return nil
	}
	sources, err := json.Marshal(from)
	if err != nil {
		return err
	}
	const waiting = ` FROM %s p WHERE p.target_id IN (SELECT value FROM json_each(?1))
		AND EXISTS (SELECT 1 FROM findings f WHERE f.scan_id = ?2 AND f.vuln_id = p.vuln_id AND f.pkg_name = p.pkg_name
		  AND NOT EXISTS (SELECT 1 FROM findings b WHERE b.scan_id = ?3 AND b.vuln_id = f.vuln_id AND b.pkg_name = f.pkg_name
		    AND b.pkg_type = f.pkg_type AND b.location = f.location))`
	const cols = `kind, vuln_id, severity, kev, pkg_name, pkg_version, fix_state, fix_versions, attempts, created_at`
	for _, q := range []string{
		`INSERT INTO notify_pending(host_id, host, target_id, target, ` + cols + `)
			SELECT host_id, host, ?4, ?5, ` + cols + fmt.Sprintf(waiting, "notify_pending") + ` AND p.target_id <> ?4`,
		`INSERT INTO notify_chan_pending(channel_id, host_id, host, target_id, target, ` + cols + `, next_at)
			SELECT channel_id, host_id, host, ?4, ?5, ` + cols + `, next_at` + fmt.Sprintf(waiting, "notify_chan_pending") + `
			AND NOT EXISTS (SELECT 1 FROM notify_chan_pending n WHERE n.target_id = ?4 AND n.vuln_id = p.vuln_id
			  AND n.channel_id = p.channel_id AND n.pkg_name = p.pkg_name AND n.resolved_at = '')`,
	} {
		if _, err := tx.ExecContext(ctx, q, string(sources), scanID, prevScan, targetID, target); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM notify_chan_pending WHERE id IN (SELECT p.id`+
		fmt.Sprintf(waiting, "notify_chan_pending")+` AND p.resolved_at <> '')`, string(sources), scanID, prevScan)
	return err
}

// linkContainerImagesTx links running containers to a scanned target: the
// agent names an image target after the container's ref (Config.Image), or the
// 12-char image_id prefix when started from a bare ID. Sibling containers
// sharing the scanned image_id (deduplicated to one scan by the agent) point
// at the same target. An image that shares its ref with another one can have a
// target of its own (see splitImageTarget), and then links only to that.
func linkContainerImagesTx(ctx context.Context, tx *sql.Tx, hostID, targetID int64, target, targetType string) error {
	// "<name> (<label>)" is an image of a labelled engine: only containers named
	// <label>/... are on it (see engineLabel), and only they link to it.
	name, short, label := splitImageTarget(target)
	if targetType == "filesystem" && short == "" {
		return nil
	}
	const sameEngine = `substr(container, 1, instr(container, '/')) = ?`
	prefix, refLen := "", 512
	if label != "" {
		prefix, refLen = label+"/", maxEngineName(label)
	}
	if short != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE container_images SET target_id = ?, own_target = ?
			WHERE host_id = ? AND `+sameEngine+` AND substr(replace(image_id,'sha256:',''),1,12) = ?`,
			targetID, target, hostID, prefix, short); err != nil {
			return fmt.Errorf("link container images: %w", err)
		}
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE container_images SET target_id = ?
		WHERE host_id = ? AND `+sameEngine+` AND (
		  substr(ref,1,?) = ? OR substr(replace(image_id,'sha256:',''),1,12) = ?
		  OR image_id IN (SELECT image_id FROM container_images WHERE host_id = ? AND `+sameEngine+`
		    AND (substr(ref,1,?) = ? OR substr(replace(image_id,'sha256:',''),1,12) = ?)))
		  AND own_target = ''`,
		targetID, hostID, prefix, refLen, name, name, hostID, prefix, refLen, name, name); err != nil {
		return fmt.Errorf("link container images: %w", err)
	}
	return nil
}

// pruneTargetFindingsTx keeps the findings of a target's latest two scans
// (current + diff base), and for a week those of the image it had before: that
// one can still run and get its first result under a name of its own.
func pruneTargetFindingsTx(ctx context.Context, tx *sql.Tx, targetID int64) error {
	_, err := tx.ExecContext(ctx, `
		DELETE FROM findings WHERE scan_id IN (
		  SELECT id FROM scans WHERE target_id=? AND id NOT IN (SELECT id FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 2)
		    AND id <> COALESCE((SELECT MAX(id) FROM scans WHERE target_id=? AND received_at >= ? AND image_id <> ''
		      AND image_id <> (SELECT image_id FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 1)), 0))`,
		targetID, targetID, targetID, stamp(time.Now().UTC().AddDate(0, 0, -7)), targetID)
	return err
}

// outdatedTx reports whether m must not be written any more.
func outdatedTx(ctx context.Context, tx *sql.Tx, m IngestMeta) (bool, error) {
	if m.HostSince != "" {
		var same bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hosts WHERE name=? AND first_seen=?)`,
			m.Host, m.HostSince).Scan(&same); err != nil || !same {
			return !same, err
		}
	}
	if m.Outdated == nil {
		return false, nil
	}
	return m.Outdated(ctx)
}

// HostSince returns when the host with this name was first seen, or "" when
// there is none. Unlike its ID, which SQLite can give to another host after a
// deletion, it tells a host from a later one with the same name.
func (s *Store) HostSince(ctx context.Context, name string) (string, error) {
	var since string
	err := s.r.QueryRowContext(ctx, `SELECT first_seen FROM hosts WHERE name=?`, name).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return since, err
}

func upsertHost(ctx context.Context, tx *sql.Tx, m IngestMeta, ts string) (int64, error) {
	kind := m.Kind
	if kind == "" {
		kind = "vm"
	}
	grp := m.Group
	if grp == "" {
		grp = "default"
	}
	var id int64
	if m.CentralID != 0 {
		// SQLite gives the ID of a removed row to a new one, so it is not enough.
		// The group tells an image that was added again to change it.
		var there bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM central_targets WHERE id=? AND ref=? AND host_name=? AND grp=?)`,
			m.CentralID, m.Target, m.Host, m.Group).Scan(&there); err != nil {
			return 0, err
		}
		if !there {
			return 0, ErrCentralRemoved
		}
	}
	if m.Rematch {
		// The rest of m is as old as the last upload, which can be days: an
		// agent does not send an unchanged image again.
		err := tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE name = ?`, m.Host).Scan(&id)
		if !errors.Is(err, sql.ErrNoRows) {
			return id, err
		}
	}
	// Group is taken from the agent only when the host is first created, so a
	// regrouping done in the UI is not overwritten by the next report.
	err := tx.QueryRowContext(ctx, `
		INSERT INTO hosts(name, kind, grp, os, arch, ip, agent_version, interval_sec, first_seen, last_seen)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
		  kind=excluded.kind,
		  os=CASE WHEN excluded.os <> '' OR ? THEN excluded.os ELSE hosts.os END,
		  arch=CASE WHEN excluded.arch <> '' THEN excluded.arch ELSE hosts.arch END,
		  ip=CASE WHEN excluded.ip <> '' OR ? THEN excluded.ip ELSE hosts.ip END,
		  agent_version=CASE WHEN excluded.agent_version <> '' THEN excluded.agent_version ELSE hosts.agent_version END,
		  interval_sec=CASE WHEN excluded.interval_sec > 0 THEN excluded.interval_sec ELSE hosts.interval_sec END,
		  last_seen=excluded.last_seen
		RETURNING id`,
		m.Host, kind, grp, m.OS, m.Arch, m.IP, m.AgentVersion, m.IntervalSec, ts, ts, m.HostFacts, m.HostFacts).Scan(&id)
	return id, err
}

// Heartbeat records that a host is alive without a report (run start/end).
func (s *Store) Heartbeat(ctx context.Context, m IngestMeta) (int64, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id, err := upsertHost(ctx, tx, m, now())
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.bumpGen()
	return id, nil
}

// CompleteRun marks the end of an agent run. Targets the agent no longer
// reports (removed containers, deleted images) are retired so they stop
// counting. A nil list retires nothing; an empty list retires every target.
func (s *Store) CompleteRun(ctx context.Context, m IngestMeta, status string, targets []string) (retired int64, err error) {
	return s.CompleteRunWithImages(ctx, m, status, targets, nil, nil)
}

// CompleteRunWithImages atomically records the end of an agent run, retires
// any omitted targets (when targets != nil), and replaces the host's running
// container image inventory (when imgs != nil, after retirement so retired
// targets are never linked). A nil imgs leaves existing images unchanged; a
// non-nil empty slice clears them.
func (s *Store) CompleteRunWithImages(ctx context.Context, m IngestMeta, status string, targets []string, imgs []ContainerImage, repos *HostRepos) (retired int64, err error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	hostID, err := upsertHost(ctx, tx, m, now())
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET last_run_status=? WHERE id=?`, status, hostID); err != nil {
		return 0, err
	}
	if targets != nil {
		q := `UPDATE targets SET retired_at=? WHERE host_id=? AND retired_at IS NULL`
		args := []any{now(), hostID}
		if len(targets) > 0 { // an empty list retires every target
			raw, err := json.Marshal(targets)
			if err != nil {
				return 0, err
			}
			q += ` AND name NOT IN (SELECT value FROM json_each(?))`
			args = append(args, string(raw))
		}
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return 0, err
		}
		retired, _ = res.RowsAffected()
		if retired > 0 {
			// The findings stay for PruneRetiredFindings: a target that comes back
			// keeps their age, and only what is really new alerts.
			if err := releaseRetiredTargetsTx(ctx, tx, hostID); err != nil {
				return 0, err
			}
		}
	}
	if imgs != nil {
		if err := replaceHostImagesTx(ctx, tx, hostID, imgs); err != nil {
			return 0, err
		}
	}
	if err := replaceHostReposTx(ctx, tx, hostID, repos); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if retired > 0 {
		s.markDailyDirty()
	}
	s.bumpGen()
	return retired, nil
}

// releaseRetiredTargetsTx ends what still refers to a host's retired targets:
// the links of containers that still run the image, and the package index.
func releaseRetiredTargetsTx(ctx context.Context, tx *sql.Tx, hostID int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE container_images SET target_id = NULL, own_target = ''
		WHERE host_id = ? AND target_id IN (SELECT id FROM targets WHERE host_id = ? AND retired_at IS NOT NULL)`,
		hostID, hostID); err != nil {
		return err
	}
	// Forget the indexed SHA on retired targets and reclaim any
	// sbom_package_sets no longer referenced by a live target.
	if _, err := tx.ExecContext(ctx, `UPDATE target_sboms SET pkgs_sha='', pkgs_status='pending', pkgs_error=''
		WHERE target_id IN (SELECT id FROM targets WHERE host_id=? AND retired_at IS NOT NULL)`, hostID); err != nil {
		return err
	}
	_, err := pruneOrphanSBOMPackagesTx(ctx, tx)
	return err
}

// refreshDaily snapshots today's active exposure for trend charts.
func refreshDaily(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO stats_daily(day, critical, high, medium, low, negligible, unknown, total, fixable, hosts, kev)
		SELECT date('now'),
		  COALESCE(SUM(severity='Critical'),0), COALESCE(SUM(severity='High'),0), COALESCE(SUM(severity='Medium'),0),
		  COALESCE(SUM(severity='Low'),0), COALESCE(SUM(severity='Negligible'),0), COALESCE(SUM(severity='Unknown'),0),
		  COUNT(*), COALESCE(SUM(fix_state='fixed'),0), COUNT(DISTINCT host_id), COUNT(DISTINCT CASE WHEN kev=1 THEN vuln_id END)
		FROM current_findings WHERE status IN ('open','acknowledged')
		ON CONFLICT(day) DO UPDATE SET
		  critical=excluded.critical, high=excluded.high, medium=excluded.medium, low=excluded.low,
		  negligible=excluded.negligible, unknown=excluded.unknown, total=excluded.total,
		  fixable=excluded.fixable, hosts=excluded.hosts, kev=excluded.kev`)
	return err
}

// RefreshDaily is called on a periodic tick so the trend line has a point for
// every day even without new reports.
func (s *Store) RefreshDaily(ctx context.Context) error {
	s.dailyMu.Lock()
	defer s.dailyMu.Unlock()
	return s.refreshDailyLocked(ctx)
}

func (s *Store) refreshDailyLocked(ctx context.Context) error {
	s.dailyDirty.Store(false)
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		s.dailyDirty.Store(true)
		return err
	}
	defer tx.Rollback()
	if err := refreshDaily(ctx, tx); err != nil {
		s.dailyDirty.Store(true)
		return err
	}
	if err := tx.Commit(); err != nil {
		s.dailyDirty.Store(true)
		return err
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
