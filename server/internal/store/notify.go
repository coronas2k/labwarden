package store

// Notification persistence: notify_pending is the outbox every fresh finding
// lands in (written by IngestReport). The notifier's flush job copies it into
// notify_chan_pending, one row per channel, which each channel drains and
// retries on its own. notify_chan_op_state remembers what each channel was
// already told, so a stale host or a failed DB update alerts once, not every
// check.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coronas2k/labwarden/server/internal/registry"
)

// PendingAlert is one notification row queued for a channel, with the host's
// current group joined in so group filtering sees regroupings done after ingest.
type PendingAlert struct {
	ID         int64
	HostID     int64
	Host       string
	Group      string
	TargetID   int64
	Target     string
	Kind       string // scan | rematch
	VulnID     string
	Severity   string
	KEV        bool
	PkgName    string
	PkgVersion string
	FixState   string
	FixVersions string
	Attempts   int
	CreatedAt  string
	Resolved   bool // tried before, and neither the target nor its image has the vulnerability any more
}

// routeBatch bounds one routing transaction, so a big backlog does not keep
// scans waiting for the only write connection.
const routeBatch = 5000

// RoutePendingAlerts moves the outbox into the queue of every given channel. A
// crash leaves each alert either in the outbox or queued on all of them. Alerts
// queued for a channel not listed are dropped, and without channels the outbox
// is just emptied.
func (s *Store) RoutePendingAlerts(ctx context.Context, channels []int64) error {
	raw, err := json.Marshal(append([]int64{}, channels...)) // never null
	if err != nil {
		return err
	}
	if _, err := s.w.ExecContext(ctx, `DELETE FROM notify_chan_pending
		WHERE channel_id NOT IN (SELECT value FROM json_each(?))`, string(raw)); err != nil {
		return err
	}
	if _, err := s.w.ExecContext(ctx, `DELETE FROM notify_chan_pending WHERE resolved_at <> '' AND resolved_at < ?`,
		stamp(time.Now().UTC().AddDate(0, 0, -7))); err != nil { // as long as pruneTargetFindingsTx keeps the findings
		return err
	}
	for {
		n, err := s.routeBatch(ctx, string(raw))
		if err != nil || n < routeBatch {
			return err
		}
	}
}

// routeBatch routes the oldest alerts of the outbox in one transaction and
// returns how many there were.
func (s *Store) routeBatch(ctx context.Context, channels string) (int, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var n int
	var last int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(id),0) FROM (SELECT id FROM notify_pending ORDER BY id LIMIT ?)`,
		routeBatch).Scan(&n, &last); err != nil || n == 0 {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_chan_pending(channel_id, host_id, host, target_id, target, kind,
			vuln_id, severity, kev, pkg_name, pkg_version, fix_state, fix_versions, attempts, created_at, image_id)
		SELECT c.value, p.host_id, p.host, p.target_id, p.target, p.kind,
			p.vuln_id, p.severity, p.kev, p.pkg_name, p.pkg_version, p.fix_state, p.fix_versions, p.attempts, p.created_at, p.image_id
		FROM notify_pending p CROSS JOIN json_each(?) c WHERE p.id <= ? ORDER BY p.id`, channels, last); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM notify_pending WHERE id <= ?`, last); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// ListPendingAlerts returns the oldest alerts queued for a channel that may be
// tried at the given time, up to limit. An alert is for the target that shows
// its image now: a tag that moves gives the image another name.
func (s *Store) ListPendingAlerts(ctx context.Context, channel int64, at time.Time, limit int) ([]PendingAlert, error) {
	// shown: where the image of a queued alert is now, best place first. A scan
	// without an image ID is of a container whose image was deleted; then the ID
	// in the target's name has to do. The label of an engine is part of its
	// targets' names: "<name> (<label>)".
	rows, err := s.r.QueryContext(ctx, `WITH shown AS MATERIALIZED (
		SELECT k.target_id AS queued_for, k.image_id, t.id, t.name, s.id AS scan_id,
			(t.retired_at IS NOT NULL)*4 + (s.image_id <> k.image_id)*2 + (t.id <> k.target_id) AS place
		FROM (SELECT DISTINCT host_id, target_id, target, image_id FROM notify_chan_pending WHERE channel_id = ?1) k
		JOIN targets t ON t.host_id = k.host_id JOIN scans s ON s.id = t.latest_scan_id
		WHERE t.id = k.target_id OR k.image_id <> ''
			AND substr(t.name, instr(t.name || ' (', ' (')) = substr(k.target, instr(k.target || ' (', ' ('))
			AND (s.image_id = k.image_id OR s.image_id = '' AND instr(t.name, '@' || substr(replace(k.image_id, 'sha256:', ''), 1, 12)) > 0))
		SELECT id, host_id, host, grp, COALESCE(shown_id, target_id), COALESCE(shown_name, target), kind,
			vuln_id, severity, kev, pkg_name, pkg_version, fix_state, fix_versions, attempts, created_at,
			attempts > 0 AND shown_id IS NULL
		FROM (SELECT p.*, h.grp, w.id AS shown_id, w.name AS shown_name, MIN(w.place) -- the names are of the row with the minimum
			FROM notify_chan_pending p JOIN hosts h ON h.id = p.host_id
			LEFT JOIN shown w ON w.queued_for = p.target_id AND w.image_id = p.image_id
				AND EXISTS (SELECT 1 FROM findings f WHERE f.scan_id = w.scan_id AND f.vuln_id = p.vuln_id)
			WHERE p.channel_id = ?1 AND p.next_at <= ?2 GROUP BY p.id)
		WHERE resolved_at = '' OR shown_id IS NOT NULL ORDER BY id LIMIT ?3`, channel, at.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PendingAlert{}
	for rows.Next() {
		var a PendingAlert
		var kev int
		if err := rows.Scan(&a.ID, &a.HostID, &a.Host, &a.Group, &a.TargetID, &a.Target, &a.Kind,
			&a.VulnID, &a.Severity, &kev, &a.PkgName, &a.PkgVersion, &a.FixState, &a.FixVersions,
			&a.Attempts, &a.CreatedAt, &a.Resolved); err != nil {
			return nil, err
		}
		a.KEV = kev != 0
		out = append(out, a)
	}
	return out, rows.Err()
}

// ResolvePendingAlerts takes queued rows by id out of delivery, but keeps them:
// the target may have lost the vulnerability because its image gave the name to
// another one, and that image may still get its first result under its own.
// ListPendingAlerts then returns them again. RoutePendingAlerts deletes them
// after a week.
func (s *Store) ResolvePendingAlerts(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `UPDATE notify_chan_pending SET resolved_at = ? WHERE id IN (SELECT value FROM json_each(?))`, now(), string(raw))
	return err
}

// DeletePendingAlerts drops queued rows by id (delivered, filtered out or
// deduplicated).
func (s *Store) DeletePendingAlerts(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `DELETE FROM notify_chan_pending WHERE id IN (SELECT value FROM json_each(?))`, string(raw))
	return err
}

// BumpPendingAlertAttempts records a failed delivery on every listed row and
// deletes the ones that reached maxAttempts; dropped is how many were deleted.
// The others wait 1 minute after the first failure, then twice as long each
// time, up to an hour.
func (s *Store) BumpPendingAlertAttempts(ctx context.Context, ids []int64, at time.Time, maxAttempts int) (dropped int64, err error) {
	if len(ids) == 0 {
		return 0, nil
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return 0, err
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE notify_chan_pending SET next_at = ? + min(60 << min(attempts, 6), 3600), attempts = attempts+1, resolved_at = ''
		WHERE id IN (SELECT value FROM json_each(?))`, at.Unix(), string(raw)); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM notify_chan_pending WHERE attempts>=? AND id IN (SELECT value FROM json_each(?))`,
		maxAttempts, string(raw))
	if err != nil {
		return 0, err
	}
	dropped, _ = res.RowsAffected()
	return dropped, tx.Commit()
}

// WakePendingAlerts ends the pause of every alert queued for a channel.
func (s *Store) WakePendingAlerts(ctx context.Context, channel int64) error {
	_, err := s.w.ExecContext(ctx, `UPDATE notify_chan_pending SET next_at=0 WHERE channel_id=? AND next_at>0`, channel)
	return err
}

// GetOpState returns what a channel was last told about a subject
// (e.g. kind "host", subject the host name); ok is false when none exists.
func (s *Store) GetOpState(ctx context.Context, channel int64, kind, subject string) (state string, ok bool, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT state FROM notify_chan_op_state WHERE channel_id=? AND kind=? AND subject=?`, channel, kind, subject).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return state, true, nil
}

// SetOpState records what was sent to a channel about subject.
func (s *Store) SetOpState(ctx context.Context, channel int64, kind, subject, state string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO notify_chan_op_state(channel_id, kind, subject, state, alerted_at) VALUES (?,?,?,?,?)
		ON CONFLICT(channel_id, kind, subject) DO UPDATE SET state=excluded.state, alerted_at=excluded.alerted_at`,
		channel, kind, subject, state, now())
	return err
}

// DeleteOpState forgets an alert's state so a future occurrence alerts again.
func (s *Store) DeleteOpState(ctx context.Context, channel int64, kind, subject string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM notify_chan_op_state WHERE channel_id=? AND kind=? AND subject=?`, channel, kind, subject)
	return err
}

// ListOpState returns a channel's recorded states of one kind (subject -> state).
func (s *Store) ListOpState(ctx context.Context, channel int64, kind string) (map[string]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT subject, state FROM notify_chan_op_state WHERE channel_id=? AND kind=?`, channel, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var sub, st string
		if err := rows.Scan(&sub, &st); err != nil {
			return nil, err
		}
		out[sub] = st
	}
	return out, rows.Err()
}

// HostHealth is a host's name, group and computed status for operational
// alerts.
type HostHealth struct {
	ID     int64
	Name   string
	Group  string
	Status string // ok | stale | failing (same classification as the hosts page)
}

// HostStatuses classifies every host with the same rule as ListHosts.
func (s *Store) HostStatuses(ctx context.Context) ([]HostHealth, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT h.id, h.name, h.grp, `+hostStatusSQL+` FROM hosts h ORDER BY h.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostHealth{}
	for rows.Next() {
		var h HostHealth
		if err := rows.Scan(&h.ID, &h.Name, &h.Group, &h.Status); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// OutdatedVulnImage is a running image that is both outdated upstream and
// has serious active findings: worth an operational alert.
type OutdatedVulnImage struct {
	Repository     string
	Tag            string
	Name           string // short form, as on the Images page
	UpstreamDigest string
	Drift          bool // the tag was rebuilt since the running build
	NewestTag      string
	Critical       int
	KEV            int
	Hosts          []string
}

// outdatedImagesSQL is the image query of ListImages limited to outdated
// images on hosts in groups (none = all), shared by the operational check and
// the digest count.
func outdatedImagesSQL(groups []string) (string, []any) {
	var w where
	w.in("h.grp", groups)
	return ` FROM (` + strings.Replace(imageGroupSQL, "%s", w.sql(), 1) + `) g
	LEFT JOIN (` + strings.Replace(imageVulnSQL, "%s", w.sql(), 1) + `) v ON v.repository = g.repository
	  AND v.tag = g.tag AND v.pinned_digest = g.pinned_digest
	  AND v.gkey = CASE WHEN g.digest = '' THEN g.image_id ELSE g.digest END
	LEFT JOIN image_upstream u ON u.repository = g.repository AND u.tag = g.tag
	WHERE ` + imageStatusSQL + ` = 'outdated' AND (u.digest <> '' OR u.newest_tag <> '')`, slices.Concat(w.args, w.args)
}

// OutdatedVulnerableImages lists outdated images running on hosts in groups
// (none = all) that have critical or known-exploited active findings there.
func (s *Store) OutdatedVulnerableImages(ctx context.Context, groups []string) ([]OutdatedVulnImage, error) {
	from, args := outdatedImagesSQL(groups)
	rows, err := s.r.QueryContext(ctx, `SELECT g.repository, g.tag, COALESCE(u.digest,''), `+imageDriftSQL+`, COALESCE(u.newest_tag,''),
		COALESCE(v.c,0), COALESCE(v.kev,0), g.members`+from+
		` AND (COALESCE(v.c,0) > 0 OR COALESCE(v.kev,0) > 0) ORDER BY g.repository, g.tag`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OutdatedVulnImage{}
	for rows.Next() {
		var im OutdatedVulnImage
		var members string
		if err := rows.Scan(&im.Repository, &im.Tag, &im.UpstreamDigest, &im.Drift, &im.NewestTag, &im.Critical, &im.KEV, &members); err != nil {
			return nil, err
		}
		hosts, err := imageHosts(members)
		if err != nil {
			return nil, err
		}
		for _, h := range hosts {
			im.Hosts = append(im.Hosts, h.Name)
		}
		if im.Repository == "" {
			im.Name = im.Tag
		} else {
			im.Name = registry.ShortName(im.Repository)
		}
		out = append(out, im)
	}
	return out, rows.Err()
}

// DigestStats backs the daily/weekly digest: what changed in the period plus
// the current exposure.
type DigestStats struct {
	Days           int
	NewFindings    int
	FixedFindings  int
	OpenCritical   int
	OpenHigh       int
	OpenKEV        int
	OutdatedImages int
	StaleHosts     int
	FailingHosts   int
	EOLHosts       int
	EOLTargets     int
	EOLUnavailable bool
}

// DigestSummary counts new and fixed findings over the last days days and the
// current open exposure, host health and outdated-image count, for the hosts
// in groups (none = all).
func (s *Store) DigestSummary(ctx context.Context, days int, groups []string) (*DigestStats, error) {
	if days < 1 {
		days = 1
	}
	out := &DigestStats{Days: days}
	var scans, found, hosts where
	scans.add(`s.received_at >= strftime('%Y-%m-%dT%H:%M:%SZ','now',?)`, "-"+strconv.Itoa(days)+" days")
	scans.in("h.grp", groups)
	found.add("status IN ('open','acknowledged')")
	found.in("grp", groups)
	hosts.in("h.grp", groups)
	images, imageArgs := outdatedImagesSQL(groups)
	err := s.r.QueryRowContext(ctx, `SELECT sc.n, sc.f, cf.c, cf.h, cf.k, im.n, ho.stale, ho.failing FROM
		(SELECT COALESCE(SUM(s.new_count),0) n, COALESCE(SUM(s.fixed_count),0) f FROM scans s JOIN hosts h ON h.id = s.host_id`+scans.sql()+`) sc,
		(SELECT COALESCE(SUM(severity='Critical'),0) c, COALESCE(SUM(severity='High'),0) h,
			COUNT(DISTINCT CASE WHEN kev=1 THEN vuln_id END) k FROM current_findings`+found.sql()+`) cf,
		(SELECT COUNT(*) n FROM (SELECT 1`+images+`)) im,
		(SELECT COALESCE(SUM(`+hostStatusSQL+`='stale'),0) stale, COALESCE(SUM(`+hostStatusSQL+`='failing'),0) failing FROM hosts h`+hosts.sql()+`) ho`,
		slices.Concat(scans.args, found.args, imageArgs, hosts.args)...).Scan(&out.NewFindings, &out.FixedFindings,
		&out.OpenCritical, &out.OpenHigh, &out.OpenKEV, &out.OutdatedImages, &out.StaleHosts, &out.FailingHosts)
	if err != nil {
		return nil, err
	}
	lifecycle, err := s.EOLOverview(ctx)
	if err != nil {
		out.EOLUnavailable = true
		return out, nil
	}
	if len(groups) > 0 {
		lifecycle.Hosts = slices.DeleteFunc(lifecycle.Hosts, func(h EOLHostRow) bool { return !slices.Contains(groups, h.Group) })
		lifecycle.Targets = slices.DeleteFunc(lifecycle.Targets, func(t EOLTargetRow) bool { return !slices.Contains(groups, t.Group) })
	}
	out.EOLHosts, out.EOLTargets = lifecycle.expired()
	return out, nil
}
