package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ---- events (the Logs page) ----

type Event struct {
	ID      int64  `json:"id"`
	TS      string `json:"ts"`
	Level   string `json:"level"`
	Source  string `json:"source"`
	Host    string `json:"host"`
	RunID   string `json:"run_id"`
	Message string `json:"message"`
}

var eventLevels = map[string]bool{"debug": true, "info": true, "warn": true, "error": true}

func (s *Store) AddEvent(ctx context.Context, e Event) error {
	if !eventLevels[e.Level] {
		e.Level = "info"
	}
	if len(e.Message) > 4000 {
		e.Message = e.Message[:4000] + "…"
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO events(ts, level, source, host, run_id, message) VALUES (?,?,?,?,?,?)`,
		now(), e.Level, e.Source, e.Host, e.RunID, e.Message)
	return err
}

type EventFilter struct {
	Q      string
	Level  []string
	Source string
	Host   string
	RunID  string
}

func (s *Store) ListEvents(ctx context.Context, f EventFilter, p Page) (*List[Event], error) {
	p.norm()
	var w where
	w.in("level", f.Level)
	w.in("source", splitCSV(f.Source))
	w.in("host", splitCSV(f.Host))
	if f.RunID != "" {
		w.add("run_id = ?", f.RunID)
	}
	if f.Q != "" {
		w.add(`(message LIKE ? ESCAPE '\' OR host LIKE ? ESCAPE '\')`, like(f.Q), like(f.Q))
	}
	out := &List[Event]{Items: []Event{}, Page: p.Page, Size: p.Size}
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`+w.sql(), w.args...).Scan(&out.Total); err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, ts, level, source, host, run_id, message FROM events`+w.sql()+
		p.orderBy(map[string]string{"ts": "id", "level": "level", "host": "host", "source": "source"}, "ts", "id DESC")+p.limit(), w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.TS, &e.Level, &e.Source, &e.Host, &e.RunID, &e.Message); err != nil {
			return nil, err
		}
		out.Items = append(out.Items, e)
	}
	return out, rows.Err()
}

// PruneEvents keeps the newest n events.
func (s *Store) PruneEvents(ctx context.Context, keep int) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?)`, keep)
	return err
}

// PruneScans deletes scan history rows older than keepDays while always
// keeping at least the latest 2 scans per target (preserving latest_scan_id
// and ScanDiff even for stale targets). keepDays <= 0 disables pruning.
func (s *Store) PruneScans(ctx context.Context, keepDays int) (int64, error) {
	if keepDays <= 0 {
		return 0, nil
	}
	const batch = 5000
	cutoff := time.Now().UTC().AddDate(0, 0, -keepDays).Format(time.RFC3339)
	if _, err := s.w.ExecContext(ctx, `DELETE FROM target_stops WHERE resumed_at < ?`, cutoff); err != nil {
		return 0, err
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.w.ExecContext(ctx, `DELETE FROM scans WHERE id IN (
			SELECT s.id FROM scans s
			WHERE s.received_at < ?
			  AND s.id NOT IN (
			    SELECT s2.id FROM scans s2 WHERE s2.target_id = s.target_id ORDER BY s2.id DESC LIMIT 2
			  )
			  AND s.id <> COALESCE((SELECT t.latest_scan_id FROM targets t WHERE t.id = s.target_id), 0)
			LIMIT ?
		)`, cutoff, batch)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < batch {
			return total, nil
		}
	}
}

// ---- central scan targets ----

type CentralTarget struct {
	ID          int64  `json:"id"`
	Ref         string `json:"ref"`
	HostName    string `json:"host_name"`
	Group       string `json:"group"`
	IntervalMin int    `json:"interval_min"`
	Enabled     bool   `json:"enabled"`
	LastRun     string `json:"last_run"`
	LastStatus  string `json:"last_status"`
	CreatedAt   string `json:"created_at"`
}

func (s *Store) ListCentralTargets(ctx context.Context) ([]CentralTarget, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, ref, host_name, grp, interval_min, enabled, COALESCE(last_run,''), last_status, created_at
		FROM central_targets ORDER BY ref`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CentralTarget{}
	for rows.Next() {
		var c CentralTarget
		if err := rows.Scan(&c.ID, &c.Ref, &c.HostName, &c.Group, &c.IntervalMin, &c.Enabled, &c.LastRun, &c.LastStatus, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetCentralTarget(ctx context.Context, id int64) (*CentralTarget, error) {
	var c CentralTarget
	err := s.r.QueryRowContext(ctx, `SELECT id, ref, host_name, grp, interval_min, enabled, COALESCE(last_run,''), last_status, created_at
		FROM central_targets WHERE id=?`, id).Scan(&c.ID, &c.Ref, &c.HostName, &c.Group, &c.IntervalMin, &c.Enabled, &c.LastRun, &c.LastStatus, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) CreateCentralTarget(ctx context.Context, c CentralTarget) (*CentralTarget, error) {
	c.Ref = strings.TrimSpace(c.Ref)
	if c.Ref == "" || strings.ContainsAny(c.Ref, " \t\n") || strings.HasPrefix(c.Ref, "-") {
		return nil, fmt.Errorf("%w: invalid image reference", ErrInvalid)
	}
	if c.HostName == "" {
		c.HostName = "central"
	}
	if c.Group == "" {
		c.Group = "central"
	}
	if c.IntervalMin < 15 {
		c.IntervalMin = 1440
	}
	c.CreatedAt = now()
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// A central scan writes to the host row of its host name; an agent host
	// of that name would see its kind flip and its targets retired.
	var agentHost int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_credentials WHERE host=? AND revoked_at IS NULL)
		OR EXISTS(SELECT 1 FROM hosts WHERE name=? AND kind<>'central')`, c.HostName, c.HostName).Scan(&agentHost); err != nil {
		return nil, err
	}
	if agentHost != 0 {
		return nil, fmt.Errorf("%w: %s is an agent host; choose another host name for the central scan", ErrConflict, c.HostName)
	}
	err = tx.QueryRowContext(ctx, `INSERT INTO central_targets(ref, host_name, grp, interval_min, enabled, created_at)
		VALUES (?,?,?,?,1,?) RETURNING id`, c.Ref, c.HostName, c.Group, c.IntervalMin, c.CreatedAt).Scan(&c.ID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("%w: %s is already a target", ErrInvalid, c.Ref)
		}
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	c.Enabled = true
	return &c, nil
}

// ErrCentralRemoved is returned for a scan whose central target was removed
// while it ran.
var ErrCentralRemoved = errors.New("the image was removed while it was scanned")

// DeleteCentralTarget stops scanning a registry image and closes its findings.
// The host it is listed under goes with its last image, because nothing would
// report for it again, unless an agent reports there too.
func (s *Store) DeleteCentralTarget(ctx context.Context, id int64) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var ref, host string
	err = tx.QueryRowContext(ctx, `DELETE FROM central_targets WHERE id=? RETURNING ref, host_name`, id).Scan(&ref, &host)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var hostID int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM hosts WHERE name=?`, host).Scan(&hostID)
	if errors.Is(err, sql.ErrNoRows) { // never scanned
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	// A container that links to the target means the agent there reports the
	// same image: then it stays.
	if _, err := tx.ExecContext(ctx, `UPDATE targets SET retired_at=? WHERE host_id=? AND name=? AND retired_at IS NULL
		AND NOT EXISTS(SELECT 1 FROM container_images WHERE target_id=targets.id)`, now(), hostID, ref); err != nil {
		return err
	}
	if err := dropRetiredFindingsTx(ctx, tx, hostID); err != nil {
		return err
	}
	// Before v0.5.0 an agent could share the host. kind only says who reported
	// last; a credential, even one that was reset, says an agent was here.
	var unused bool
	if err := tx.QueryRowContext(ctx, `SELECT kind='central'
		AND NOT EXISTS(SELECT 1 FROM central_targets WHERE host_name=hosts.name)
		AND NOT EXISTS(SELECT 1 FROM agent_credentials WHERE host=hosts.name AND revoked_at IS NULL)
		AND (NOT EXISTS(SELECT 1 FROM agent_credentials WHERE host=hosts.name)
		  OR NOT EXISTS(SELECT 1 FROM targets WHERE host_id=hosts.id AND retired_at IS NULL))
		FROM hosts WHERE id=?`, hostID).Scan(&unused); err != nil {
		return err
	}
	if unused {
		if err := deleteHostTx(ctx, tx, hostID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.markDailyDirty()
	s.bumpGen()
	return nil
}

func (s *Store) SetCentralTargetEnabled(ctx context.Context, id int64, enabled bool) error {
	_, err := s.w.ExecContext(ctx, `UPDATE central_targets SET enabled=? WHERE id=?`, b2i(enabled), id)
	return err
}

func (s *Store) MarkCentralRun(ctx context.Context, id int64, status string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE central_targets SET last_run=?, last_status=? WHERE id=?`, now(), status, id)
	return err
}

// DueCentralTargets returns enabled targets whose interval has elapsed.
func (s *Store) DueCentralTargets(ctx context.Context) ([]CentralTarget, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, ref, host_name, grp, interval_min, enabled, COALESCE(last_run,''), last_status, created_at
		FROM central_targets
		WHERE enabled = 1
		  AND (last_run IS NULL OR last_run = '' OR julianday(last_run) IS NULL OR (julianday('now') - julianday(last_run)) * 1440 >= interval_min)
		ORDER BY ref`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var due []CentralTarget
	for rows.Next() {
		var c CentralTarget
		if err := rows.Scan(&c.ID, &c.Ref, &c.HostName, &c.Group, &c.IntervalMin, &c.Enabled, &c.LastRun, &c.LastStatus, &c.CreatedAt); err != nil {
			return nil, err
		}
		due = append(due, c)
	}
	return due, rows.Err()
}
