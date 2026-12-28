package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// maxNotifyChannels bounds the stored channels: every alert is copied to each.
const maxNotifyChannels = 20

// NotifyChannel is a stored notification channel. The URL is only here in
// encrypted form; Target is the part of it that is safe to show.
type NotifyChannel struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	Format      string   `json:"format"`
	MinSeverity string   `json:"min_severity"`
	KEV         bool     `json:"kev"`
	FixableOnly bool     `json:"fixable_only"`
	Groups      []string `json:"groups"`
	Events      []string `json:"events"` // scan, rematch, op, digest
	Target      string   `json:"target"`
	SealedURL   []byte   `json:"-"`
	Damaged     bool     `json:"-"` // groups or events cannot be read: it must stay off
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
}

const notifyChannelCols = `id, name, enabled, format, min_severity, kev, fixable_only, groups, events, target, sealed_url, created_at, updated_at`

func scanNotifyChannel(row interface{ Scan(...any) error }) (*NotifyChannel, error) {
	var c NotifyChannel
	var groups, events string
	if err := row.Scan(&c.ID, &c.Name, &c.Enabled, &c.Format, &c.MinSeverity, &c.KEV, &c.FixableOnly,
		&groups, &events, &c.Target, &c.SealedURL, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	if err := errors.Join(json.Unmarshal([]byte(groups), &c.Groups), json.Unmarshal([]byte(events), &c.Events)); err != nil {
		// One bad row must not take the other channels or the dashboard down.
		c.Damaged, c.Groups, c.Events = true, []string{}, []string{}
	}
	return &c, nil
}

func (s *Store) ListNotifyChannels(ctx context.Context) ([]NotifyChannel, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+notifyChannelCols+` FROM notify_channels ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotifyChannel{}
	for rows.Next() {
		c, err := scanNotifyChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *Store) GetNotifyChannel(ctx context.Context, id int64) (*NotifyChannel, error) {
	return scanNotifyChannel(s.r.QueryRowContext(ctx, `SELECT `+notifyChannelCols+` FROM notify_channels WHERE id=?`, id))
}

// CreateNotifyChannel stores a channel. seal encrypts its URL for the new id.
func (s *Store) CreateNotifyChannel(ctx context.Context, c NotifyChannel, seal func(id int64) ([]byte, error)) (*NotifyChannel, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_channels`).Scan(&count); err != nil {
		return nil, err
	}
	if count >= maxNotifyChannels {
		return nil, fmt.Errorf("%w: at most %d notification channels", ErrConflict, maxNotifyChannels)
	}
	if err := channelNameFree(ctx, tx, c.Name, 0); err != nil {
		return nil, err
	}
	c.CreatedAt = now()
	c.UpdatedAt = c.CreatedAt
	res, err := tx.ExecContext(ctx, `INSERT INTO notify_channels(name, format, min_severity, kev, fixable_only, groups, events, target, sealed_url, created_at, updated_at)
		VALUES (?, '', '', 0, 0, '[]', '[]', '', x'', ?, ?)`, c.Name, c.CreatedAt, c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if c.ID, err = res.LastInsertId(); err != nil {
		return nil, err
	}
	if c.SealedURL, err = seal(c.ID); err != nil {
		return nil, err
	}
	if err := writeNotifyChannel(ctx, tx, &c); err != nil {
		return nil, err
	}
	return &c, tx.Commit()
}

// UpdateNotifyChannel applies change to a stored channel. One that is turned
// off loses its queue. A channel that stops
// (or starts) sending operational alerts forgets which ones it sent, so that it
// reports the situation afresh when they are turned on.
func (s *Store) UpdateNotifyChannel(ctx context.Context, id int64, change func(*NotifyChannel) error) (*NotifyChannel, error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	c, err := scanNotifyChannel(tx.QueryRowContext(ctx, `SELECT `+notifyChannelCols+` FROM notify_channels WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	if c.Damaged { // saving would turn the unreadable group filter into "every group"
		return nil, fmt.Errorf("%w: the stored settings of this channel are damaged; delete it and add it again", ErrConflict)
	}
	op := c.sendsOp()
	if err := change(c); err != nil {
		return nil, err
	}
	c.ID, c.UpdatedAt = id, now()
	if err := channelNameFree(ctx, tx, c.Name, id); err != nil {
		return nil, err
	}
	if err := writeNotifyChannel(ctx, tx, c); err != nil {
		return nil, err
	}
	if !c.Enabled { // here too, not only at the next flush: it may be back on by then
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_chan_pending WHERE channel_id=?`, id); err != nil {
			return nil, err
		}
	}
	if c.sendsOp() != op {
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_chan_op_state WHERE channel_id=? AND kind<>'digest'`, id); err != nil {
			return nil, err
		}
	}
	return c, tx.Commit()
}

func (c *NotifyChannel) sendsOp() bool {
	return c.Enabled && slices.Contains(c.Events, "op")
}

func channelNameFree(ctx context.Context, tx *sql.Tx, name string, self int64) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notify_channels WHERE name=? AND id<>?)`, name, self).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return fmt.Errorf("%w: a channel with this name already exists", ErrConflict)
	}
	return nil
}

func writeNotifyChannel(ctx context.Context, tx *sql.Tx, c *NotifyChannel) error {
	groups, err := json.Marshal(append([]string{}, c.Groups...)) // never null
	if err != nil {
		return err
	}
	events, err := json.Marshal(append([]string{}, c.Events...))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE notify_channels SET name=?, enabled=?, format=?, min_severity=?, kev=?, fixable_only=?,
		groups=?, events=?, target=?, sealed_url=?, updated_at=? WHERE id=?`, c.Name, b2i(c.Enabled), c.Format, c.MinSeverity,
		b2i(c.KEV), b2i(c.FixableOnly), string(groups), string(events), c.Target, c.SealedURL, c.UpdatedAt, c.ID)
	return err
}

// DeleteNotifyChannel removes a channel with its queue and alert state.
func (s *Store) DeleteNotifyChannel(ctx context.Context, id int64) (name string, err error) {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `DELETE FROM notify_channels WHERE id=? RETURNING name`, id).Scan(&name); err != nil {
		return "", err
	}
	for _, q := range []string{`DELETE FROM notify_chan_pending WHERE channel_id=?`, `DELETE FROM notify_chan_op_state WHERE channel_id=?`} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return "", err
		}
	}
	return name, tx.Commit()
}
