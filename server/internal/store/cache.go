package store

import (
	"context"
	"database/sql"
	"sync"
	"time"
)

type cached[T any] struct {
	mu        sync.Mutex
	valid     bool
	gen       uint64
	expiresAt time.Time
	val       T
}

func (c *cached[T]) get(ctx context.Context, s *Store, maxTTL time.Duration, build func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	nowTime := time.Now().UTC()
	curGen := s.DataVersion()
	if c.valid && c.gen == curGen && nowTime.Before(c.expiresAt) {
		return c.val, nil
	}
	val, err := build(ctx)
	if err != nil {
		var zero T
		return zero, err
	}
	exp := nowTime.Add(maxTTL)
	if next, ok, err := s.nextTriageExpiry(ctx); err == nil && ok && next.Before(exp) {
		exp = next
	}
	c.val = val
	c.gen = curGen
	c.expiresAt = exp
	c.valid = true
	return val, nil
}

func (s *Store) nextTriageExpiry(ctx context.Context) (time.Time, bool, error) {
	var raw sql.NullString
	err := s.r.QueryRowContext(ctx, `SELECT MIN(expires_at) FROM triage_rules
		WHERE expires_at IS NOT NULL AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ','now')`).Scan(&raw)
	if err != nil || !raw.Valid || raw.String == "" {
		return time.Time{}, false, err
	}
	t, err := time.Parse(time.RFC3339, raw.String)
	if err != nil {
		return time.Time{}, false, nil
	}
	return t, true, nil
}

func hasActiveTriage(ctx context.Context, q sqler) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM triage_rules WHERE `+activeNow+`)`).Scan(&exists)
	return exists, err
}
