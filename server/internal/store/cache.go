package store

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"time"
)

type cached[T any] struct {
	mu        sync.Mutex
	valid     bool
	gen       uint64
	epoch     uint64
	expiresAt time.Time
	val       T
}

func (c *cached[T]) get(ctx context.Context, s *Store, maxTTL time.Duration, build func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	curGen := s.SyncDataVersion(ctx)
	nowTime := time.Now().UTC()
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
	c.epoch++
	c.expiresAt = exp
	c.valid = true
	return val, nil
}

// etag returns a weak ETag if the cached entry is currently valid and unexpired,
// or "" when the entry is cold or expired (so callers must not return 304).
func (c *cached[T]) etag(ctx context.Context, s *Store, prefix string) string {
	curGen := s.SyncDataVersion(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && c.gen == curGen && time.Now().UTC().Before(c.expiresAt) {
		return fmt.Sprintf(`W/"%s%d-%d"`, prefix, curGen, c.epoch)
	}
	return ""
}

// currentETag returns the weak ETag for the most recently built entry.
func (c *cached[T]) currentETag(prefix string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid {
		return ""
	}
	return fmt.Sprintf(`W/"%s%d-%d"`, prefix, c.gen, c.epoch)
}

// SummaryETag returns the weak ETag for a currently fresh Summary cache entry,
// or "" if the Summary cache is cold or expired.
func (s *Store) SummaryETag(ctx context.Context) string {
	return s.summaryCache.etag(ctx, s, "s")
}

// SummaryCurrentETag returns the weak ETag of the current Summary cache entry.
func (s *Store) SummaryCurrentETag() string {
	return s.summaryCache.currentETag("s")
}

// PatchETag returns the weak ETag for a currently fresh Patch cache entry,
// or "" if the Patch cache is cold or expired.
func (s *Store) PatchETag(ctx context.Context) string {
	return s.patchCache.etag(ctx, s, "p")
}

// PatchCurrentETag returns the weak ETag of the current Patch cache entry.
func (s *Store) PatchCurrentETag() string {
	return s.patchCache.currentETag("p")
}

// FacetsETag returns the weak ETag for a currently fresh FindingsFacets cache
// entry, or "" if the cache is cold or expired.
func (s *Store) FacetsETag(ctx context.Context) string {
	return s.facetsCache.etag(ctx, s, "f")
}

// FacetsCurrentETag returns the weak ETag of the current FindingsFacets cache entry.
func (s *Store) FacetsCurrentETag() string {
	return s.facetsCache.currentETag("f")
}

// SyncDataVersion returns the store's data version after advancing it whenever
// a time-based transition (an expiring triage rule, a host crossing its
// staleness threshold, or a finding aging past 7 days) has elapsed.
func (s *Store) SyncDataVersion(ctx context.Context) uint64 {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()

	nowTime := time.Now().UTC()
	cur := s.gen.Load()
	if s.deadlineGen == cur {
		if s.nextDeadline.IsZero() || nowTime.Before(s.nextDeadline) {
			return cur
		}
		cur = s.gen.Add(1)
	}

	next, err := s.computeNextDeadline(ctx, nowTime)
	if err != nil {
		return cur
	}
	// Only cache the deadline if no concurrent write advanced gen while querying.
	if s.gen.Load() == cur {
		s.deadlineGen = cur
		s.nextDeadline = next
	}
	return s.gen.Load()
}

func (s *Store) computeNextDeadline(ctx context.Context, nowTime time.Time) (time.Time, error) {
	var earliest time.Time
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if !t.After(nowTime) {
			t = nowTime.Add(time.Second)
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}

	// 1. Earliest upcoming triage rule expiration.
	if next, ok, err := s.nextTriageExpiry(ctx); err != nil {
		return time.Time{}, err
	} else if ok {
		consider(next)
	}

	// 2. Earliest upcoming host staleness transition (add 1s so SQLite's > comparison
	// is guaranteed to evaluate to 'stale' by the time the deadline fires).
	rows, err := s.r.QueryContext(ctx, `SELECT last_seen, interval_sec FROM hosts
		WHERE (julianday('now') - julianday(last_seen)) * 86400 <=
		      (CASE WHEN interval_sec > 0 THEN interval_sec * 2.5 ELSE ? END)`, staleAfterSec)
	if err != nil {
		return time.Time{}, err
	}
	for rows.Next() {
		var lastSeen string
		var intervalSec int
		if err := rows.Scan(&lastSeen, &intervalSec); err != nil {
			rows.Close()
			return time.Time{}, err
		}
		t, err := time.Parse(time.RFC3339, lastSeen)
		if err != nil {
			continue
		}
		var thresh time.Duration
		if intervalSec > 0 {
			thresh = time.Duration(float64(intervalSec)*2.5*float64(time.Second)) + time.Second
		} else {
			thresh = time.Duration(staleAfterSec)*time.Second + time.Second
		}
		consider(t.Add(thresh))
	}
	if err := rows.Close(); err != nil {
		return time.Time{}, err
	}

	// 3. Earliest current finding aging past the 7-day freshness window.
	var oldestFresh sql.NullString
	err = s.r.QueryRowContext(ctx, `SELECT MIN(first_seen) FROM findings
		WHERE is_current = 1 AND first_seen >= strftime('%Y-%m-%dT%H:%M:%SZ','now','-7 days')`).Scan(&oldestFresh)
	if err != nil {
		return time.Time{}, err
	}
	if oldestFresh.Valid && oldestFresh.String != "" {
		if t, err := time.Parse(time.RFC3339, oldestFresh.String); err == nil {
			consider(t.Add(7*24*time.Hour + time.Second))
		}
	}

	return earliest, nil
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
