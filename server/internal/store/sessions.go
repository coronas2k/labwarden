package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"
)

// ---- admin sessions ----

// How a session was opened.
const (
	AuthPassword = "password"
	AuthOIDC     = "oidc"
)

// Session is who opened a session, and how. Issuer, Subject and Display are
// only set for AuthOIDC; Subject is stored hashed and never read back.
type Session struct {
	Method  string
	Issuer  string
	Subject string
	Display string
}

// CreateSession opens a session that ends at maxAge at the latest and returns
// the session ID for the cookie. fp fingerprints what let it in (the admin
// password, or the identity provider's settings), so changing that ends every
// session opened with the old one.
func (s *Store) CreateSession(ctx context.Context, ip, userAgent string, who Session, fp string, maxAge time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	if len(userAgent) > 200 {
		userAgent = userAgent[:200]
	}
	subject := ""
	if who.Subject != "" {
		subject = hashToken(who.Issuer + "\x00" + who.Subject)
	}
	t := time.Now().UTC()
	_, err := s.w.ExecContext(ctx, `INSERT INTO sessions(id_hash, created_at, expires_at, last_seen, ip, user_agent, pw_fp, auth_method, issuer, subject_hash, display)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`, hashToken(id), stamp(t), stamp(t.Add(maxAge)), stamp(t), ip, userAgent, fp, who.Method, who.Issuer, subject, who.Display)
	return id, err
}

// ValidSession returns the live session id that has been used within idle, or
// nil. fps holds the current fingerprint of each way to sign in that is on: a
// session of any other way is not valid. It records use at most once a minute.
func (s *Store) ValidSession(ctx context.Context, id string, fps map[string]string, idle time.Duration) (*Session, error) {
	if id == "" {
		return nil, nil
	}
	h := hashToken(id)
	var expires, lastSeen, fp string
	var who Session
	err := s.r.QueryRowContext(ctx, `SELECT expires_at, last_seen, pw_fp, auth_method, issuer, display FROM sessions WHERE id_hash = ?`, h).
		Scan(&expires, &lastSeen, &fp, &who.Method, &who.Issuer, &who.Display)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	exp, err1 := time.Parse(time.RFC3339, expires)
	last, err2 := time.Parse(time.RFC3339, lastSeen)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	t := time.Now().UTC()
	want := fps[who.Method]
	if !t.Before(exp) || t.Sub(last) >= idle || want == "" || subtle.ConstantTimeCompare([]byte(fp), []byte(want)) != 1 {
		return nil, nil
	}
	if t.Sub(last) >= time.Minute {
		uctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		_, _ = s.w.ExecContext(uctx, `UPDATE sessions SET last_seen = ? WHERE id_hash = ? AND last_seen <= ?`,
			stamp(t), h, stamp(t.Add(-time.Minute)))
		cancel()
	}
	return &who, nil
}

// DeleteSession ends one session; an unknown id is not an error.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, hashToken(id))
	return err
}

// DeleteAllSessions ends every session and returns how many there were.
func (s *Store) DeleteAllSessions(ctx context.Context) (int64, error) {
	res, err := s.w.ExecContext(ctx, `DELETE FROM sessions`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteStaleSessions deletes every session ValidSession refuses because of
// fps, so that it does not come back when a setting is changed back.
func (s *Store) DeleteStaleSessions(ctx context.Context, fps map[string]string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE pw_fp = '' OR pw_fp <> CASE auth_method WHEN ? THEN ? WHEN ? THEN ? ELSE '' END`,
		AuthPassword, fps[AuthPassword], AuthOIDC, fps[AuthOIDC])
	return err
}

// PruneSessions deletes sessions that have expired or been idle too long.
func (s *Store) PruneSessions(ctx context.Context, idle time.Duration) error {
	t := time.Now().UTC()
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ? OR last_seen <= ?`, stamp(t), stamp(t.Add(-idle)))
	return err
}

// maxOIDCStates bounds the logins under way: anyone can start one, so the
// oldest make room.
const maxOIDCStates = 10000

// CreateOIDCState records a login sent to the identity provider.
func (s *Store) CreateOIDCState(ctx context.Context, state, nonce, verifier string, ttl time.Duration) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_states WHERE expires_at <= ?
		OR id <= (SELECT max(id) FROM oidc_states) - ?`, stamp(t), maxOIDCStates-1); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_states(state_hash, nonce, verifier, expires_at) VALUES (?,?,?,?)`,
		hashToken(state), nonce, verifier, stamp(t.Add(ttl))); err != nil {
		return err
	}
	return tx.Commit()
}

// TakeOIDCState returns what CreateOIDCState recorded, once. ok is false for a
// state that is unknown, used or expired.
func (s *Store) TakeOIDCState(ctx context.Context, state string) (nonce, verifier string, ok bool, err error) {
	var expires string
	err = s.w.QueryRowContext(ctx, `DELETE FROM oidc_states WHERE state_hash = ? RETURNING nonce, verifier, expires_at`, hashToken(state)).
		Scan(&nonce, &verifier, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	exp, err := time.Parse(time.RFC3339, expires)
	if err != nil || !time.Now().Before(exp) {
		return "", "", false, err
	}
	return nonce, verifier, true, nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
