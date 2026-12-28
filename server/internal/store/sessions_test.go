package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

var pw = Session{Method: AuthPassword}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	const fp, idle = "fp-1", 24 * time.Hour
	valid := func(id, fp string) bool {
		t.Helper()
		who, err := s.ValidSession(ctx, id, map[string]string{AuthPassword: fp}, idle)
		if err != nil {
			t.Fatal(err)
		}
		return who != nil
	}
	set := func(id, col string, at time.Time) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, `UPDATE sessions SET `+col+` = ? WHERE id_hash = ?`, stamp(at), hashToken(id)); err != nil {
			t.Fatal(err)
		}
	}

	a, err := s.CreateSession(ctx, "192.0.2.1", "test", pw, fp, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.CreateSession(ctx, "192.0.2.1", "test", pw, fp, 7*24*time.Hour)
	if a == b || len(a) < 40 {
		t.Fatalf("session IDs %q and %q are not unique random values", a, b)
	}
	var stored int
	_ = s.r.QueryRowContext(ctx, `SELECT count(*) FROM sessions WHERE id_hash = ?`, a).Scan(&stored)
	if stored != 0 {
		t.Fatal("the session ID is stored in plain text")
	}
	if !valid(a, fp) || valid("", fp) || valid("nope", fp) {
		t.Fatal("session lookup is wrong")
	}
	if valid(a, "fp-2") {
		t.Fatal("a session outlived a password change")
	}

	// Use is recorded at most once a minute.
	set(a, "last_seen", time.Now().Add(-2*time.Hour))
	if !valid(a, fp) {
		t.Fatal("a session used 2 hours ago is idle")
	}
	var last string
	_ = s.r.QueryRowContext(ctx, `SELECT last_seen FROM sessions WHERE id_hash = ?`, hashToken(a)).Scan(&last)
	if seen, _ := time.Parse(time.RFC3339, last); time.Since(seen) > time.Minute {
		t.Fatalf("last_seen not updated: %s", last)
	}

	set(a, "last_seen", time.Now().Add(-idle-time.Minute))
	if valid(a, fp) {
		t.Fatal("an idle session is still valid")
	}
	set(b, "expires_at", time.Now().Add(-time.Second))
	if valid(b, fp) {
		t.Fatal("an expired session is still valid")
	}
	c, _ := s.CreateSession(ctx, "192.0.2.1", "test", pw, fp, 7*24*time.Hour)
	if err := s.PruneSessions(ctx, idle); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = s.r.QueryRowContext(ctx, `SELECT count(*) FROM sessions`).Scan(&left)
	if left != 1 || !valid(c, fp) {
		t.Fatalf("after pruning %d sessions are left, want only the live one", left)
	}

	if err := s.DeleteSession(ctx, c); err != nil || valid(c, fp) {
		t.Fatalf("deleted session still valid (err %v)", err)
	}
	d, _ := s.CreateSession(ctx, "", "", pw, fp, time.Hour)
	e, _ := s.CreateSession(ctx, "", "", pw, fp, time.Hour)
	if n, err := s.DeleteAllSessions(ctx); err != nil || n != 2 {
		t.Fatalf("DeleteAllSessions = %d, %v; want 2", n, err)
	}
	if valid(d, fp) || valid(e, fp) {
		t.Fatal("sessions survived DeleteAllSessions")
	}
}

func TestValidSessionSucceedsWhenWriterBusy(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	const fp, idle = "fp-busy", 24 * time.Hour

	id, err := s.CreateSession(ctx, "192.0.2.1", "test", pw, fp, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Age last_seen past the 1-minute throttle so ValidSession attempts a write.
	if _, err := s.w.ExecContext(ctx, `UPDATE sessions SET last_seen = ? WHERE id_hash = ?`,
		stamp(time.Now().Add(-2*time.Hour)), hashToken(id)); err != nil {
		t.Fatal(err)
	}

	// Hold the sole writer connection open so any write blocks deterministically.
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	shortCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	who, err := s.ValidSession(shortCtx, id, map[string]string{AuthPassword: fp}, idle)
	if err != nil || who == nil {
		t.Fatalf("ValidSession under busy writer = (%v, %v), want a session", who, err)
	}
}

// Each way to sign in has its own fingerprint: one can never stand in for the
// other, and a way that is off has none.
func TestSessionMethods(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	sso, err := s.CreateSession(ctx, "", "", Session{Method: AuthOIDC, Issuer: "https://id", Subject: "u1", Display: "sam"}, "sso-fp", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pass, _ := s.CreateSession(ctx, "", "", pw, "pw-fp", time.Hour)
	blank, _ := s.CreateSession(ctx, "", "", pw, "", time.Hour)
	for _, c := range []struct {
		name string
		fps  map[string]string
		sso  bool
		pass bool
	}{
		{"both on", map[string]string{AuthPassword: "pw-fp", AuthOIDC: "sso-fp"}, true, true},
		{"new password", map[string]string{AuthPassword: "new", AuthOIDC: "sso-fp"}, true, false},
		{"new allowlist", map[string]string{AuthPassword: "pw-fp", AuthOIDC: "new"}, false, true},
		{"provider only", map[string]string{AuthOIDC: "sso-fp"}, true, false},
		{"password only", map[string]string{AuthPassword: "pw-fp"}, false, true},
		{"swapped", map[string]string{AuthPassword: "sso-fp", AuthOIDC: "pw-fp"}, false, false},
		{"empty", map[string]string{AuthPassword: "", AuthOIDC: ""}, false, false},
		{"none", nil, false, false},
	} {
		for id, want := range map[string]bool{sso: c.sso, pass: c.pass, blank: false} {
			who, err := s.ValidSession(ctx, id, c.fps, time.Hour)
			if err != nil || (who != nil) != want {
				t.Errorf("%s: session %+v (err %v), want valid=%v", c.name, who, err, want)
			}
			if id == sso && who != nil && (who.Method != AuthOIDC || who.Issuer != "https://id" || who.Display != "sam") {
				t.Errorf("session = %+v", who)
			}
		}
	}
	var hash string
	if err := s.r.QueryRowContext(ctx, `SELECT subject_hash FROM sessions WHERE auth_method = 'oidc'`).Scan(&hash); err != nil || hash == "" || hash == "u1" {
		t.Errorf("subject_hash = %q, err %v", hash, err)
	}
	// What is no longer valid is gone for good, also when the setting returns.
	both := map[string]string{AuthPassword: "pw-fp", AuthOIDC: "sso-fp"}
	alive := func(id string) bool {
		who, err := s.ValidSession(ctx, id, both, time.Hour)
		return err == nil && who != nil
	}
	if err := s.DeleteStaleSessions(ctx, both); err != nil || !alive(sso) || !alive(pass) {
		t.Fatalf("a valid session was deleted (err %v)", err)
	}
	if err := s.DeleteStaleSessions(ctx, map[string]string{AuthOIDC: "sso-fp"}); err != nil || !alive(sso) || alive(pass) {
		t.Fatalf("password sign-in off: want only the sso session (err %v)", err)
	}
	if err := s.DeleteStaleSessions(ctx, map[string]string{AuthPassword: "pw-fp", AuthOIDC: "new"}); err != nil || alive(sso) {
		t.Fatalf("a changed allowlist kept the session (err %v)", err)
	}
	var left int
	_ = s.r.QueryRowContext(ctx, `SELECT count(*) FROM sessions`).Scan(&left)
	if left != 0 {
		t.Errorf("%d sessions left, want none", left)
	}
}

func TestOIDCStates(t *testing.T) {
	ctx := t.Context()
	s := openTest(t)
	take := func(state string) bool {
		t.Helper()
		nonce, verifier, ok, err := s.TakeOIDCState(ctx, state)
		if err != nil || ok && (nonce != "n" || verifier != "v") {
			t.Fatalf("take %s = %q %q %v", state, nonce, verifier, err)
		}
		return ok
	}
	for state, ttl := range map[string]time.Duration{"a": time.Minute, "old": -time.Second} {
		if err := s.CreateOIDCState(ctx, state, "n", "v", ttl); err != nil {
			t.Fatal(err)
		}
	}
	if take("nope") || take("old") || !take("a") || take("a") {
		t.Fatal("a state must work once, while it is fresh")
	}
	// The table stays bounded, and the newest logins survive.
	if _, err := s.w.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
		INSERT INTO oidc_states(state_hash, nonce, verifier, expires_at) SELECT 'x'||i, '', '', '9999-01-01T00:00:00Z' FROM n`, maxOIDCStates+50); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"b", "c"} {
		if err := s.CreateOIDCState(ctx, state, "n", "v", time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	_ = s.r.QueryRowContext(ctx, `SELECT count(*) FROM oidc_states`).Scan(&n)
	if n > maxOIDCStates || !take("b") || !take("c") {
		t.Fatalf("%d states kept, want at most %d with the newest", n, maxOIDCStates)
	}
}

// An upgrade keeps the admin signed in.
func TestMigrationV28KeepsSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v27.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)`)
	for i := range 27 {
		exec(migrations[i])
		exec(`INSERT INTO schema_migrations(version) VALUES (?)`, i+1)
	}
	now := time.Now()
	exec(`INSERT INTO sessions(id_hash, created_at, expires_at, last_seen, ip, user_agent, pw_fp) VALUES (?,?,?,?,'','','pw-fp')`,
		hashToken("old"), stamp(now), stamp(now.Add(time.Hour)), stamp(now))
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fps := map[string]string{AuthPassword: "pw-fp", AuthOIDC: "sso-fp"}
	if err := s.DeleteStaleSessions(t.Context(), fps); err != nil {
		t.Fatal(err)
	}
	if who, err := s.ValidSession(t.Context(), "old", fps, time.Hour); err != nil || who == nil || who.Method != AuthPassword {
		t.Fatalf("session after the upgrade = %+v, %v", who, err)
	}
}
