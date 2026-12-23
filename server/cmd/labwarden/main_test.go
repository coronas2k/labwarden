package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/store"
)

func TestEnv(t *testing.T) {
	t.Setenv("LABWARDEN_TEST_ENV", "")
	if got := env("LABWARDEN_TEST_ENV", "fallback"); got != "fallback" {
		t.Fatalf("empty env = %q, want fallback", got)
	}
	t.Setenv("LABWARDEN_TEST_ENV", "custom")
	if got := env("LABWARDEN_TEST_ENV", "fallback"); got != "custom" {
		t.Fatalf("set env = %q, want custom", got)
	}
}

func TestImageChecksConfig(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	for _, bad := range []string{"30m", "not-a-duration"} {
		t.Setenv("LABWARDEN_IMAGE_CHECK_INTERVAL", bad)
		if _, _, err := imageChecks(log); err == nil {
			t.Errorf("interval %q accepted", bad)
		}
	}

	t.Setenv("LABWARDEN_IMAGE_CHECK_INTERVAL", "6h")
	t.Setenv("LABWARDEN_IMAGE_CHECK", "false")
	c, every, err := imageChecks(log)
	if err != nil || c != nil || every != 6*time.Hour {
		t.Fatalf("disabled: c=%v every=%v err=%v", c, every, err)
	}

	t.Setenv("LABWARDEN_IMAGE_CHECK", "true")
	t.Setenv("LABWARDEN_IMAGE_REGISTRIES", "quay.io, , registry.example.com ")
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	c, every, err = imageChecks(log)
	if err != nil || c == nil || every != 6*time.Hour {
		t.Fatalf("enabled: c=%v every=%v err=%v", c, every, err)
	}
	regs := c.Registries()
	for _, want := range []string{"docker.io", "ghcr.io", "quay.io", "registry.example.com"} {
		if !slices.Contains(regs, want) {
			t.Errorf("Registries() = %v, missing %s", regs, want)
		}
	}

	badCfg := t.TempDir()
	if err := os.WriteFile(filepath.Join(badCfg, "config.json"), []byte(`{bad`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", badCfg)
	if _, _, err := imageChecks(log); err == nil {
		t.Error("corrupt DOCKER_CONFIG accepted")
	}
}

func TestSessionKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.key")
	k1, err := sessionKey(path)
	if err != nil || len(k1) != 32 {
		t.Fatalf("first sessionKey: len=%d err=%v", len(k1), err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, err=%v; want 0600", info.Mode().Perm(), err)
	}
	k2, err := sessionKey(path)
	if err != nil || !bytes.Equal(k1, k2) {
		t.Fatalf("reloaded key mismatch: err=%v", err)
	}
	// Short/corrupt key file is replaced with a fresh 32-byte key.
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	k3, err := sessionKey(path)
	if err != nil || len(k3) != 32 || bytes.Equal(k3, []byte("short")) {
		t.Fatalf("regenerated key: len=%d err=%v", len(k3), err)
	}
}

func TestHousekeepingRunsAndStopsOnCancel(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "labwarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	for i := 1; i <= 5; i++ {
		if err := st.AddEvent(t.Context(), store.Event{Level: "info", Source: "system", Message: fmt.Sprintf("e-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("LABWARDEN_EVENT_RETENTION", "2")

	logs := &lockedBuf{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		housekeeping(ctx, st, log, true)
		close(done)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for {
		evs, err := st.ListEvents(t.Context(), store.EventFilter{}, store.Page{Size: 10})
		if err == nil && evs.Total == 2 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("housekeeping did not prune events in time: %+v, %v", evs, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("housekeeping did not exit after context cancellation")
	}
	if logs.count("LABWARDEN_AUTH_DISABLED=true") == 0 {
		t.Errorf("expected auth-disabled warning in logs")
	}
	if strings.Contains(logs.b.String(), "level=ERROR") {
		t.Errorf("unexpected error in housekeeping logs: %s", logs.b.String())
	}
}

func TestStartHousekeepingStopsBeforeStoreClose(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "labwarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuf{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	stop := startHousekeeping(t.Context(), st, log, false)
	stop()
	if err := st.Close(); err != nil {
		t.Fatalf("Close after stop: %v", err)
	}
	if strings.Contains(logs.b.String(), "level=ERROR") {
		t.Errorf("housekeeping raced st.Close: %s", logs.b.String())
	}
}

func TestBackupAndDBCheckCommands(t *testing.T) {
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "labwarden.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var out, errBuf bytes.Buffer
	if code := runBackup(dataDir, nil, &out, &errBuf); code != 1 {
		t.Fatalf("runBackup(no args) = %d, want 1", code)
	}
	if code := runBackup(dataDir, []string{"--help"}, &out, &errBuf); code != 1 {
		t.Fatalf("runBackup(--help) = %d, want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	bakPath := filepath.Join(t.TempDir(), "snap.db")
	if code := runBackup(dataDir, []string{bakPath}, &out, &errBuf); code != 0 {
		t.Fatalf("runBackup = %d (stderr=%s), want 0", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("runBackup stdout = %q", out.String())
	}
	if code := runBackup(dataDir, []string{bakPath}, &out, &errBuf); code != 1 {
		t.Fatalf("runBackup(existing) = %d, want 1", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := runDBCheck(dataDir, []string{"extra"}, &out, &errBuf); code != 1 {
		t.Fatalf("runDBCheck(extra) = %d, want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := runDBCheck(dataDir, nil, &out, &errBuf); code != 0 {
		t.Fatalf("runDBCheck = %d (stderr=%s), want 0", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("runDBCheck stdout = %q", out.String())
	}
	if code := runDBCheck(t.TempDir(), nil, &out, &errBuf); code != 1 {
		t.Fatalf("runDBCheck(missing) = %d, want 1", code)
	}
}

func TestHousekeepingEventRetentionValues(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		want     int
		wantWarn bool
	}{
		{"50k", 5, true},
		{"-1", 5, true},
		{"0", 0, false},
		{"2", 2, false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			st, err := store.Open(filepath.Join(t.TempDir(), "labwarden.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			for i := range 5 {
				if err := st.AddEvent(t.Context(), store.Event{Level: "info", Source: "system", Message: fmt.Sprintf("e-%d", i)}); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("LABWARDEN_EVENT_RETENTION", tc.raw)
			logs := &lockedBuf{}
			keep := eventRetention(slog.New(slog.NewTextHandler(logs, nil)))
			if err := st.PruneEvents(t.Context(), keep); err != nil {
				t.Fatal(err)
			}
			evs, err := st.ListEvents(t.Context(), store.EventFilter{}, store.Page{Size: 10})
			if err != nil || evs.Total != tc.want {
				t.Fatalf("events left = %+v (err %v), want %d", evs, err, tc.want)
			}
			if warned := logs.count("invalid LABWARDEN_EVENT_RETENTION") > 0; warned != tc.wantWarn {
				t.Errorf("warned = %v, want %v", warned, tc.wantWarn)
			}
		})
	}
}

func TestEnvInt(t *testing.T) {
	for _, tc := range []struct {
		key      string
		raw      string
		def      int
		minVal   int
		maxVal   int
		want     int
		wantWarn bool
	}{
		{"LABWARDEN_QUEUE_MAX", "", 1000, 1, 0, 1000, false},
		{"LABWARDEN_QUEUE_MAX", "1k", 1000, 1, 0, 1000, true},
		{"LABWARDEN_QUEUE_MAX", "1,000", 1000, 1, 0, 1000, true},
		{"LABWARDEN_QUEUE_MAX", "1000 ", 1000, 1, 0, 1000, true},
		{"LABWARDEN_QUEUE_MAX", "0", 1000, 1, 0, 1000, true},
		{"LABWARDEN_QUEUE_MAX", "-5", 1000, 1, 0, 1000, true},
		{"LABWARDEN_QUEUE_MAX", "250", 1000, 1, 0, 250, false},
		{"LABWARDEN_SCAN_WORKERS", "bad", 2, 1, 0, 2, true},
		{"LABWARDEN_SCAN_WORKERS", "0", 2, 1, 0, 2, true},
		{"LABWARDEN_SCAN_WORKERS", "4", 2, 1, 0, 4, false},
		{"LABWARDEN_MAX_REPORT_MB", "256mb", 256, 1, 1 << 20, 256, true},
		{"LABWARDEN_MAX_REPORT_MB", "0", 256, 1, 1 << 20, 256, true},
		{"LABWARDEN_MAX_REPORT_MB", "3000000000000", 256, 1, 1 << 20, 256, true},
		{"LABWARDEN_MAX_REPORT_MB", "512", 256, 1, 1 << 20, 512, false},
	} {
		t.Run(tc.key+"="+tc.raw, func(t *testing.T) {
			t.Setenv(tc.key, tc.raw)
			logs := &lockedBuf{}
			got := envInt(tc.key, tc.def, tc.minVal, tc.maxVal, slog.New(slog.NewTextHandler(logs, nil)))
			if got != tc.want {
				t.Fatalf("envInt(%s=%q) = %d, want %d", tc.key, tc.raw, got, tc.want)
			}
			if warned := logs.count("invalid "+tc.key) > 0; warned != tc.wantWarn {
				t.Errorf("warned = %v, want %v (logs=%q)", warned, tc.wantWarn, logs.b.String())
			}
		})
	}
}
