package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// IntegrityReport summarizes a read-only SQLite health and integrity check.
type IntegrityReport struct {
	Path             string   `json:"path"`
	OK               bool     `json:"ok"`
	SchemaVersion    int      `json:"schema_version,omitempty"`
	PageSize         int64    `json:"page_size"`
	PageCount        int64    `json:"page_count"`
	FreelistCount    int64    `json:"freelist_count"`
	SizeBytes        int64    `json:"size_bytes"`
	WALBytes         int64    `json:"wal_bytes"`
	QuickCheck       []string `json:"quick_check"`
	ForeignKeyErrors int      `json:"foreign_key_errors"`
}

func readOnlyOpsDSN(path string, queryOnly bool) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("_busy_timeout", "10000")
	q.Set("mode", "ro")
	if queryOnly {
		q.Set("_query_only", "1")
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: q.Encode()}
	return u.String(), nil
}

// BackupTo creates a compacted, consistent single-file SQLite backup of the
// live store at dstPath via VACUUM INTO without blocking concurrent writers.
func (s *Store) BackupTo(ctx context.Context, dstPath string) error {
	return BackupFile(ctx, s.path, dstPath)
}

// BackupFile creates a compacted, consistent single-file SQLite backup of
// srcPath at dstPath via VACUUM INTO. It opens srcPath read-only (safe against
// a running server in WAL mode), writes to a sibling temporary file, verifies
// integrity with quick_check + foreign_key_check, and atomically renames it.
func BackupFile(ctx context.Context, srcPath, dstPath string) error {
	if dstPath == "" {
		return errors.New("backup destination path is required")
	}
	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return err
	}
	absDst, err := filepath.Abs(dstPath)
	if err != nil {
		return err
	}
	if absDst == absSrc {
		return errors.New("backup destination must differ from source database")
	}
	if _, err := os.Stat(absSrc); err != nil {
		return fmt.Errorf("source database: %w", err)
	}
	if _, err := os.Stat(absDst); err == nil {
		return fmt.Errorf("backup destination already exists: %w", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(absDst), ".labwarden-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("prepare backup destination: %w", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	// SQLite VACUUM INTO requires that the destination path does not yet exist.
	if err := os.Remove(tmpPath); err != nil {
		return err
	}
	defer os.Remove(tmpPath)

	dsn, err := readOnlyOpsDSN(absSrc, false)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	rep, err := CheckDatabaseFile(ctx, tmpPath)
	if err != nil {
		return fmt.Errorf("verify backup: %w", err)
	}
	if !rep.OK {
		return fmt.Errorf("backup integrity check failed: quick_check=%v fk_errors=%d", rep.QuickCheck, rep.ForeignKeyErrors)
	}
	return os.Rename(tmpPath, absDst)
}

// CheckIntegrity runs a read-only SQLite integrity and sizing check on the store.
func (s *Store) CheckIntegrity(ctx context.Context) (*IntegrityReport, error) {
	return CheckDatabaseFile(ctx, s.path)
}

// CheckDatabaseFile opens dbPath read-only (never running migrations) and
// inspects PRAGMA quick_check, PRAGMA foreign_key_check, page stats, and WAL size.
func CheckDatabaseFile(ctx context.Context, dbPath string) (*IntegrityReport, error) {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	rep := &IntegrityReport{
		Path:       abs,
		SizeBytes:  info.Size(),
		QuickCheck: []string{},
	}
	if walInfo, err := os.Stat(abs + "-wal"); err == nil {
		rep.WALBytes = walInfo.Size()
	}

	dsn, err := readOnlyOpsDSN(abs, true)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if err := db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&rep.PageSize); err != nil {
		return nil, err
	}
	if err := db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&rep.PageCount); err != nil {
		return nil, err
	}
	if err := db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&rep.FreelistCount); err != nil {
		return nil, err
	}
	// schema_migrations is present on labwarden.db, absent on queue.db.
	var ver int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&ver); err == nil {
		rep.SchemaVersion = ver
	} else if !strings.Contains(err.Error(), "no such table") {
		return nil, fmt.Errorf("schema_migrations: %w", err)
	}

	qrows, err := db.QueryContext(ctx, `PRAGMA quick_check`)
	if err != nil {
		return nil, err
	}
	for qrows.Next() {
		var msg string
		if err := qrows.Scan(&msg); err != nil {
			qrows.Close()
			return nil, err
		}
		rep.QuickCheck = append(rep.QuickCheck, msg)
	}
	if err := qrows.Err(); err != nil {
		qrows.Close()
		return nil, err
	}
	qrows.Close()

	frows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return nil, err
	}
	for frows.Next() {
		var tbl, parent string
		var rowid, fkid sql.NullInt64
		if err := frows.Scan(&tbl, &rowid, &parent, &fkid); err != nil {
			frows.Close()
			return nil, err
		}
		rep.ForeignKeyErrors++
	}
	if err := frows.Err(); err != nil {
		frows.Close()
		return nil, err
	}
	frows.Close()

	rep.OK = len(rep.QuickCheck) == 1 && rep.QuickCheck[0] == "ok" && rep.ForeignKeyErrors == 0
	return rep, nil
}
