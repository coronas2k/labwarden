package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coronas2k/labwarden/server/internal/store"
)

func runBackup(dataDir string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, "usage: labwarden backup <output-path>")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	src := filepath.Join(dataDir, "labwarden.db")
	if err := store.BackupFile(ctx, src, args[0]); err != nil {
		fmt.Fprintf(stderr, "backup failed: %v\n", err)
		return 1
	}
	info, _ := os.Stat(args[0])
	var size int64
	if info != nil {
		size = info.Size()
	}
	_ = json.NewEncoder(stdout).Encode(map[string]any{
		"ok":         true,
		"source":     src,
		"output":     args[0],
		"size_bytes": size,
	})
	return 0
}

func runDBCheck(dataDir string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: labwarden db-check")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	candidates := []struct {
		path     string
		required bool
	}{
		{filepath.Join(dataDir, "labwarden.db"), true},
		{filepath.Join(dataDir, "queue.db"), false},
	}
	var reports []*store.IntegrityReport
	allOK := true
	for _, c := range candidates {
		if _, err := os.Stat(c.path); errors.Is(err, os.ErrNotExist) && !c.required {
			continue
		}
		rep, err := store.CheckDatabaseFile(ctx, c.path)
		if err != nil {
			fmt.Fprintf(stderr, "db-check %s: %v\n", c.path, err)
			return 1
		}
		if !rep.OK {
			allOK = false
		}
		reports = append(reports, rep)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(reports)
	if !allOK {
		return 1
	}
	return 0
}
