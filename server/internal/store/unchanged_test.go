package store

import (
	"context"
	"strings"
	"testing"

	"github.com/coronas2k/labwarden/server/internal/grype"
)

// unchangedSetup stores a full match of the alpine fixture, so its next upload
// is unchanged.
func unchangedSetup(t *testing.T) (*Store, *grype.Report, IngestMeta, *IngestResult) {
	t.Helper()
	s, rep := openTest(t), fixture(t, "alpine312.json")
	m := IngestMeta{Host: "vm", Kind: "docker", Target: "alpine:3.12", Source: "server", RunID: "r1", AgentVersion: "1",
		SBOMSHA: strings.Repeat("a", 64), SBOMSize: 10}
	first, err := s.IngestReport(t.Context(), m, rep)
	if err != nil {
		t.Fatal(err)
	}
	if first.Findings == 0 {
		t.Fatal("the fixture has no findings")
	}
	return s, rep, m, first
}

func TestRecordUnchanged(t *testing.T) {
	s, rep, m, first := unchangedSetup(t)
	ctx := t.Context()
	// An old first_seen and last_scanned show what is kept and what moves.
	const old = "2026-01-02T03:04:05Z"
	for _, q := range []string{`UPDATE findings SET first_seen = ?`, `UPDATE targets SET last_scanned = ?`} {
		if _, err := s.w.ExecContext(ctx, q, old); err != nil {
			t.Fatal(err)
		}
	}
	alerts, err := routed(t, s, 1000)
	if err != nil {
		t.Fatal(err)
	}
	version := s.DataVersion()

	m.RunID, m.AgentVersion = "r2", "2"
	res, err := s.RecordUnchanged(ctx, m, rep.Descriptor.Version, rep.DBBuilt())
	if err != nil || res == nil {
		t.Fatalf("RecordUnchanged = %v, %v; want a result", res, err)
	}
	if res.TargetID != first.TargetID || res.ScanID == first.ScanID || res.Findings != first.Findings || res.New != 0 || res.Fixed != 0 {
		t.Errorf("result = %+v, first = %+v", res, first)
	}
	if s.DataVersion() != version {
		t.Error("the caches were invalidated though no finding changed")
	}

	var current, kept, previous int
	if err := s.r.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM findings WHERE scan_id = ?1 AND is_current = 1),
		(SELECT COUNT(*) FROM findings WHERE scan_id = ?1 AND first_seen = ?3),
		(SELECT COUNT(*) FROM findings WHERE scan_id = ?2 AND is_current = 0)`, res.ScanID, first.ScanID, old).
		Scan(&current, &kept, &previous); err != nil {
		t.Fatal(err)
	}
	if n := first.Findings; current != n || kept != n || previous != n {
		t.Errorf("current %d, first_seen kept %d, previous %d; want %d each", current, kept, previous, n)
	}
	var images int // the new scan is of the same image
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans WHERE image_id = ? AND image_id <> ''`, rep.ImageID()).Scan(&images); err != nil || images != 2 {
		t.Errorf("%d scans know their image (%v), want 2", images, err)
	}
	d, err := s.ScanDiff(ctx, res.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if d.PreviousScanID != first.ScanID || len(d.Added) != 0 || len(d.Resolved) != 0 {
		t.Errorf("diff = previous %d, %d added, %d resolved", d.PreviousScanID, len(d.Added), len(d.Resolved))
	}
	scans, err := s.ListScans(ctx, ScanFilter{}, Page{})
	if err != nil || scans.Total != 2 {
		t.Fatalf("scans = %+v, %v; want 2", scans, err)
	}
	if after, err := routed(t, s, 1000); err != nil || len(after) != len(alerts) {
		t.Errorf("pending alerts went from %d to %d, %v", len(alerts), len(after), err)
	}
	var scanned string
	if err := s.r.QueryRowContext(ctx, `SELECT last_scanned FROM targets WHERE id = ?`, res.TargetID).Scan(&scanned); err != nil || scanned == old {
		t.Errorf("last_scanned = %q, %v; want it moved", scanned, err)
	}
	// A re-match reports the host with the stored meta, so it must be the newest.
	if _, stored, err := s.TargetSBOM(ctx, res.TargetID); err != nil || stored.AgentVersion != "2" || stored.RunID != "r2" {
		t.Errorf("stored meta = %+v, %v", stored, err)
	}

	// Only the latest two scans keep findings, and a full match still compares.
	if _, err := s.RecordUnchanged(ctx, m, rep.Descriptor.Version, rep.DBBuilt()); err != nil {
		t.Fatal(err)
	}
	var total int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&total); err != nil || total != 2*first.Findings {
		t.Errorf("%d findings stored, %v; want %d", total, err, 2*first.Findings)
	}
	rep.Matches = rep.Matches[:0]
	if last, err := s.IngestReport(ctx, m, rep); err != nil || last.New != 0 || last.Fixed != first.Findings {
		t.Errorf("next match = %+v, %v; want %d fixed", last, err, first.Findings)
	}
}

func TestRecordUnchangedNeedsAMatch(t *testing.T) {
	for name, change := range map[string]func(ctx context.Context, s *Store, m *IngestMeta, version, built *string) error{
		"new SBOM": func(_ context.Context, _ *Store, m *IngestMeta, _, _ *string) error {
			m.SBOMSHA = strings.Repeat("b", 64)
			return nil
		},
		"no SBOM": func(_ context.Context, _ *Store, m *IngestMeta, _, _ *string) error { m.SBOMSHA = ""; return nil },
		"other target": func(_ context.Context, _ *Store, m *IngestMeta, _, _ *string) error {
			m.Target = "alpine:3.13"
			return nil
		},
		"other host":    func(_ context.Context, _ *Store, m *IngestMeta, _, _ *string) error { m.Host = "vm2"; return nil },
		"re-match":      func(_ context.Context, _ *Store, m *IngestMeta, _, _ *string) error { m.Rematch = true; return nil },
		"new Grype":     func(_ context.Context, _ *Store, _ *IngestMeta, v, _ *string) error { *v = "9.9.9"; return nil },
		"unknown Grype": func(_ context.Context, _ *Store, _ *IngestMeta, v, _ *string) error { *v = ""; return nil },
		"new DB": func(_ context.Context, _ *Store, _ *IngestMeta, _, b *string) error {
			*b = "2026-11-08T06:18:48Z"
			return nil
		},
		"unknown DB": func(_ context.Context, _ *Store, _ *IngestMeta, _, b *string) error { *b = ""; return nil },
		"no stored DB date": func(ctx context.Context, s *Store, _ *IngestMeta, _, _ *string) error {
			_, err := s.w.ExecContext(ctx, `UPDATE scans SET db_built = ''`)
			return err
		},
		"retired target": func(ctx context.Context, s *Store, m *IngestMeta, _, _ *string) error {
			_, err := s.CompleteRun(ctx, *m, "ok", []string{})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, rep, m, _ := unchangedSetup(t)
			version, built := rep.Descriptor.Version, rep.DBBuilt()
			if err := change(t.Context(), s, &m, &version, &built); err != nil {
				t.Fatal(err)
			}
			if res, err := s.RecordUnchanged(t.Context(), m, version, built); err != nil || res != nil {
				t.Fatalf("RecordUnchanged = %+v, %v; want nil", res, err)
			}
			if scans, err := s.ListScans(t.Context(), ScanFilter{}, Page{}); err != nil || scans.Total != 1 {
				t.Errorf("scans = %+v, %v; want only the first", scans, err)
			}
		})
	}
}
