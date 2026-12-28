package jobs

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// setupNewer has a scanned nginx:1.27 with 9.9 on offer. run works through
// the newer images and reports how often the job ran.
func setupNewer(t *testing.T, fc *fakeChecker) (q *Queue, st *store.Store, run func(context.Context) (int, error)) {
	t.Helper()
	ctx := t.Context()
	q, st = setup(t, true, func(c *Config) { c.ImageChecker, c.ScanNewerImages = fc, true })
	f, err := os.Open(os.Getenv("FAKE_REPORT"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := grype.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.IngestReport(ctx, store.IngestMeta{Host: "docker-1", Kind: "docker", Target: "nginx:1.27", RunID: "r"}, rep); err != nil {
		t.Fatal(err)
	}
	runImages(t, st)
	if err := (&imageCheckWorker{q: q}).Work(ctx, &river.Job[ImageCheckArgs]{Args: ImageCheckArgs{Repository: "docker.io/library/nginx"}}); err != nil {
		t.Fatal(err)
	}
	return q, st, func(ctx context.Context) (int, error) {
		for n := 1; n < 10; n++ {
			err := (&imageEffectWorker{q: q}).Work(ctx, &river.Job[ImageEffectArgs]{})
			var snooze *rivertype.JobSnoozeError
			if !errors.As(err, &snooze) || snooze.Duration != 0 {
				return n, err
			}
		}
		return 0, errors.New("the job never finishes")
	}
}

func pulls(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("FAKE_REPORT") + ".pulls")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Fields(string(b))
}

func imageFix(t *testing.T, st *store.Store) *store.PatchFix {
	t.Helper()
	p, err := st.Patch(t.Context(), 0, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.Fixes {
		if p.Fixes[i].Kind == "image" {
			return &p.Fixes[i]
		}
	}
	return nil
}

func TestImageEffect(t *testing.T) {
	fc := &fakeChecker{}
	q, st, run := setupNewer(t, fc)
	ctx := t.Context()
	var pending int
	if err := q.db.QueryRow(`SELECT COUNT(*) FROM river_job WHERE kind = 'image_effect'`).Scan(&pending); err != nil || pending != 1 {
		t.Errorf("jobs queued by the image check = %d, %v; want 1", pending, err)
	}
	if f := imageFix(t, st); f == nil || !f.Unconfirmed {
		t.Fatalf("before the scan: %+v; want an unconfirmed fix", f)
	}

	digest := "sha256:" + strings.Repeat("c", 64)
	if n, err := run(ctx); err != nil || n != 2 {
		t.Fatalf("run = %d, %v; want one image and an empty round", n, err)
	}
	if got := pulls(t); len(got) != 1 || got[0] != "registry:docker.io/library/nginx@sha256:"+strings.Repeat("d", 64) {
		t.Errorf("pulled %v; want the build whose size was checked", got)
	}
	// The fake grype finds the same in every image, so 9.9 fixes nothing.
	if f := imageFix(t, st); f != nil {
		t.Errorf("an update that fixes nothing is listed: %+v", f)
	}
	if n, err := run(ctx); err != nil || n != 1 || len(pulls(t)) != 1 {
		t.Errorf("a finished image was worked on again: %d rounds, %v", n, err)
	}

	// A new DB matches the stored SBOM again, without a lookup or a download.
	sha, _, err := st.ImageCandidateScan(ctx, digest, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveImageCandidateScan(ctx, digest, sha, "0.1", "2026-01-01T00:00:00Z", &grype.Report{}); err != nil {
		t.Fatal(err)
	}
	seen, matched := len(fc.seen()), grypeRuns(t)
	if n, err := run(ctx); err != nil || n != 2 || len(pulls(t)) != 1 || len(fc.seen()) != seen || grypeRuns(t) != matched+1 {
		t.Errorf("after a new DB: %d rounds, %v, pulls %v, matches %d", n, err, pulls(t), grypeRuns(t)-matched)
	}
}

func TestImageEffectFailures(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		fc         *fakeChecker
	}{
		{"lookup", "could not look it up: gone", &fakeChecker{digestErr: errors.New("gone")}},
		{"too large", "its download is larger than 2 GB", &fakeChecker{size: maxNewerImage + 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, st, run := setupNewer(t, tc.fc)
			if n, err := run(t.Context()); err != nil || n != 2 {
				t.Fatalf("run = %d, %v; want one failure and no retry", n, err)
			}
			if f := imageFix(t, st); f == nil || !f.Unconfirmed || f.EffectError != tc.want {
				t.Errorf("fix = %+v; want it listed with the reason %q", f, tc.want)
			}
			if len(pulls(t)) != 0 {
				t.Errorf("pulled %v", pulls(t))
			}
		})
	}
}

// Stopping the server says nothing about an image: it stays due.
func TestImageEffectShutdown(t *testing.T) {
	fc := &fakeChecker{}
	_, st, run := setupNewer(t, fc)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := run(ctx); err == nil {
		t.Error("a cancelled run reported success")
	}
	if f := imageFix(t, st); f == nil || f.EffectError != "" {
		t.Errorf("fix = %+v; want no failure recorded", f)
	}
	if n, err := run(t.Context()); err != nil || n != 2 || len(pulls(t)) != 1 {
		t.Errorf("next start: %d rounds, %v, pulls %v", n, err, pulls(t))
	}
}
