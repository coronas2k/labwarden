package jobs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/riverqueue/river"

	"github.com/coronas2k/labwarden/server/internal/store"
)

const (
	// A newer image is downloaded only for advice, so a huge one is skipped.
	maxNewerImage = 2 << 30 // compressed
	// Syft unpacks the layers next to the download.
	unpackFactor = 4
)

// ImageEffectArgs scans the newer images on offer, so the Patch page can say
// what an update would really fix. One job works through all of them, one image
// per run: that keeps downloads to one at a time, and between two images the
// queue can give the worker to more urgent scans.
type ImageEffectArgs struct{}

func (ImageEffectArgs) Kind() string { return "image_effect" }

// Behind uploads and central scans. Ahead of re-matches, because until a newer
// image is matched against the new DB it cannot be compared with one that is.
func (ImageEffectArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueScan, Priority: 3, MaxAttempts: 3,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: pendingStates}}
}

type imageEffectWorker struct {
	river.WorkerDefaults[ImageEffectArgs]
	q *Queue
}

func (w *imageEffectWorker) Timeout(*river.Job[ImageEffectArgs]) time.Duration {
	return 25 * time.Minute
}

func (w *imageEffectWorker) Work(ctx context.Context, _ *river.Job[ImageEffectArgs]) error {
	if !w.q.ScansNewerImages() {
		return nil
	}
	if !w.q.sc.HasDB() {
		return river.JobSnooze(noDBSnooze)
	}
	st := w.q.st
	if err := st.PruneImageCandidates(ctx); err != nil {
		return err
	}
	status := w.q.sc.Status()
	before := time.Now().Add(-w.q.imageEvery() + imageSweepSlack).UTC().Format(time.RFC3339)
	c, err := st.DueImageCandidate(ctx, before, status.GrypeVersion, status.DBBuilt)
	if err != nil || c == nil {
		return err
	}
	ref := c.Repository + ":" + c.Tag

	fail := func(err error) error {
		if errors.Is(ctx.Err(), context.Canceled) {
			return err // the server is stopping, which says nothing about the image
		}
		w.q.log.Warn("could not scan the newer image", "image", ref, "err", err)
		// A job that ran out of time still records it.
		save, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		msg := err.Error()
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		if err := st.FailImageCandidate(save, c.Repository, c.Tag, msg); err != nil {
			return err
		}
		return river.JobSnooze(0) // the next image
	}

	if c.Stale {
		digest, err := w.q.cfg.ImageChecker.Digest(ctx, c.Repository, c.Tag)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if err := st.SaveImageCandidate(ctx, c.Repository, c.Tag, "", "could not look it up: "+err.Error()); err != nil {
				return err
			}
			return river.JobSnooze(0)
		}
		if err := st.SaveImageCandidate(ctx, c.Repository, c.Tag, digest, ""); err != nil {
			return err
		}
		c.Digest = digest
	}

	sha, current, err := st.ImageCandidateScan(ctx, c.Digest, status.GrypeVersion, status.DBBuilt)
	if err != nil {
		return err
	}
	if current {
		return river.JobSnooze(0)
	}
	if err := w.scan(ctx, c, sha); err != nil {
		return fail(err)
	}
	// Normally current now. If not, the DB was swapped meanwhile; the pause
	// keeps an unexpected mismatch from scanning in circles.
	status = w.q.sc.Status()
	if _, current, err = st.ImageCandidateScan(ctx, c.Digest, status.GrypeVersion, status.DBBuilt); err != nil {
		return err
	}
	if !current {
		return river.JobSnooze(10 * time.Minute)
	}
	w.q.log.Info("scanned a newer image", "image", ref, "digest", c.Digest)
	return river.JobSnooze(0)
}

// scan matches the image's stored SBOM, or downloads the image to make one.
func (w *imageEffectWorker) scan(ctx context.Context, c *store.ImageCandidate, sha string) error {
	q := w.q
	if sha != "" {
		err := q.matchNewer(ctx, c.Digest, sha)
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	build, size, err := q.cfg.ImageChecker.Build(ctx, c.Repository, c.Digest)
	if err != nil {
		return fmt.Errorf("could not read its size: %w", err)
	}
	if size > maxNewerImage {
		return fmt.Errorf("its download is larger than %d GB", maxNewerImage>>30)
	}
	free, err := q.sboms.Free()
	if err != nil {
		return err
	}
	if free < q.cfg.MinFreeBytes+uint64(size)*unpackFactor {
		return errors.New("not enough free disk space on the server")
	}
	if sha, err = q.sc.Catalog(ctx, c.Repository+"@"+build); err != nil {
		return err
	}
	return q.matchNewer(ctx, c.Digest, sha)
}

func (q *Queue) matchNewer(ctx context.Context, digest, sha string) error {
	rep, err := q.sc.Match(ctx, sha)
	if err != nil {
		return err
	}
	return q.st.SaveImageCandidateScan(ctx, digest, sha, rep.Descriptor.Version, rep.DBBuilt(), rep)
}

// ScansNewerImages reports whether newer images are scanned.
func (q *Queue) ScansNewerImages() bool { return q.cfg.ScanNewerImages && q.cfg.ImageChecker != nil }

// enqueueImageEffects starts the scans of newer images, unless they are
// running. A failure only delays them until the next hourly sweep.
func (q *Queue) enqueueImageEffects(ctx context.Context) {
	if !q.ScansNewerImages() {
		return
	}
	if _, err := q.client.Insert(ctx, ImageEffectArgs{}, nil); err != nil {
		q.log.Error("queue scans of newer images", "err", err)
	}
}
