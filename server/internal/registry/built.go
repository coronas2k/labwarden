package registry

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const (
	// Tags of one release are built hours apart in any order, so only a
	// build more than this much older counts as older.
	buildSlack = 24 * time.Hour
	// Image configs are a few KB. Image names come from agents, so a huge
	// one is not read.
	maxConfigSize = 4 << 20
)

var errNoBuildDate = errors.New("it has no usable build date")

// settle replaces the newer tags that rest on a suffix number alone by what
// the build dates say. A higher version needs no date: 17.2 is a newer
// version than 16.6 even when 16.6 was rebuilt after it. An error means that
// the registry limits requests (r says what is known) or that ctx ended.
func (c *Checker) settle(ctx context.Context, repo name.Repository, tag string, list []string, r *Result) error {
	same := sameVersion(tag, list)
	if len(same) == 0 {
		return nil
	}
	top := r.NewestInMajor
	if !slices.Contains(same, top) {
		return nil // a higher version in this major is the pick
	}
	pick, err := c.newestBuild(ctx, repo, tag, same)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var limited error
	o, msg := OK, ""
	if err != nil {
		if o, msg = classify(err); o == RateLimited {
			limited = err
		}
	}
	r.NewestInMajor = pick
	if r.Newest != top {
		return limited // a higher major version is available either way
	}
	r.Newest = pick
	if err != nil {
		// Not the error itself: it can hold a signed download address.
		why := "its build date could not be read"
		if errors.Is(err, errNoBuildDate) {
			why = errNoBuildDate.Error()
		} else if o == RateLimited {
			why = msg
		}
		r.Unconfirmed, r.Listed = true, false
		r.Error = fmt.Sprintf("could not confirm that %s is newer: %s", top, why)
	}
	return limited
}

// newestBuild picks the highest of tags (same version, lowest number first)
// that was not built before current, or "". A counter that started again
// leaves the newer builds in front and the older ones behind them, so a
// binary search finds the border without reading every date. It assumes that
// the new count skips no number that an old build of this version still holds.
func (c *Checker) newestBuild(ctx context.Context, repo name.Repository, current string, tags []string) (string, error) {
	running, err := c.built(ctx, repo.Tag(current))
	if err != nil {
		return "", err
	}
	older := func(tag string) bool {
		if err != nil {
			return true
		}
		var t time.Time
		t, err = c.built(ctx, repo.Tag(tag))
		return err == nil && t.Before(running.Add(-buildSlack))
	}
	last := len(tags) - 1
	if !older(tags[last]) && err == nil {
		return tags[last], nil // the usual case: the counter never restarted
	}
	n := sort.Search(last, func(i int) bool { return older(tags[i]) })
	if err != nil || n == 0 {
		return "", err
	}
	return tags[n-1], nil
}

// built reads when the image behind tag was built. For a multi-platform
// image it reads linux/amd64, or else the first real platform.
func (c *Checker) built(ctx context.Context, tag name.Tag) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	desc, err := remote.Get(tag, append(slices.Clone(c.opts), remote.WithContext(ctx))...)
	if err != nil {
		return time.Time{}, err
	}
	var img v1.Image
	if desc.MediaType.IsIndex() {
		idx, err := desc.ImageIndex()
		if err != nil {
			return time.Time{}, err
		}
		m, err := idx.IndexManifest()
		if err != nil {
			return time.Time{}, err
		}
		d, ok := platformImage(m.Manifests)
		if !ok {
			return time.Time{}, errNoBuildDate
		}
		if img, err = idx.Image(d); err != nil {
			return time.Time{}, err
		}
	} else if img, err = desc.Image(); err != nil {
		return time.Time{}, err
	}
	m, err := img.Manifest()
	if err != nil {
		return time.Time{}, err
	}
	if m.Config.Size > maxConfigSize {
		return time.Time{}, errNoBuildDate
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return time.Time{}, err
	}
	// Reproducible builds write a fixed date such as 1970 or 1980.
	if cfg.Created.Year() < 2000 {
		return time.Time{}, errNoBuildDate
	}
	return cfg.Created.Time, nil
}

func platformImage(ms []v1.Descriptor) (v1.Hash, bool) {
	var first *v1.Descriptor
	for i, d := range ms {
		if !d.MediaType.IsImage() || (d.Platform != nil && d.Platform.OS == "unknown") {
			continue // attestations are listed as unknown/unknown
		}
		if d.Platform != nil && d.Platform.OS == "linux" && d.Platform.Architecture == "amd64" {
			return d.Digest, true
		}
		if first == nil {
			first = &ms[i]
		}
	}
	if first == nil {
		return v1.Hash{}, false
	}
	return first.Digest, true
}
