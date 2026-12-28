package registry

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Digest asks what repository:tag points at now, with a HEAD request. Like
// Check it only talks to allowed registries, and its errors are short and hold
// no credentials.
func (c *Checker) Digest(ctx context.Context, repository, tag string) (string, error) {
	repo, err := c.repository(repository)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	desc, err := remote.Head(repo.Tag(tag), append(slices.Clone(c.opts), remote.WithContext(ctx))...)
	if err != nil {
		return "", short(err)
	}
	return desc.Digest.String(), nil
}

// Size is the download size of the image at digest: its compressed layers. Of
// a multi-platform image it measures one build, linux/amd64 if there is one.
// Docker Hub counts this read as a pull.
func (c *Checker) Size(ctx context.Context, repository, digest string) (int64, error) {
	repo, err := c.repository(repository)
	if err != nil {
		return 0, err
	}
	if _, err := v1.NewHash(digest); err != nil {
		return 0, errors.New("not an image digest")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	desc, err := remote.Get(repo.Digest(digest), append(slices.Clone(c.opts), remote.WithContext(ctx))...)
	if err != nil {
		return 0, short(err)
	}
	img, err := descImage(desc)
	if err != nil {
		return 0, short(err)
	}
	m, err := img.Manifest()
	if err != nil {
		return 0, short(err)
	}
	size := m.Config.Size
	for _, l := range m.Layers {
		size += l.Size
	}
	return size, nil
}

func (c *Checker) repository(repository string) (name.Repository, error) {
	repo, err := name.NewRepository(repository)
	if err != nil {
		return repo, errors.New("not a repository name")
	}
	if !c.Allowed(repo.RegistryStr()) {
		return repo, fmt.Errorf("%w: %s", ErrNotAllowed, canonicalRegistry(repo.RegistryStr()))
	}
	return repo, nil
}

func short(err error) error {
	_, msg := classify(err)
	return errors.New(msg)
}

var errNoPlatform = errors.New("the image has no build for a known platform")

// descImage picks the image behind desc: itself, or one build of an index.
func descImage(desc *remote.Descriptor) (v1.Image, error) {
	if !desc.MediaType.IsIndex() {
		return desc.Image()
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	d, ok := platformImage(m.Manifests)
	if !ok {
		return nil, errNoPlatform
	}
	return idx.Image(d)
}
