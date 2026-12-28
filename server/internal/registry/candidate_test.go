package registry

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestDigestAndSize(t *testing.T) {
	ctx := t.Context()
	host := testRegistry(t, nil)
	want := push(t, host, "app", "2")
	c := checker(t, Options{Registries: []string{host}})
	got, err := c.Digest(ctx, host+"/app", "2")
	if err != nil || got != want {
		t.Fatalf("Digest = %q, %v; want %q", got, err, want)
	}
	single, err := c.Size(ctx, host+"/app", got)
	if err != nil || single < 64 {
		t.Errorf("Size = %d, %v; want at least the 64-byte layer", single, err)
	}

	// Of an index it is the size of the amd64 build, not of all of them.
	idx := v1.ImageIndex(empty.Index)
	for arch, size := range map[string]int64{"arm64": 9000, "amd64": 3000} {
		img, err := random.Image(size, 1)
		if err != nil {
			t.Fatal(err)
		}
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: img,
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: arch}}})
	}
	ref, err := name.NewTag(host + "/multi:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, idx); err != nil {
		t.Fatal(err)
	}
	digest, err := c.Digest(ctx, host+"/multi", "1")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := c.Size(ctx, host+"/multi", digest); err != nil || n < 3000 || n >= 9000 {
		t.Errorf("Size of an index = %d, %v; want that of its amd64 build", n, err)
	}

	if _, err := c.Digest(ctx, host+"/app", "3"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("a missing tag: %v", err)
	}
	if _, err := c.Digest(ctx, "registry.internal/app", "2"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("Digest off the allowlist: %v", err)
	}
	if _, err := c.Size(ctx, "registry.internal/app", want); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("Size off the allowlist: %v", err)
	}
}
