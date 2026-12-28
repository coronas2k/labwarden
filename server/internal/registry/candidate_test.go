package registry

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestDigestAndBuild(t *testing.T) {
	ctx := t.Context()
	host := testRegistry(t, nil)
	want := push(t, host, "app", "2")
	c := checker(t, Options{Registries: []string{host}})
	got, err := c.Digest(ctx, host+"/app", "2")
	if err != nil || got != want {
		t.Fatalf("Digest = %q, %v; want %q", got, err, want)
	}
	build, single, err := c.Build(ctx, host+"/app", got)
	if err != nil || build != got || single < 64 {
		t.Errorf("Build = %s, %d, %v; want the image itself and at least its 64-byte layer", build, single, err)
	}

	// Of an index it is one build: its own digest with its own size.
	idx := v1.ImageIndex(empty.Index)
	own := ""
	for _, arch := range []string{"other", runtime.GOARCH} {
		size := int64(9000)
		if arch == runtime.GOARCH {
			size = 3000
		}
		img, err := random.Image(size, 1)
		if err != nil {
			t.Fatal(err)
		}
		d, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		own = d.String()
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
	if b, n, err := c.Build(ctx, host+"/multi", digest); err != nil || b != own || n < 3000 || n >= 9000 {
		t.Errorf("Build of an index = %s, %d, %v; want this server's build %s and its size", b, n, err, own)
	}

	if _, err := c.Digest(ctx, host+"/app", "3"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("a missing tag: %v", err)
	}
	if _, err := c.Digest(ctx, "registry.internal/app", "2"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("Digest off the allowlist: %v", err)
	}
	if _, _, err := c.Build(ctx, "registry.internal/app", want); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("Build off the allowlist: %v", err)
	}
}

func TestPlatformImage(t *testing.T) {
	build := func(os, arch, hex string) v1.Descriptor {
		return v1.Descriptor{MediaType: types.OCIManifestSchema1, Digest: v1.Hash{Algorithm: "sha256", Hex: hex},
			Platform: &v1.Platform{OS: os, Architecture: arch}}
	}
	attestation, windows := build("unknown", "unknown", "att"), build("windows", "arm64", "win")
	amd, arm, s390 := build("linux", "amd64", "amd"), build("linux", "arm64", "arm"), build("linux", "s390x", "s390")
	for _, tc := range []struct {
		name string
		ms   []v1.Descriptor
		want string
	}{
		{"own CPU type", []v1.Descriptor{attestation, windows, amd, arm}, "arm"},
		{"else amd64", []v1.Descriptor{s390, amd}, "amd"},
		{"else the first", []v1.Descriptor{attestation, s390}, "s390"},
		{"none", []v1.Descriptor{attestation}, ""},
	} {
		if d, ok := platformImage(tc.ms, "arm64"); d.Hex != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q, %v; want %q", tc.name, d.Hex, ok, tc.want)
		}
	}
}
