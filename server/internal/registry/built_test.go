package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func day(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t
}

func imageBuilt(t *testing.T, at time.Time) v1.Image {
	t.Helper()
	img, err := random.Image(64, 1)
	if err == nil {
		img, err = mutate.CreatedAt(img, v1.Time{Time: at})
	}
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func pushBuilt(t *testing.T, host, tag string, at time.Time) {
	t.Helper()
	ref, err := name.NewTag(host + "/team/app:" + tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, imageBuilt(t, at)); err != nil {
		t.Fatal(err)
	}
}

func TestSameVersion(t *testing.T) {
	tags := []string{"4.0.20-ls329", "4.0.20-ls5", "4.0.20-ls4", "4.0.20-ls3", "4.0.21-ls1", "4.0.20", "latest", "4.0.20-ls10"}
	if got, want := sameVersion("4.0.20-ls4", tags), []string{"4.0.20-ls5", "4.0.20-ls10", "4.0.20-ls329"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, tag := range []string{"4.0.20", "latest"} {
		if got := sameVersion(tag, tags); len(got) != 0 {
			t.Errorf("%s: %v", tag, got)
		}
	}
}

// Every tag of one version, by its build counter; the counter started again
// in November. The build dates decide which one is newer.
func TestCheckBuildCounterRestart(t *testing.T) {
	const v = "4.0.20.3014-ls"
	old := map[string]string{v + "325": "2026-09-17", v + "326": "2026-09-24", v + "327": "2026-10-01", v + "328": "2026-10-08", v + "329": "2026-10-15", v + "4": "2026-11-07"}
	with := func(more map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range []map[string]string{old, more} {
			for k, d := range m {
				out[k] = d
			}
		}
		return out
	}
	cases := []struct {
		name, running   string
		tags            map[string]string
		newest, inMajor string
	}{
		{"only older builds have higher numbers", v + "4", old, "", ""},
		{"newer builds in front of the older ones", v + "4", with(map[string]string{v + "5": "2026-11-14", v + "6": "2026-11-21"}), v + "6", v + "6"},
		{"same number written twice", "1.0-r1", map[string]string{"1.0-r1": "2026-11-01", "1.0-r02": "2026-01-01", "1.0-r2": "2026-01-01"}, "", ""},
		{"counter never restarted", v + "326", old, v + "329", v + "329"},
		{"higher version needs no date", v + "4", with(map[string]string{"4.0.21.1-ls1": "2020-01-01"}), "4.0.21.1-ls1", "4.0.21.1-ls1"},
		{"higher major, older build in this one", v + "4", with(map[string]string{"5.0.0.1-ls1": "2026-12-01"}), "5.0.0.1-ls1", ""},
		{"built the same day", "3.1.0-alpine3.21", map[string]string{"3.1.0-alpine3.21": "2026-11-02", "3.1.0-alpine3.22": "2026-11-01"}, "3.1.0-alpine3.22", "3.1.0-alpine3.22"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host := testRegistry(t, nil)
			for tag, d := range c.tags {
				pushBuilt(t, host, tag, day(d))
			}
			r := checker(t, Options{Registries: []string{host}}).Check(context.Background(), host+"/team/app", []string{c.running}, nil)[c.running]
			if r.Newest != c.newest || r.NewestInMajor != c.inMajor || !r.Listed || r.Unconfirmed || r.Error != "" {
				t.Errorf("got %+v, want %q, %q", r, c.newest, c.inMajor)
			}
		})
	}
}

// Without a usable date the check says so instead of naming a newer tag.
func TestCheckBuildDateUnknown(t *testing.T) {
	host := testRegistry(t, nil)
	pushBuilt(t, host, "1.0-r1", day("2026-01-01"))
	pushBuilt(t, host, "1.0-r2", day("1980-01-01"))
	check := func() Result {
		return checker(t, Options{Registries: []string{host}}).Check(context.Background(), host+"/team/app", []string{"1.0-r1"}, nil)["1.0-r1"]
	}
	r := check()
	if r.Outcome != OK || r.Digest == "" || r.Newest != "" || r.NewestInMajor != "" || r.Listed || !r.Unconfirmed ||
		r.Error != "could not confirm that 1.0-r2 is newer: it has no usable build date" {
		t.Errorf("got %+v", r)
	}
	// A higher major version stands on its own.
	pushBuilt(t, host, "2.0-r1", day("1980-01-01"))
	if r := check(); r.Newest != "2.0-r1" || r.NewestInMajor != "" || !r.Listed || r.Unconfirmed {
		t.Errorf("with a higher major: %+v", r)
	}
}

// Dates are read only when a suffix number is all there is. A rate limit while
// reading them takes back the unproven tag and ends the check.
func TestCheckReadsFewBuildDates(t *testing.T) {
	var gets atomic.Int32
	var limited atomic.Bool
	host := testRegistry(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/manifests/") {
				gets.Add(1)
				if limited.Load() {
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
			}
			h.ServeHTTP(w, r)
		})
	})
	pushBuilt(t, host, "1.0", day("2026-11-01"))
	pushBuilt(t, host, "1.1", day("2026-11-01"))
	pushBuilt(t, host, "1.0-ls1", day("2026-11-01"))
	for i := 100; i < 164; i++ {
		pushBuilt(t, host, fmt.Sprintf("1.0-ls%d", i), day("2026-01-01"))
	}
	c := checker(t, Options{Registries: []string{host}})
	check := func(tag string) Result {
		return c.Check(context.Background(), host+"/team/app", []string{tag}, nil)[tag]
	}
	gets.Store(0)
	if r := check("1.0"); r.Newest != "1.1" || gets.Load() != 0 {
		t.Errorf("plain version: %+v, %d manifest reads", r, gets.Load())
	}
	if r := check("1.0-ls1"); r.Newest != "" || !r.Listed || gets.Load() > 9 {
		t.Errorf("64 older builds: %+v, %d manifest reads", r, gets.Load())
	}
	limited.Store(true)
	got := c.Check(context.Background(), host+"/team/app", []string{"1.0-ls1", "1.1"}, nil)
	if r := got["1.0-ls1"]; r.Outcome != OK || r.Newest != "" || !r.Unconfirmed || !strings.HasSuffix(r.Error, ": rate limited by the registry") {
		t.Errorf("rate limited while reading dates: %+v", r)
	}
	if r := got["1.1"]; r.Outcome != RateLimited {
		t.Errorf("tag after the limit: %+v", r)
	}
}

func TestBuiltMultiPlatform(t *testing.T) {
	host := testRegistry(t, nil)
	add := func(os, arch, at string) mutate.IndexAddendum {
		return mutate.IndexAddendum{Add: imageBuilt(t, day(at)), Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: os, Architecture: arch}}}
	}
	arm, amd, att := add("linux", "arm64", "2026-01-02"), add("linux", "amd64", "2026-01-03"), add("unknown", "unknown", "2026-01-04")
	for _, c := range []struct {
		name  string
		parts []mutate.IndexAddendum
		want  string
	}{{"amd64 first", []mutate.IndexAddendum{att, arm, amd}, "2026-01-03"}, {"no amd64", []mutate.IndexAddendum{att, arm}, "2026-01-02"}, {"no platform", []mutate.IndexAddendum{att}, ""}} {
		t.Run(c.name, func(t *testing.T) {
			ref, err := name.NewTag(host + "/team/app:multi")
			if err != nil {
				t.Fatal(err)
			}
			if err := remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, c.parts...)); err != nil {
				t.Fatal(err)
			}
			got, err := checker(t, Options{Registries: []string{host}}).built(context.Background(), ref)
			if c.want == "" {
				if !errors.Is(err, errNoBuildDate) {
					t.Errorf("got %v, %v", got, err)
				}
			} else if err != nil || !got.Equal(day(c.want)) {
				t.Errorf("got %v, %v; want %s", got, err, c.want)
			}
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Download servers may be read over https, but they are no registries: no
// other request reaches them and an image reference cannot name them.
func TestGuardDownloadHosts(t *testing.T) {
	c := checker(t, Options{})
	g := &guard{allowed: c.Allowed, realms: map[string]bool{}, inner: roundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})}
	for host := range downloadHosts {
		for _, r := range []struct {
			method, url string
			ok          bool
		}{
			{"GET", "https://" + host + "/blob", true}, {"GET", "http://" + host + "/blob", false}, {"POST", "https://" + host + "/blob", false},
			{"GET", "https://" + host + ":8443/blob", false}, {"GET", "https://" + host + ".example.com/blob", false},
		} {
			req, err := http.NewRequest(r.method, r.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := g.RoundTrip(req); (err == nil) != r.ok {
				t.Errorf("%s %s: %v", r.method, r.url, err)
			}
		}
		if got := c.Check(context.Background(), host+"/team/app", []string{"1.0"}, nil)["1.0"]; got.Outcome != NotAllowed {
			t.Errorf("%s as a registry: %+v", host, got)
		}
	}
}
