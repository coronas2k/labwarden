package jobs

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/riverqueue/river"

	"github.com/coronas2k/labwarden/server/internal/store"
)

// TestLifecycleInAnyOrder does what agents and people do, in random order, and
// checks after every step that nothing was lost or came back:
//   - a host goes away only when someone deletes it, and it keeps its note and
//     decisions until then;
//   - a target shows the upload that arrived last of those that were matched;
//   - a container shows the target of its own image, also when another running
//     image has the same tag, and none while its own has no result;
//   - a finding is new once, however often its target disappears and returns.
//
// Data was lost before between two features that were each right on their own.
// Add a step here for every new way to add, remove, replace or expire data.
func TestLifecycleInAnyOrder(t *testing.T) {
	for seed := range uint64(12) {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			q, st := setup(t, true)
			l := &lifecycle{t: t, q: q, st: st, r: rand.New(rand.NewPCG(seed, 0)), hosts: map[string]*lifeHost{}}
			for range 80 {
				l.step()
				l.check()
				if t.Failed() {
					t.Fatalf("after:\n%s", strings.Join(l.log, "\n"))
				}
			}
		})
	}
}

const (
	lifeVuln = "CVE-2022-2068" // in the fixture report

	// The tag moved from the older image to the newer one, and a container of
	// each is running.
	olderImage, newerImage = "sha256:0123456789ab", "sha256:ba9876543210"
	olderTarget            = "app@0123456789ab"
)

type lifeHost struct {
	note, decision string
	agent          bool              // enrolled, else scanned from a registry
	listed         bool              // reported its two containers
	olderOwn       bool              // the older image has a name of its own
	live           map[string]string // target: SHA of its SBOM, "" when not checked
	images         map[string]int64  // registry images: central target ID
	scanned        map[string]bool   // targets that ever had a result
}

type lifeUpload struct {
	job  *river.Job[MatchSBOMArgs]
	host *lifeHost
}

type lifecycle struct {
	t       *testing.T
	q       *Queue
	st      *store.Store
	r       *rand.Rand
	n       int
	nas     int // number of the host that registry scans use
	hosts   map[string]*lifeHost
	pending []lifeUpload
	matched map[string]int64 // host and target: newest upload that was matched
	log     []string
}

func (l *lifecycle) must(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatalf("%v, after:\n%s", err, strings.Join(l.log, "\n"))
	}
}

func (l *lifecycle) did(format string, args ...any) {
	l.log = append(l.log, fmt.Sprintf(format, args...))
}

func pick[T any](r *rand.Rand, s []T) T { return s[r.IntN(len(s))] }

func (l *lifecycle) step() {
	l.n++
	nas := fmt.Sprint("nas", l.nas)
	agentHost := pick(l.r, []string{"vm1", nas})
	target := pick(l.r, []string{"/", "app", olderTarget})
	var names []string
	for _, n := range slices.Sorted(maps.Keys(l.hosts)) {
		names = append(names, n)
	}
	switch op := l.r.IntN(20); {
	case op < 6:
		l.upload(agentHost, target)
	case op < 12 && len(l.pending) > 0:
		i := l.r.IntN(len(l.pending)) // in any order, as with several workers and retries
		u := l.pending[i]
		l.pending = slices.Delete(l.pending, i, i+1)
		if l.r.IntN(6) == 0 {
			l.did("upload %d fails for good", u.job.ID)
			uploads{l.t, l.q, l.st}.setState(u.job, "discarded")
			return
		}
		l.match(u)
	case op < 14:
		l.finishRun(agentHost, target)
	case op == 14:
		l.addImage(nas, pick(l.r, []string{"alpine:3.20", "nginx:1.27"}))
	case op == 15 || op == 16:
		l.removeImage(nas)
	case op == 17 && len(names) > 0:
		l.edit(pick(l.r, names))
	case op == 18 && len(names) > 0:
		l.delete(pick(l.r, names))
	case op == 19:
		l.did("clean up")
		_, err := l.st.PruneRetiredFindings(l.t.Context(), 30)
		l.must(err)
	}
}

// startRun enrolls the agent if needed and reports the start of a run. It
// returns nil when the name belongs to a registry scan.
func (l *lifecycle) startRun(name string) *lifeHost {
	l.t.Helper()
	ctx, h := l.t.Context(), l.hosts[name]
	if h == nil || !h.agent {
		_, token, err := l.st.CreateToken(ctx, "t", 0, 1)
		l.must(err)
		_, err = l.st.Enroll(ctx, token, name, "")
		if inUse := h != nil && len(h.images) > 0; inUse || err != nil {
			if !inUse || !errors.Is(err, store.ErrConflict) {
				l.t.Fatalf("enroll %s (registry scans use it: %v): %v, after:\n%s", name, inUse, err, strings.Join(l.log, "\n"))
			}
			return nil
		}
		l.did("%s enrolls", name)
	}
	if h == nil {
		h = &lifeHost{live: map[string]string{}, images: map[string]int64{}, scanned: map[string]bool{}}
		l.hosts[name] = h
	}
	h.agent = true
	_, err := l.st.Heartbeat(ctx, store.IngestMeta{Host: name, Kind: "vm"})
	l.must(err)
	return h
}

func (l *lifecycle) upload(name, target string) {
	h := l.startRun(name)
	if h == nil {
		return
	}
	sbom := fmt.Sprintf(`{"artifacts":[],"n":%d}`, l.n)
	job := uploads{l.t, l.q, l.st}.submitTo(name, target, fmt.Sprint("r", l.n), sbom)
	l.did("%s uploads %s: %d", name, target, job.ID)
	l.pending = append(l.pending, lifeUpload{job, h})
}

func (l *lifecycle) match(u lifeUpload) {
	a := u.job.Args
	l.did("upload %d is matched", u.job.ID)
	l.must(uploads{l.t, l.q, l.st}.match(u.job))
	uploads{l.t, l.q, l.st}.setState(u.job, "completed")
	key := a.Host + " " + a.Target
	if l.hosts[a.Host] != u.host || u.job.ID < l.matched[key] {
		return // the host was deleted, or a newer upload was matched
	}
	if l.matched == nil {
		l.matched = map[string]int64{}
	}
	l.matched[key] = u.job.ID
	u.host.live[a.Target], u.host.scanned[a.Target] = a.SHA256, true
	u.host.olderOwn = u.host.olderOwn || a.Target == olderTarget
}

// finishRun reports a complete run that found one target and no other, and a
// container of each image.
func (l *lifecycle) finishRun(name, target string) {
	h := l.startRun(name)
	if h == nil {
		return
	}
	l.did("%s finishes a run with only %s", name, target)
	images := []store.ContainerImage{
		{Container: "older", Ref: "app", Repository: "app", ImageID: olderImage},
		{Container: "newer", Ref: "app", Repository: "app", ImageID: newerImage},
	}
	store.SetOwnTargets(images, []string{target}) // as the API does
	_, err := l.st.CompleteRunWithImages(l.t.Context(), store.IngestMeta{Host: name, Kind: "vm"}, "ok", []string{target}, images, nil)
	l.must(err)
	h.listed, h.olderOwn = true, target == olderTarget
	maps.DeleteFunc(h.live, func(tg, _ string) bool { return tg != target })
}

func (l *lifecycle) addImage(name, ref string) {
	h := l.hosts[name]
	c, err := l.st.CreateCentralTarget(l.t.Context(), store.CentralTarget{Ref: ref, HostName: name, IntervalMin: 60})
	if h != nil && (h.agent || h.images[ref] != 0) {
		if err == nil {
			l.t.Errorf("registry image %s was added to %s, which has an agent or the image", ref, name)
		}
		return
	}
	l.must(err)
	l.did("%s is scanned for %s", ref, name)
	l.must(l.q.sc.ScanCentral(l.t.Context(), c.ID))
	if h == nil {
		h = &lifeHost{live: map[string]string{}, images: map[string]int64{}, scanned: map[string]bool{}}
		l.hosts[name] = h
	}
	h.images[ref], h.live[ref], h.scanned[ref] = c.ID, "", true
}

func (l *lifecycle) removeImage(name string) {
	h := l.hosts[name]
	if h == nil || len(h.images) == 0 {
		return
	}
	ref := pick(l.r, slices.Sorted(maps.Keys(h.images)))
	l.did("%s is removed from %s", ref, name)
	l.must(l.st.DeleteCentralTarget(l.t.Context(), h.images[ref]))
	delete(h.images, ref)
	delete(h.live, ref)
}

func (l *lifecycle) edit(name string) {
	h, id := l.hosts[name], l.id(name)
	h.note, h.decision = fmt.Sprint("note ", l.n), fmt.Sprint("reason ", l.n)
	l.did("%s gets a note and a decision", name)
	l.must(l.st.UpdateHost(l.t.Context(), id, nil, &h.note))
	l.must(l.st.SetTriage(l.t.Context(), lifeVuln, id, "acknowledged", h.decision))
}

func (l *lifecycle) delete(name string) {
	h := l.hosts[name]
	if len(h.images) > 0 {
		return // its next registry scan would add it again, as it should
	}
	l.did("%s is deleted", name)
	l.must(l.st.DeleteHost(l.t.Context(), l.id(name)))
	delete(l.hosts, name)
	if name != "vm1" {
		l.nas++
	}
	// Dates count in seconds, and this test adds a host again sooner than that.
	// So the uploads of the old one get an older date, and the host that
	// registry scans use gets a new name.
	for _, u := range l.pending {
		if u.host == h {
			u.job.Args.HostSince = "2026-01-01T00:00:00Z"
		}
	}
}

func (l *lifecycle) id(name string) int64 {
	l.t.Helper()
	hosts, err := l.st.ListHosts(l.t.Context(), store.HostFilter{}, store.Page{})
	l.must(err)
	for _, h := range hosts.Items {
		if h.Name == name {
			return h.ID
		}
	}
	l.t.Fatalf("no host %s, after:\n%s", name, strings.Join(l.log, "\n"))
	return 0
}

func (l *lifecycle) check() {
	l.t.Helper()
	ctx := l.t.Context()
	hosts, err := l.st.ListHosts(ctx, store.HostFilter{}, store.Page{})
	l.must(err)
	rules, err := l.st.VulnTriageRules(ctx, lifeVuln)
	l.must(err)
	decisions := map[int64]string{}
	for _, r := range rules {
		decisions[r.HostID] = r.Note
	}
	if len(hosts.Items) != len(l.hosts) || len(rules) > len(l.hosts) {
		l.t.Errorf("%d hosts and %d decisions, want %d hosts", len(hosts.Items), len(rules), len(l.hosts))
	}
	for _, row := range hosts.Items {
		h := l.hosts[row.Name]
		if h == nil {
			l.t.Errorf("host %s came back", row.Name)
			continue
		}
		if row.Notes != h.note || decisions[row.ID] != h.decision {
			l.t.Errorf("%s: note %q and decision %q, want %q and %q", row.Name, row.Notes, decisions[row.ID], h.note, h.decision)
		}
		targets, err := l.st.HostTargets(ctx, row.ID)
		l.must(err)
		live, ids := map[string]string{}, map[string]int64{}
		for _, tg := range targets {
			if tg.RetiredAt != "" {
				continue
			}
			ids[tg.Name] = tg.ID
			sha, _, err := l.st.TargetSBOM(ctx, tg.ID)
			l.must(err)
			if live[tg.Name] = sha; h.live[tg.Name] == "" {
				live[tg.Name] = "" // a registry image: only that it is there
			}
		}
		if !maps.Equal(live, h.live) {
			l.t.Errorf("%s shows %v, want %v", row.Name, live, h.live)
		}
		if h.listed {
			images, err := l.st.ListImages(ctx, store.ImageFilter{HostID: row.ID}, store.Page{})
			l.must(err)
			got, want := map[string]int64{}, map[string]int64{olderImage: ids["app"], newerImage: ids["app"]}
			if h.olderOwn {
				want[olderImage] = ids[olderTarget]
			}
			for _, img := range images.Items {
				got[img.ImageID] = img.TargetID
			}
			if !maps.Equal(got, want) {
				l.t.Errorf("%s: images link to targets %v, want %v", row.Name, got, want)
			}
		}
		scans, err := l.st.ListScans(ctx, store.ScanFilter{HostID: row.ID}, store.Page{Size: 200})
		l.must(err)
		fresh := map[string]int{}
		for _, sc := range scans.Items {
			if sc.New > 0 {
				fresh[sc.TargetName]++
			}
		}
		for tg, n := range fresh {
			if n > 1 || !h.scanned[tg] {
				l.t.Errorf("%s: the findings of %s were new %d times", row.Name, tg, n)
			}
		}
	}
}
