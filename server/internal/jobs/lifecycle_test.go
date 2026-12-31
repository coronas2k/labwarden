package jobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/riverqueue/river"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/notify"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// TestLifecycleInAnyOrder does what agents and people do, in random order, and
// checks after every step that nothing was lost or came back:
//   - a host goes away only when someone deletes it, and it keeps its note and
//     decisions until then;
//   - a target shows the upload that arrived last of those that were matched;
//   - a container shows the target of its own image, also when another running
//     image has the same tag, and none while its own has no result;
//   - a finding is new once and alerts once, however often its target
//     disappears and returns, its image changes its name or a delivery fails.
//
// Data was lost before between two features that were each right on their own.
// Add a step here for every new way to add, remove, replace or expire data.
func TestLifecycleInAnyOrder(t *testing.T) {
	for seed := range uint64(12) {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			u := newImageUploads(t)
			l := &lifecycle{t: t, q: u.q, st: u.st, u: u, r: rand.New(rand.NewPCG(seed, 0)), hosts: map[string]*lifeHost{}}
			l.receiver()
			for i := range 81 {
				if i < 80 {
					l.step()
				} else { // whatever still waits
					l.down = false
					l.flush()
				}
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

// Every image has one finding of its own, so that an alert tells its image.
var lifeImages = []string{olderImage, newerImage, "/", "alpine:3.20", "nginx:1.27"}

// lifeTargets has the images an agent can upload under each name. The tag is
// mostly still at the older one, until a step moves it.
var lifeTargets = map[string][]string{"/": {"/"}, "app": {olderImage, olderImage, newerImage}, olderTarget: {olderImage}}

type lifeHost struct {
	note, decision string
	agent          bool              // enrolled, else scanned from a registry
	listed         bool              // reported its two containers
	olderOwn       bool              // the older image has a name of its own
	live           map[string]string // target: SHA of its SBOM, "" when not checked
	images         map[string]int64  // registry images: central target ID
	shows          map[string]string // target: image of its last result, also when retired
	found          map[string]bool   // images that ever had a result
	alerts         map[string]int    // image: alerts delivered
}

func newLifeHost() *lifeHost {
	return &lifeHost{live: map[string]string{}, images: map[string]int64{}, shows: map[string]string{},
		found: map[string]bool{}, alerts: map[string]int{}}
}

type lifeUpload struct {
	job   *river.Job[MatchSBOMArgs]
	host  *lifeHost
	image string
}

type lifecycle struct {
	t       *testing.T
	q       *Queue
	st      *store.Store
	u       *imageUploads
	r       *rand.Rand
	down    bool // the receiver of alerts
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
	target := pick(l.r, slices.Sorted(maps.Keys(lifeTargets)))
	var names []string
	for _, n := range slices.Sorted(maps.Keys(l.hosts)) {
		names = append(names, n)
	}
	switch op := l.r.IntN(32); {
	case op < 3:
		l.upload(agentHost, target, pick(l.r, lifeTargets[target]))
	case op < 5: // the tag moved, and one container still runs the older image
		l.upload(agentHost, "app", newerImage)
		l.upload(agentHost, olderTarget, olderImage)
	case op < 16 && len(l.pending) > 0: // more often than uploads, to keep up
		i := l.r.IntN(len(l.pending)) // in any order, as with several workers and retries
		u := l.pending[i]
		l.pending = slices.Delete(l.pending, i, i+1)
		if l.r.IntN(6) == 0 {
			l.did("upload %d fails for good", u.job.ID)
			uploads{l.t, l.q, l.st}.setState(u.job, "discarded")
			return
		}
		l.match(u)
	case op < 18:
		l.finishRun(agentHost, target)
	case op == 18:
		l.addImage(nas, pick(l.r, []string{"alpine:3.20", "nginx:1.27"}))
	case op == 19 || op == 20:
		l.removeImage(nas)
	case op == 21 && len(names) > 0:
		l.edit(pick(l.r, names))
	case op == 22 && len(names) > 0:
		l.delete(pick(l.r, names))
	case op == 23:
		l.did("clean up")
		_, err := l.st.PruneRetiredFindings(l.t.Context(), 30)
		l.must(err)
	case op >= 24:
		l.down = l.r.IntN(4) > 0 // mostly, so that alerts wait while images change their names
		l.flush()
	}
}

// receiver counts the alerts that arrive while it is not down.
func (l *lifecycle) receiver() {
	images := map[string]string{} // by vulnerability
	for i, image := range lifeImages {
		images[l.finding(i).vuln] = image
	}
	if l.finding(0).vuln != lifeVuln {
		l.t.Fatalf("the first finding is %s, want %s", l.finding(0).vuln, lifeVuln)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l.down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var msg struct{ Host, Message string }
		if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
			l.t.Errorf("read alert: %v", err)
		}
		h := l.hosts[msg.Host]
		if h == nil {
			l.t.Errorf("an alert for %q, which was deleted: %s", msg.Host, msg.Message)
			return
		}
		for line := range strings.Lines(msg.Message) {
			if vuln, _, ok := strings.Cut(line, " ("); ok {
				h.alerts[images[vuln]]++
			}
		}
	}))
	l.t.Cleanup(ts.Close)
	nt, err := notify.New(notify.Config{URL: ts.URL, MinSeverity: "Low"}, l.st, slog.New(slog.DiscardHandler))
	l.must(err)
	l.q.cfg.Notifier = nt
}

type lifeFinding struct {
	vuln  string
	match json.RawMessage
}

// finding returns the i-th vulnerability of the fixture report, lifeVuln first.
func (l *lifecycle) finding(i int) lifeFinding {
	var all []lifeFinding
	for _, raw := range l.u.all {
		var m struct{ Vulnerability struct{ ID, Severity string } }
		l.must(json.Unmarshal(raw, &m))
		f := lifeFinding{m.Vulnerability.ID, raw}
		switch {
		case grype.SeverityRank(m.Vulnerability.Severity) < grype.SeverityRank("Low"): // no alert
		case slices.ContainsFunc(all, func(o lifeFinding) bool { return o.vuln == f.vuln }):
		case f.vuln == lifeVuln:
			all = slices.Insert(all, 0, f)
		default:
			all = append(all, f)
		}
	}
	return all[i]
}

// finds makes Grype report the finding of an image from now on.
func (l *lifecycle) finds(image string) {
	id := image
	if image == "/" {
		id = "" // not an image
	}
	l.u.finds(id, []json.RawMessage{l.finding(slices.Index(lifeImages, image)).match})
}

// flush sends the alerts. When they arrive, none may be missing: everything a
// host shows has alerted.
func (l *lifecycle) flush() {
	l.t.Helper()
	l.did("alerts are sent, receiver down: %v", l.down)
	l.must(l.st.WakePendingAlerts(l.t.Context(), notify.EnvChannel)) // the pause is over
	l.must((&notifyFlushWorker{q: l.q}).Work(l.t.Context(), &river.Job[NotifyFlushArgs]{}))
	if l.down {
		return
	}
	for name, h := range l.hosts {
		for tg := range h.live {
			if n := h.alerts[h.shows[tg]]; n != 1 {
				l.t.Errorf("%s: %d alerts for %s, which %s shows, want 1", name, n, h.shows[tg], tg)
			}
		}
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
		h = newLifeHost()
		l.hosts[name] = h
	}
	h.agent = true
	_, err := l.st.Heartbeat(ctx, store.IngestMeta{Host: name, Kind: "vm"})
	l.must(err)
	return h
}

func (l *lifecycle) upload(name, target, image string) {
	h := l.startRun(name)
	if h == nil {
		return
	}
	sbom := fmt.Sprintf(`{"artifacts":[],"n":"%d %s"}`, l.n, image)
	job := uploads{l.t, l.q, l.st}.submitTo(name, target, fmt.Sprint("r", l.n), sbom)
	l.did("%s uploads %s with image %s: %d", name, target, image, job.ID)
	l.pending = append(l.pending, lifeUpload{job, h, image})
}

func (l *lifecycle) match(u lifeUpload) {
	a := u.job.Args
	l.did("upload %d is matched", u.job.ID)
	l.finds(u.image)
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
	u.host.live[a.Target], u.host.shows[a.Target], u.host.found[u.image] = a.SHA256, u.image, true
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
	l.finds(ref)
	l.must(l.q.sc.ScanCentral(l.t.Context(), c.ID))
	if h == nil {
		h = newLifeHost()
		l.hosts[name] = h
	}
	h.images[ref], h.live[ref], h.shows[ref], h.found[ref] = c.ID, "", ref, true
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
		fresh := 0
		for _, sc := range scans.Items {
			fresh += sc.New // the first scan of a target counts none
		}
		if fresh > len(h.found) {
			l.t.Errorf("%s: %d findings were new, want at most one for each of %v", row.Name, fresh, h.found)
		}
		for image, n := range h.alerts {
			if n > 1 || !h.found[image] {
				l.t.Errorf("%s: %d alerts for %s", row.Name, n, image)
			}
		}
	}
}
