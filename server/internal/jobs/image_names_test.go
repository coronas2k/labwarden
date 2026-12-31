package jobs

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/coronas2k/labwarden/server/internal/notify"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// imageUploads matches uploads the way the server does, with a report per image.
type imageUploads struct {
	t      *testing.T
	q      *Queue
	st     *store.Store
	report map[string]json.RawMessage
	all    []json.RawMessage // the matches of the fixture
	n      int
}

func newImageUploads(t *testing.T) *imageUploads {
	u := &imageUploads{t: t}
	u.q, u.st = setup(t, true)
	raw, err := os.ReadFile(os.Getenv("FAKE_REPORT"))
	u.must(err)
	u.must(json.Unmarshal(raw, &u.report))
	u.must(json.Unmarshal(u.report["matches"], &u.all))
	return u
}

func (u *imageUploads) must(err error) {
	u.t.Helper()
	if err != nil {
		u.t.Fatal(err)
	}
}

// finds makes Grype report matches for an image from now on.
func (u *imageUploads) finds(image string, matches []json.RawMessage) {
	u.t.Helper()
	r := maps.Clone(u.report)
	var err error
	r["matches"], err = json.Marshal(append([]json.RawMessage{}, matches...))
	u.must(err)
	r["source"], err = json.Marshal(map[string]any{"type": "image", "target": map[string]string{"userInput": "x", "imageID": image}})
	u.must(err)
	raw, err := json.Marshal(r)
	u.must(err)
	u.must(os.WriteFile(os.Getenv("FAKE_REPORT"), raw, 0o644))
}

func (u *imageUploads) upload(target, image string, matches []json.RawMessage) {
	u.t.Helper()
	u.finds(image, matches)
	u.n++
	sha, size, err := u.q.sboms.Put(strings.NewReader(fmt.Sprintf(`{"artifacts":[],"n":%d}`, u.n)))
	u.must(err)
	m := store.IngestMeta{Host: "h", Kind: "docker", Target: target, RunID: fmt.Sprint("r", u.n), Source: "agent"}
	u.must((&matchSBOMWorker{q: u.q}).Work(u.t.Context(), &river.Job[MatchSBOMArgs]{JobRow: &rivertype.JobRow{},
		Args: MatchSBOMArgs{Host: m.Host, Target: target, SHA256: sha, Size: size, RunID: m.RunID, Meta: m}}))
}

// alerts empties the queue and returns how many vulnerabilities it had by target.
func (u *imageUploads) alerts() map[string]int {
	u.t.Helper()
	ctx := u.t.Context()
	u.must(u.st.RoutePendingAlerts(ctx, []int64{notify.EnvChannel}))
	rows, err := u.st.ListPendingAlerts(ctx, notify.EnvChannel, time.Now().AddDate(10, 0, 0), 5000)
	u.must(err)
	got, seen, ids := map[string]int{}, map[string]bool{}, []int64{}
	for _, r := range rows {
		if k := r.Target + " " + r.VulnID; !seen[k] {
			seen[k] = true
			got[r.Target]++
		}
		ids = append(ids, r.ID)
	}
	u.must(u.st.DeletePendingAlerts(ctx, ids))
	return got
}

// An image keeps what is known about it under another name, and nothing else
// does: an alert held back by mistake is one that nobody hears about. This goes
// through the matching job, because that decides what the store gets to see.
func TestAlertsOfRenamedImages(t *testing.T) {
	u := newImageUploads(t)
	expect := func(what string, want map[string]int) {
		t.Helper()
		if got := u.alerts(); !maps.Equal(got, want) {
			t.Errorf("%s: alerts %v, want %v", what, got, want)
		}
	}
	older, one := u.all[:len(u.all)-1], u.all[len(u.all)-1:]
	vulns := func(ms []json.RawMessage) int {
		ids := map[string]bool{}
		for _, raw := range ms {
			var m struct{ Vulnerability struct{ ID string } }
			u.must(json.Unmarshal(raw, &m))
			ids[m.Vulnerability.ID] = true
		}
		return len(ids)
	}
	none := map[string]int{}

	u.upload("app:1", "sha256:a", older)
	expect("a first scan", map[string]int{"app:1": vulns(older)})
	u.upload("app:1@aaaaaaaaaaaa", "sha256:a", older)
	expect("the tag moved", none)
	u.upload("app:2", "sha256:a", older)
	expect("another tag", none)
	u.upload("app:3", "sha256:a", u.all)
	expect("another tag, and one new finding", map[string]int{"app:3": vulns(one)})
	u.upload("app:2 (alice)", "sha256:a", older)
	expect("another engine", map[string]int{"app:2 (alice)": vulns(older)})
	u.upload("app:1@cccccccccccc", "sha256:c", older)
	expect("an image never seen, next to one with the same findings", map[string]int{"app:1@cccccccccccc": vulns(older)})
	u.upload("web:1", "sha256:d", older)
	expect("an unrelated image with the same findings", map[string]int{"web:1": vulns(older)})

	u.finds("sha256:a", older)
	for _, ref := range []string{"app:1", "app:2"} {
		c, err := u.st.CreateCentralTarget(t.Context(), store.CentralTarget{Ref: ref, HostName: "reg", IntervalMin: 60})
		u.must(err)
		u.must(u.q.sc.ScanCentral(t.Context(), c.ID))
		expect("a registry scan of "+ref, map[string]int{ref: vulns(older)})
	}
}

// The receiver is down while the tag moves to a fixed image. The older image
// still has the finding under its new name, so the alert has to arrive, once.
func TestWaitingAlertFollowsRenamedImage(t *testing.T) {
	const own = "app:1@aaaaaaaaaaaa"
	for _, c := range []struct {
		name  string
		steps []string
		want  string // the target the alert has to name
	}{
		{"tried again before the older image is matched", []string{"newer", "flush", "older"}, own},
		{"tried again after both", []string{"newer", "older", "flush"}, own},
		{"the older image is matched first", []string{"older", "newer", "flush"}, own},
		{"tried again in between", []string{"older", "flush", "newer", "flush"}, own},
		{"the tag moves back", []string{"newer", "flush", "back"}, "app:1"},
		{"the tag moves back after the delivery", []string{"newer", "flush", "older", "up", "flush", "back"}, own},
		{"both names have the image for a while", []string{"older", "up", "flush", "back"}, "app:1"},
		{"the older image is gone", []string{"newer", "flush"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := newImageUploads(t)
			ctx := t.Context()
			var up atomic.Bool
			var got strings.Builder // only read between flushes
			var messages int
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !up.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				b, _ := io.ReadAll(r.Body)
				got.Write(b)
				messages++
			}))
			t.Cleanup(ts.Close)
			nt, err := notify.New(notify.Config{URL: ts.URL, MinSeverity: "Low"}, u.st, slog.New(slog.DiscardHandler))
			u.must(err)
			u.q.cfg.Notifier = nt
			flush := func() {
				t.Helper()
				u.must(u.st.WakePendingAlerts(ctx, notify.EnvChannel)) // the pause is over
				u.must((&notifyFlushWorker{q: u.q}).Work(ctx, &river.Job[NotifyFlushArgs]{}))
			}
			var finding []json.RawMessage
			for _, m := range u.all {
				if strings.Contains(string(m), `"severity":"Critical"`) || strings.Contains(string(m), `"severity": "Critical"`) {
					finding = []json.RawMessage{m}
					break
				}
			}
			if finding == nil {
				t.Fatal("the fixture has no critical finding")
			}

			u.upload("app:1", "sha256:a", finding)
			flush() // fails
			for _, s := range c.steps {
				switch s {
				case "newer":
					u.upload("app:1", "sha256:b", nil)
				case "older":
					u.upload(own, "sha256:a", finding)
				case "back":
					u.upload("app:1", "sha256:a", finding)
				case "flush":
					flush()
				case "up":
					up.Store(true)
				}
			}
			up.Store(true)
			flush()
			msg := got.String()
			if named := strings.Contains(msg, own); (msg != "") != (c.want != "") || named != (c.want == own) {
				t.Errorf("delivered %q, want an alert for %q", msg, c.want)
			}
			if c.want != "" && !strings.Contains(msg, `"title":"1 new `) {
				t.Errorf("not one alert: %s", msg)
			}
			if messages > 1 {
				t.Errorf("%d messages, want 1: %s", messages, msg)
			}
			got.Reset()
			flush()
			if got.Len() > 0 {
				t.Errorf("delivered again: %s", got.String())
			}
		})
	}
}
