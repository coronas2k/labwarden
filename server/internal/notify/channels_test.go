package notify

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/registry"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// switchable answers 500 while down is set, and counts what it accepted.
func switchable(t *testing.T) (url string, down *atomic.Bool, ok *atomic.Int32) {
	t.Helper()
	down, ok = &atomic.Bool{}, &atomic.Int32{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		ok.Add(1)
	}))
	t.Cleanup(ts.Close)
	return ts.URL, down, ok
}

func add(n *Notifier, id int64, url string, groups ...string) {
	n.channels = append(n.channels, Channel{ID: id, URL: url, Format: "json", MinSeverity: "Low",
		Groups: groups, Scan: true, Rematch: true, Operational: true, Digest: true})
}

func pending(t *testing.T, st *store.Store, ch int64) int {
	t.Helper()
	rows, err := st.ListPendingAlerts(t.Context(), ch, anyTime, 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

func TestFailingChannelRetriesAlone(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Low"})
	url, down, got := switchable(t)
	add(n, 1, url)
	down.Store(true)
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1 (the healthy channel)", sent)
	}
	if sent := flush(t, n); sent != 0 {
		t.Fatalf("sent = %d, want 0", sent)
	}
	down.Store(false)
	later(n, time.Hour)
	if sent := flush(t, n); sent != 1 || got.Load() != 1 {
		t.Fatalf("sent = %d, received %d, want 1 (the recovered channel)", sent, got.Load())
	}
	want(t, h, 1) // no duplicates while the other one retried
	if a, b := pending(t, st, EnvChannel), pending(t, st, 1); a != 0 || b != 0 {
		t.Fatalf("still queued: %d and %d", a, b)
	}
}

func TestHangingChannelDoesNotHoldUpOthers(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, MinSeverity: "Low"})
	release := make(chan struct{})
	var tries atomic.Int32
	hang := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		tries.Add(1)
		<-release
	}))
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(release) }) // before Close, which waits for the handler
	n.client.Timeout = time.Second
	add(n, 1, hang.URL)
	rep := synth(match("CVE-A", "Critical", "pkg-a", "fixed", false))
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, rep)
	ingest(t, st, store.IngestMeta{Host: "vm-2"}, rep)
	done := make(chan int, 1)
	go func() {
		sent, _ := n.FlushPending(t.Context())
		done <- sent
	}()
	wait(t, h)
	wait(t, h)
	select {
	case <-done:
		t.Fatal("the healthy channel was served only after the hanging one timed out")
	default:
	}
	if sent := <-done; sent != 2 {
		t.Fatalf("sent = %d, want 2", sent)
	}
	if tries.Load() != 1 {
		t.Errorf("waited for %d timeouts in one flush, want 1", tries.Load())
	}
	if got := pending(t, st, 1); got != 2 {
		t.Errorf("hanging channel has %d alerts queued, want 2", got)
	}
}

func TestQueuedAlertsSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	url, _, got := switchable(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	// Stopped after routing, before any delivery.
	if err := st.RoutePendingAlerts(t.Context(), []int64{EnvChannel}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if st, err = store.Open(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	n, err := New(Config{URL: url, MinSeverity: "Low"}, st, log)
	if err != nil {
		t.Fatal(err)
	}
	if sent := flush(t, n); sent != 1 || got.Load() != 1 {
		t.Fatalf("sent = %d, received %d, want 1", sent, got.Load())
	}
}

// Triage and group changes made after routing count at the next try.
func TestRetryUsesCurrentTriageAndGroup(t *testing.T) {
	url, down, got := switchable(t)
	n, st := setup(t, Config{URL: url, MinSeverity: "Low", Groups: []string{"prod"}})
	down.Store(true)
	triaged := ingest(t, st, store.IngestMeta{Host: "vm-1", Group: "prod"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	moved := ingest(t, st, store.IngestMeta{Host: "vm-2", Group: "prod"}, synth(match("CVE-B", "Critical", "pkg-b", "fixed", false)))
	flush(t, n)
	if got := pending(t, st, EnvChannel); got != 2 {
		t.Fatalf("queued = %d, want 2", got)
	}
	if err := st.SetTriageRule(t.Context(), "CVE-A", store.TriageScope{TargetID: triaged.TargetID}, "ignored", "", ""); err != nil {
		t.Fatal(err)
	}
	lab := "lab"
	if err := st.UpdateHost(t.Context(), moved.HostID, &lab, nil); err != nil {
		t.Fatal(err)
	}
	down.Store(false)
	later(n, time.Hour)
	if sent := flush(t, n); sent != 0 || got.Load() != 0 || pending(t, st, EnvChannel) != 0 {
		t.Fatalf("sent = %d, received %d, queued %d, want none", sent, got.Load(), pending(t, st, EnvChannel))
	}
}

// A failed alert waits longer after each try, for about a day in all.
func TestRetryPauses(t *testing.T) {
	url, down, _ := switchable(t)
	n, st := setup(t, Config{URL: url, MinSeverity: "Low"})
	down.Store(true)
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	later(n, 0) // stop the clock
	start := n.now()
	due := func(at time.Time) bool {
		rows, err := st.ListPendingAlerts(t.Context(), EnvChannel, at, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows) == 1
	}
	for i := 1; i < maxDeliveries; i++ {
		flush(t, n)
		pause := time.Hour
		if i <= 6 {
			pause = time.Minute << (i - 1)
		}
		if due(n.now().Add(pause-time.Second)) || !due(n.now().Add(pause)) {
			t.Fatalf("after try %d: want a pause of %s", i, pause)
		}
		later(n, pause)
	}
	if got := n.now().Sub(start); got < 24*time.Hour || got > 25*time.Hour {
		t.Errorf("last try after %s, want about a day", got)
	}
	flush(t, n)
	if pending(t, st, EnvChannel) != 0 {
		t.Error("still queued after the last try")
	}
}

func TestWaitingAlertsGoOutOnceTheReceiverIsBack(t *testing.T) {
	url, down, got := switchable(t)
	n, st := setup(t, Config{URL: url, MinSeverity: "Low"})
	alert := func(host string, cves ...string) {
		var ms []grype.Match
		for _, c := range cves {
			ms = append(ms, match(c, "Critical", "pkg-"+c, "fixed", false))
		}
		ingest(t, st, store.IngestMeta{Host: host}, synth(ms...))
	}
	down.Store(true)
	alert("vm-1", "CVE-A", "CVE-B")
	alert("vm-2", "CVE-C")
	for range 8 { // the pause is now an hour
		flush(t, n)
		later(n, time.Hour)
	}
	flush(t, n)
	alert("vm-1", "CVE-B") // CVE-A was fixed meanwhile
	alert("vm-2")          // and so was CVE-C
	down.Store(false)
	if sent := flush(t, n); sent != 0 {
		t.Fatalf("sent = %d during the pause", sent)
	}
	alert("vm-3", "CVE-D")
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1 (the new alert)", sent)
	}
	if rows, err := st.ListPendingAlerts(t.Context(), EnvChannel, n.now(), 10); err != nil || len(rows) != 3 {
		t.Fatalf("due = %d, %v, want all 3", len(rows), err)
	}
	if sent := flush(t, n); sent != 1 || got.Load() != 2 {
		t.Fatalf("sent = %d, received %d: want vm-1's remaining finding only", sent, got.Load())
	}
	if left := pending(t, st, EnvChannel); left != 0 {
		t.Fatalf("still queued: %d", left)
	}
}

// One alert stands for every package with the vulnerability on a target, so
// fixing one of them must not drop it.
func TestRetryKeepsVulnerabilityLeftInAnotherPackage(t *testing.T) {
	url, down, _ := switchable(t)
	n, st := setup(t, Config{URL: url, MinSeverity: "Low"})
	a, b := match("CVE-A", "Critical", "pkg-a", "fixed", false), match("CVE-A", "Critical", "pkg-b", "fixed", false)
	down.Store(true)
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(a, b))
	ingest(t, st, store.IngestMeta{Host: "vm-2"}, synth(a, b))
	flush(t, n)
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(b))
	ingest(t, st, store.IngestMeta{Host: "vm-2"}, synth(a))
	down.Store(false)
	later(n, time.Hour)
	if sent := flush(t, n); sent != 2 {
		t.Fatalf("sent = %d, want 2: both hosts are still affected", sent)
	}
}

func TestOperationalStatePerChannel(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, Operational: true})
	url, down, got := switchable(t)
	add(n, 1, url)
	down.Store(true)
	ctx := t.Context()
	if _, err := st.CompleteRun(ctx, store.IngestMeta{Host: "vm-1"}, "error", nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := n.CheckOperational(ctx); err != nil {
			t.Fatal(err)
		}
		n.AlertDBFailure(ctx, "download failed")
	}
	down.Store(false)
	if sent, err := n.CheckOperational(ctx); err != nil || sent != 1 {
		t.Fatalf("sent = %d, %v, want 1 (the recovered channel)", sent, err)
	}
	n.AlertDBFailure(ctx, "download failed")
	want(t, h, 2) // one host alert, one DB alert
	if got.Load() != 2 {
		t.Fatalf("recovered channel received %d, want 2", got.Load())
	}
}

func TestImageAlertsFollowGroups(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := setup(t, Config{URL: ts.URL, Operational: true, Groups: []string{"prod"}})
	url, _, got := switchable(t)
	add(n, 1, url, "lab")
	ctx := t.Context()
	ingest(t, st, store.IngestMeta{Host: "docker-1", Group: "lab", Kind: "docker", Target: "nginx:1.25"}, report(t))
	if err := st.ReplaceHostImages(ctx, "docker-1", []store.ContainerImage{{
		Container: "web", Ref: "nginx:1.25", Registry: "docker.io", Repository: "docker.io/library/nginx", Tag: "1.25",
		ImageID: "sha256:aaaa", RepoDigest: "sha256:old"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveImageCheck(ctx, "docker.io/library/nginx", "1.25",
		registry.Result{Digest: "sha256:new", Outcome: registry.OK, Listed: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CheckOperational(ctx); err != nil {
		t.Fatal(err)
	}
	want(t, h, 0)
	if got.Load() != 1 {
		t.Fatalf("lab channel received %d, want 1", got.Load())
	}
}

func TestDigestRetriesOnlyFailedChannel(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, _ := setup(t, Config{URL: ts.URL, Digest: "daily"})
	url, down, got := switchable(t)
	add(n, 1, url)
	down.Store(true)
	ctx := t.Context()
	if err := n.SendDigest(ctx, "monday"); err == nil || strings.Contains(err.Error(), url) {
		t.Fatalf("err = %v, want a failure without the URL", err)
	}
	down.Store(false)
	if err := n.SendDigest(ctx, "monday"); err != nil {
		t.Fatal(err)
	}
	want(t, h, 1)
	if got.Load() != 1 {
		t.Fatalf("recovered channel received %d, want 1", got.Load())
	}
	if err := n.SendDigest(ctx, "tuesday"); err != nil {
		t.Fatal(err)
	}
	want(t, h, 1)
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	from := httptest.NewServer(http.RedirectHandler(ts.URL+"/s3cr3t-token", http.StatusTemporaryRedirect))
	t.Cleanup(from.Close)
	n, _ := setup(t, Config{URL: from.URL})
	err := n.Test(t.Context())
	if err == nil || !strings.Contains(err.Error(), "redirects are not followed") || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("err = %v", err)
	}
	want(t, h, 0)
}

// A receiver that times out on one host must not hide that another recovered.
func TestTimeoutStillForgetsRecoveredHosts(t *testing.T) {
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(hang.Close)
	t.Cleanup(func() { close(release) })
	n, st := setup(t, Config{URL: hang.URL, Operational: true})
	n.client.Timeout = 100 * time.Millisecond
	ctx := t.Context()
	// vm-b was reported as failing and is fine now; vm-a and vm-c fail, so one
	// of them times out before vm-b whatever the order.
	for host, status := range map[string]string{"vm-a": "error", "vm-b": "ok", "vm-c": "error"} {
		if _, err := st.CompleteRun(ctx, store.IngestMeta{Host: host}, status, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetOpState(ctx, EnvChannel, "host", "vm-b", "failing"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.CheckOperational(ctx); err != nil {
		t.Fatal(err)
	}
	if state, ok, err := st.GetOpState(ctx, EnvChannel, "host", "vm-b"); err != nil || ok {
		t.Fatalf("vm-b is still recorded as %q, %v", state, err)
	}
}
