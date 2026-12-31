package jobs

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/coronas2k/labwarden/server/internal/eol"
	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/notify"
	"github.com/coronas2k/labwarden/server/internal/sboms"
	"github.com/coronas2k/labwarden/server/internal/scanner"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// fakeGrype has a current DB (see writeFakeDB), answers every scan with the
// fixture report and logs it to $FAKE_REPORT.calls. A scan lasts for as long as
// $FAKE_REPORT.hold exists.
const fakeGrype = `#!/bin/sh
case "$1" in
version) echo '{"version":"0.121.2"}' ;;
db) case "$2" in
  check) echo '{"updateAvailable":false}' ;;
  esac ;;
*) echo "$1" >> "$FAKE_REPORT.calls"; while [ -e "$FAKE_REPORT.hold" ]; do sleep 0.05; done; cat "$FAKE_REPORT" ;;
esac
`

// fakeSyft catalogs every source as an empty image SBOM and logs it to
// $FAKE_REPORT.pulls.
const fakeSyft = `#!/bin/sh
echo "$2" >> "$FAKE_REPORT.pulls"
echo '{"artifacts":[],"source":{"type":"image"}}'
`

// writeFakeDB writes a current grype DB: the metadata the scanner reads
// (db_metadata and import.json, as grype lays them out) and nothing else. It
// returns the DB's build date.
func writeFakeDB(t *testing.T, cacheDir string) time.Time {
	t.Helper()
	dir := filepath.Join(cacheDir, "6")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "vulnerability.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	built := time.Now().Add(-time.Hour).UTC()
	for _, q := range []string{
		"CREATE TABLE `db_metadata` (`build_timestamp` datetime NOT NULL,`model` integer NOT NULL,`revision` integer NOT NULL,`addition` integer NOT NULL)",
		"INSERT INTO db_metadata VALUES ('" + built.Format("2006-01-02 15:04:05-07:00") + "', 6, 1, 10)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "import.json"), []byte(`{"digest":"xxh64:0123456789abcdef"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return built
}

func setup(t *testing.T, withDB bool, opts ...func(*Config)) (*Queue, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	built := writeFakeDB(t, filepath.Join(dir, "db"))
	bin := filepath.Join(dir, "grype")
	if !withDB {
		bin = filepath.Join(dir, "missing-grype")
	}
	if err := os.WriteFile(filepath.Join(dir, "grype"), []byte(fakeGrype), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "syft"), []byte(fakeSyft), 0o755); err != nil {
		t.Fatal(err)
	}
	// The report names the DB it was made with, like grype's own.
	raw, err := os.ReadFile("../grype/testdata/alpine312.json")
	if err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "report.json")
	raw = bytes.ReplaceAll(raw, []byte("2026-11-07T06:18:48Z"), []byte(built.Format(time.RFC3339)))
	if err := os.WriteFile(report, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_REPORT", report)
	t.Setenv("GRYPE_DB_CACHE_DIR", filepath.Join(dir, "db"))

	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sb, err := sboms.New(filepath.Join(dir, "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	sc := scanner.New(bin, filepath.Join(dir, "syft"), sb, st, log)
	sc.Init(context.Background())
	if _, err := sc.UpdateDB(context.Background(), 0); err != nil { // finds the fake DB
		t.Fatal(err)
	}
	cfg := Config{Path: filepath.Join(dir, "queue.db"), ScanWorkers: 2, Scheduler: true, DBUpdateAt: "03:00", SBOMs: sb}
	for _, o := range opts {
		o(&cfg)
	}
	q, err := Open(context.Background(), cfg, st, sc, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := q.Stop(ctx); err != nil {
			t.Errorf("stop queue: %v", err)
		}
	})
	return q, st
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestCentralScanIsQueuedOnce(t *testing.T) {
	q, _ := setup(t, false)
	ctx := context.Background()
	for i, want := range []bool{true, false} {
		got, err := q.EnqueueCentral(ctx, 42)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("insert %d: queued=%v, want %v", i, got, want)
		}
	}
	s, err := q.Stats(ctx)
	if err != nil || s.Queued != 1 {
		t.Fatalf("stats = %+v, %v", s, err)
	}
}

func TestSchedulerScansDueCentralTargets(t *testing.T) {
	q, st := setup(t, true)
	ctx := context.Background()
	c, err := st.CreateCentralTarget(ctx, store.CentralTarget{Ref: "alpine:3.12", HostName: "reg", IntervalMin: 60})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "central scan through the queue", func() bool {
		got, err := st.GetCentralTarget(ctx, c.ID)
		return err == nil && got.LastStatus == "ok"
	})
	// Its SBOM is kept, so a new DB re-matches it like an agent's.
	if ids, err := st.LiveSBOMTargets(ctx); err != nil || len(ids) != 1 {
		t.Fatalf("central target sboms = %v, %v; want one", ids, err)
	}
	// Finished, so the next run of the same target is not a duplicate.
	waitFor(t, "job completion", func() bool { s, _ := q.Stats(ctx); return s.Queued == 0 && s.Running == 0 })
	if ok, err := q.EnqueueCentral(ctx, c.ID); err != nil || !ok {
		t.Fatalf("re-queue after completion: queued=%v err=%v", ok, err)
	}
}

func TestScansWaitForTheFirstDB(t *testing.T) {
	q, st := setup(t, false) // grype missing: no DB, so the scan snoozes instead of failing
	ctx := context.Background()
	c, err := st.CreateCentralTarget(ctx, store.CentralTarget{Ref: "alpine:3.12", HostName: "reg", IntervalMin: 60})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	waitFor(t, "snoozed scan", func() bool {
		err := q.db.QueryRowContext(ctx, `SELECT state FROM river_job WHERE kind='central_scan'`).Scan(&state)
		return err == nil && state == "scheduled"
	})
	if got, _ := st.GetCentralTarget(ctx, c.ID); got.LastStatus != "" {
		t.Fatalf("scan ran without a DB: %q", got.LastStatus)
	}
}

func TestSubmittedSBOMIsMatchedAndKept(t *testing.T) {
	q, st := setup(t, true)
	ctx := context.Background()
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	m := store.IngestMeta{Host: "vm1", Kind: "vm", Target: "/", RunID: "r1", Source: "agent"}
	if _, err := q.SubmitSBOM(ctx, m, strings.NewReader(`{"artifacts":[]}`)); err != nil {
		t.Fatal(err)
	}
	var targetID int64
	waitFor(t, "matched SBOM stored for its target", func() bool {
		ids, err := st.LiveSBOMTargets(ctx)
		if err != nil || len(ids) != 1 {
			return false
		}
		targetID = ids[0]
		return true
	})
	sha, got, err := st.TargetSBOM(ctx, targetID)
	if err != nil || len(sha) != 64 || got.Host != "vm1" || got.Target != "/" {
		t.Fatalf("target sbom = %q %+v %v", sha, got, err)
	}
}

// grypeRuns counts the scans fakeGrype has answered.
func grypeRuns(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("FAKE_REPORT") + ".calls")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

func TestUnchangedSBOMIsNotMatchedAgain(t *testing.T) {
	q, st := setup(t, true)
	ctx := t.Context()
	match := func(target, sbom string, wantScans, wantGrype int) {
		t.Helper()
		sha, size, err := q.sboms.Put(strings.NewReader(sbom))
		if err != nil {
			t.Fatal(err)
		}
		m := store.IngestMeta{Host: "vm1", Kind: "vm", Target: target, RunID: "r", Source: "agent"}
		job := &river.Job[MatchSBOMArgs]{JobRow: &rivertype.JobRow{}, Args: MatchSBOMArgs{Host: m.Host, Target: m.Target, SHA256: sha, Size: size, Meta: m}}
		if err := (&matchSBOMWorker{q: q}).Work(ctx, job); err != nil {
			t.Fatal(err)
		}
		l, err := st.ListScans(ctx, store.ScanFilter{}, store.Page{})
		if err != nil || l.Total != wantScans {
			t.Fatalf("scans = %+v, %v; want %d", l, err, wantScans)
		}
		if n := grypeRuns(t); n != wantGrype {
			t.Fatalf("grype ran %d times, want %d", n, wantGrype)
		}
	}
	match("/", `{"artifacts":[]}`, 1, 1)
	match("/", `{"artifacts":[]}`, 2, 1) // recorded without grype
	match("/", `{"artifacts": []}`, 3, 2)

	// "Match again" and a new DB run grype on every SBOM, changed or not.
	ids, err := st.LiveSBOMTargets(ctx)
	if err != nil || len(ids) != 1 {
		t.Fatalf("targets = %v, %v", ids, err)
	}
	job := &river.Job[RematchArgs]{JobRow: &rivertype.JobRow{}, Args: RematchArgs{TargetID: ids[0]}}
	if err := (&rematchWorker{q: q}).Work(ctx, job); err != nil {
		t.Fatal(err)
	}
	if n := grypeRuns(t); n != 3 {
		t.Fatalf("grype ran %d times after a re-match, want 3", n)
	}

	// An upload that names no target is stored as "sbom".
	match("", `{"artifacts":[]}`, 5, 4)
	match("", `{"artifacts":[]}`, 6, 4)
}

// duringGrype runs work, and do while its grype is running.
func duringGrype(t *testing.T, work func() error, do func()) {
	t.Helper()
	hold, before := os.Getenv("FAKE_REPORT")+".hold", grypeRuns(t)
	if err := os.WriteFile(hold, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(hold)
	done := make(chan error, 1)
	go func() { done <- work() }()
	waitFor(t, "grype to run", func() bool { return grypeRuns(t) > before })
	do()
	os.Remove(hold)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// uploads submits SBOMs to a queue that is not started, so that a test decides
// when each is matched.
type uploads struct {
	t  *testing.T
	q  *Queue
	st *store.Store
}

func (u uploads) submit(run, sbom string) *river.Job[MatchSBOMArgs] {
	u.t.Helper()
	return u.submitTo("vm1", "/", run, sbom)
}

func (u uploads) submitTo(host, target, run, sbom string) *river.Job[MatchSBOMArgs] {
	u.t.Helper()
	m := store.IngestMeta{Host: host, Kind: "vm", Target: target, RunID: run, Source: "agent"}
	id, err := u.q.SubmitSBOM(u.t.Context(), m, strings.NewReader(sbom))
	if err != nil {
		u.t.Fatal(err)
	}
	row, err := u.q.client.JobGet(u.t.Context(), id)
	if err != nil {
		u.t.Fatal(err)
	}
	job := &river.Job[MatchSBOMArgs]{JobRow: row}
	if err := json.Unmarshal(row.EncodedArgs, &job.Args); err != nil {
		u.t.Fatal(err)
	}
	return job
}

func (u uploads) match(job *river.Job[MatchSBOMArgs]) error {
	return (&matchSBOMWorker{q: u.q}).Work(u.t.Context(), job)
}

func (u uploads) setState(job *river.Job[MatchSBOMArgs], state string) {
	u.t.Helper()
	if _, err := u.q.db.ExecContext(u.t.Context(), `UPDATE river_job SET state=?,
		finalized_at=CASE WHEN ? IN ('completed','discarded') THEN CURRENT_TIMESTAMP END WHERE id=?`, state, state, job.ID); err != nil {
		u.t.Fatal(err)
	}
}

// stored returns the SHA of the target's SBOM, "" when it has none.
func (u uploads) stored() string {
	u.t.Helper()
	ids, err := u.st.LiveSBOMTargets(u.t.Context())
	if err != nil || len(ids) > 1 {
		u.t.Fatalf("targets = %v, %v", ids, err)
	}
	if len(ids) == 0 {
		return ""
	}
	sha, _, err := u.st.TargetSBOM(u.t.Context(), ids[0])
	if err != nil {
		u.t.Fatal(err)
	}
	return sha
}

const olderSBOM, newerSBOM = `{"artifacts":[]}`, `{"artifacts": []}`

func TestOlderUploadDoesNotReplaceANewerOne(t *testing.T) {
	for state, wantOlder := range map[string]bool{
		"completed": false,
		"running":   false,
		"available": true, // it will replace this one later
		"retryable": true,
		"discarded": true, // it never will
	} {
		t.Run("newer "+state, func(t *testing.T) {
			q, st := setup(t, true)
			u := uploads{t, q, st}
			older, newer := u.submit("r1", olderSBOM), u.submit("r2", newerSBOM)
			if state == "completed" {
				if err := u.match(newer); err != nil {
					t.Fatal(err)
				}
			}
			before := grypeRuns(t)
			u.setState(newer, state)
			if err := u.match(older); err != nil {
				t.Fatal(err)
			}
			if got := u.stored() == older.Args.SHA256; got != wantOlder {
				t.Errorf("older upload stored = %v, want %v", got, wantOlder)
			}
			if got := grypeRuns(t) > before; got != wantOlder {
				t.Errorf("grype ran = %v, want %v", got, wantOlder)
			}
		})
	}

	t.Run("newer matched while the older one is", func(t *testing.T) {
		q, st := setup(t, true)
		u := uploads{t, q, st}
		older, newer := u.submit("r1", olderSBOM), u.submit("r2", newerSBOM)
		duringGrype(t, func() error { return u.match(older) }, func() { u.setState(newer, "running") })
		if got := u.stored(); got != "" {
			t.Fatalf("stored = %q, want nothing yet", got)
		}
		if err := u.match(newer); err != nil {
			t.Fatal(err)
		}
		if got := u.stored(); got != newer.Args.SHA256 {
			t.Fatalf("stored = %q, want the newer upload", got)
		}
	})
}

func TestUploadDoesNotBringBackADeletedHost(t *testing.T) {
	q, st := setup(t, true)
	ctx := t.Context()
	u := uploads{t, q, st}
	list := func() []store.HostRow {
		t.Helper()
		l, err := st.ListHosts(ctx, store.HostFilter{}, store.Page{})
		if err != nil {
			t.Fatal(err)
		}
		return l.Items
	}
	if err := u.match(u.submit("r1", olderSBOM)); err != nil || len(list()) != 1 { // a new host is created
		t.Fatalf("hosts = %+v, %v", list(), err)
	}
	remove := func() {
		t.Helper()
		if err := st.DeleteHost(ctx, list()[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	queued := u.submit("r2", newerSBOM)
	duringGrype(t, func() error { return u.match(queued) }, remove)
	if l := list(); len(l) != 0 {
		t.Fatalf("hosts = %+v after a deletion, want none", l)
	}

	// Added again under the same name (SQLite gives it the same ID): the old
	// host's upload is not taken for its own.
	queued.Args.HostSince = "2026-01-01T00:00:00Z"
	again := u.submit("r3", olderSBOM)
	if err := u.match(again); err != nil {
		t.Fatal(err)
	}
	if err := u.match(queued); err != nil {
		t.Fatal(err)
	}
	if got := u.stored(); got != again.Args.SHA256 {
		t.Fatalf("stored = %q, want the new host's upload", got)
	}
}

func TestUnchangedCentralScanIsNotMatchedAgain(t *testing.T) {
	q, st := setup(t, true)
	ctx := t.Context()
	c, err := st.CreateCentralTarget(ctx, store.CentralTarget{Ref: "alpine:3.20", HostName: "reg", IntervalMin: 60})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := q.sc.ScanCentral(ctx, c.ID); err != nil {
			t.Fatal(err)
		}
	}
	l, err := st.ListScans(ctx, store.ScanFilter{}, store.Page{})
	if err != nil || l.Total != 2 {
		t.Fatalf("scans = %+v, %v; want 2", l, err)
	}
	if n := grypeRuns(t); n != 1 {
		t.Fatalf("grype ran %d times, want 1", n)
	}
}

// A scan can take minutes. An image removed meanwhile must not come back,
// whether the scan then succeeds or fails, and the scan must not write to
// whatever took its host name or its ID since.
func TestCentralTargetRemovedDuringItsScan(t *testing.T) {
	for end, script := range map[string]string{"succeeds": strings.TrimPrefix(fakeSyft, "#!/bin/sh\n"), "fails": "exit 1\n"} {
		// run scans an image and calls meanwhile once it was removed.
		run := func(t *testing.T, meanwhile func(st *store.Store)) *store.Store {
			q, st := setup(t, true)
			ctx := t.Context()
			dir := filepath.Dir(os.Getenv("FAKE_REPORT"))
			started, resume := filepath.Join(dir, "started"), filepath.Join(dir, "resume")
			syft := fmt.Sprintf("#!/bin/sh\ntouch %s\nwhile [ ! -e %s ]; do sleep 0.02; done\n%s", started, resume, script)
			if err := os.WriteFile(filepath.Join(dir, "syft"), []byte(syft), 0o755); err != nil {
				t.Fatal(err)
			}
			c, err := st.CreateCentralTarget(ctx, store.CentralTarget{Ref: "alpine:3.20", HostName: "reg", IntervalMin: 60})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- q.sc.ScanCentral(ctx, c.ID) }()
			waitFor(t, "the scan to start", func() bool { _, err := os.Stat(started); return err == nil })
			if err := st.DeleteCentralTarget(ctx, c.ID); err != nil {
				t.Fatal(err)
			}
			meanwhile(st)
			if err := os.WriteFile(resume, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil { // an error would make the queue try again
				t.Errorf("scan of a removed image: %v", err)
			}
			return st
		}
		hosts := func(t *testing.T, st *store.Store) []store.HostRow {
			t.Helper()
			l, err := st.ListHosts(t.Context(), store.HostFilter{}, store.Page{})
			if err != nil {
				t.Fatal(err)
			}
			return l.Items
		}

		t.Run(end, func(t *testing.T) {
			if got := hosts(t, run(t, func(*store.Store) {})); len(got) != 0 {
				t.Errorf("hosts = %+v; want none", got)
			}
		})
		t.Run(end+" after an agent took the name", func(t *testing.T) {
			var cred string
			st := run(t, func(st *store.Store) {
				_, tok, err := st.CreateToken(t.Context(), "lab", time.Hour, 0)
				if err == nil {
					cred, err = st.Enroll(t.Context(), tok, "reg", "")
				}
				if err == nil {
					_, err = st.Heartbeat(t.Context(), store.IngestMeta{Host: "reg", Kind: "vm"})
				}
				if err != nil {
					t.Fatal(err)
				}
			})
			if got := hosts(t, st); len(got) != 1 || got[0].Kind != "vm" || got[0].Targets != 0 {
				t.Errorf("hosts = %+v; want the agent's, as it was", got)
			}
			if _, err := st.VerifyCredential(t.Context(), cred, ""); err != nil {
				t.Errorf("agent credential: %v", err)
			}
		})
		t.Run(end+" after it was added again to another group", func(t *testing.T) {
			var again *store.CentralTarget
			st := run(t, func(st *store.Store) {
				var err error
				if again, err = st.CreateCentralTarget(t.Context(), store.CentralTarget{Ref: "alpine:3.20", HostName: "reg", Group: "prod", IntervalMin: 60}); err != nil {
					t.Fatal(err)
				}
			})
			if got := hosts(t, st); len(got) != 0 { // the next scan creates it, in the new group
				t.Errorf("hosts = %+v; want none", got)
			}
			if c, err := st.GetCentralTarget(t.Context(), again.ID); err != nil || c.LastStatus != "" {
				t.Errorf("%s = %+v, %v; want not scanned yet", again.Ref, c, err)
			}
		})
		t.Run(end+" after another image took the ID", func(t *testing.T) {
			var other *store.CentralTarget
			st := run(t, func(st *store.Store) {
				var err error
				if other, err = st.CreateCentralTarget(t.Context(), store.CentralTarget{Ref: "nginx:1.27", HostName: "reg", IntervalMin: 60}); err != nil {
					t.Fatal(err)
				}
			})
			if got := hosts(t, st); len(got) != 0 {
				t.Errorf("hosts = %+v; want none", got)
			}
			if c, err := st.GetCentralTarget(t.Context(), other.ID); err != nil || c.LastStatus != "" {
				t.Errorf("%s = %+v, %v; want not scanned yet", other.Ref, c, err)
			}
		})
	}
}

func TestIndexPackagesFromUpload(t *testing.T) {
	q, st := setup(t, true)
	ctx := t.Context()
	events, cancel := q.client.Subscribe(river.EventKindJobCompleted, river.EventKindJobFailed)
	defer cancel()
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	m := store.IngestMeta{Host: "vm1", Target: "/"}
	doc := `{"artifacts":[{"name":"lib","version":"2","type":"deb","locations":[{"path":"/lib"}]}]}`
	if _, err := q.SubmitSBOM(ctx, m, strings.NewReader(doc)); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(15 * time.Second)
	for {
		select {
		case event := <-events:
			if event.Job.Kind != (IndexPackagesArgs{}).Kind() {
				continue
			}
			if event.Kind != river.EventKindJobCompleted || event.Job.Queue != QueueIndex || event.Job.MaxAttempts != 3 {
				t.Fatalf("index job: %s queue=%s maxAttempts=%d", event.Kind, event.Job.Queue, event.Job.MaxAttempts)
			}
			got, err := st.ListPackages(ctx, store.PackageFilter{}, store.Page{})
			if err != nil || got.IndexStatus.Indexed != 1 || len(got.Items) != 1 ||
				got.Items[0].Name != "lib" || len(got.Items[0].Targets) != 1 || got.Items[0].Targets[0].Location != "/lib" {
				t.Fatalf("inventory = %+v, %v", got, err)
			}
			return
		case <-timeout:
			t.Fatal("no index job after matching uploaded SBOM")
		}
	}
}

func TestCentralScanQueuesStoredSBOMForIndexing(t *testing.T) {
	q, st := setup(t, true)
	ctx := t.Context()
	q.sc.OnSBOMStored(q.EnqueueIndexPackages)
	c, err := st.CreateCentralTarget(ctx, store.CentralTarget{Ref: "alpine:3.20", HostName: "reg", IntervalMin: 60})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.sc.ScanCentral(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	pending, err := st.PendingPackageTargets(ctx, 1)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %v, %v", pending, err)
	}
	var n int
	err = q.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM river_job WHERE queue='index' AND kind='index_packages'
		AND json_extract(args,'$.target_id')=? AND json_extract(args,'$.sha256')=?`,
		pending[0].TargetID, pending[0].SHA256).Scan(&n)
	if err != nil || n != 1 {
		t.Fatalf("matching index jobs = %d, %v", n, err)
	}
}

func TestPackageBackfillAndParseFailure(t *testing.T) {
	q, st := setup(t, true)
	ctx := t.Context()
	sha, size, err := q.sboms.Put(strings.NewReader(`{"artifacts":[`))
	if err != nil {
		t.Fatal(err)
	}
	var first int64
	for i := range 26 {
		m := store.IngestMeta{Host: "vm1", Target: string(rune('a' + i))}
		res, err := st.IngestReport(ctx, m, &grype.Report{})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = res.TargetID
		}
		if err := st.SetTargetSBOM(ctx, res.TargetID, sha, size, m); err != nil {
			t.Fatal(err)
		}
	}
	backfill := func(want int) {
		t.Helper()
		if err := (&packageBackfillWorker{q: q}).Work(ctx, &river.Job[PackageBackfillArgs]{}); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := q.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM river_job WHERE queue='index'`).Scan(&n); err != nil || n != want {
			t.Fatalf("queued = %d, %v; want %d", n, err, want)
		}
	}
	backfill(25)
	backfill(25) // Pending jobs are unique even across backfill runs.
	job := &river.Job[IndexPackagesArgs]{Args: IndexPackagesArgs{TargetID: first, SHA256: sha}}
	if err := (&indexPackagesWorker{q: q}).Work(ctx, job); err != nil {
		t.Fatalf("parse failure should not trigger a retry: %v", err)
	}
	if got, err := st.PackageIndexStatus(ctx); err != nil || got.Failed != 1 || got.Pending != 25 {
		t.Fatalf("index status = %+v, %v", got, err)
	}
	backfill(26) // Skip the failed target and pick up the last pending one.
}

func TestSubmitSBOMIgnoresIndexBacklog(t *testing.T) {
	q, _ := setup(t, true, func(cfg *Config) { cfg.MaxQueued = 1 })
	ctx := t.Context()
	for _, args := range []river.JobArgs{IndexPackagesArgs{TargetID: 1, SHA256: "abc"}, PackageBackfillArgs{}} {
		if _, err := q.client.Insert(ctx, args, nil); err != nil {
			t.Fatal(err)
		}
	}
	m := store.IngestMeta{Host: "vm1"}
	if _, err := q.SubmitSBOM(ctx, m, strings.NewReader(`{"artifacts":[]}`)); err != nil {
		t.Fatalf("non-scan jobs blocked an upload: %v", err)
	}
	if _, err := q.SubmitSBOM(ctx, m, strings.NewReader(`{"artifacts":[{}]}`)); !errors.Is(err, ErrBusy) {
		t.Fatalf("scan backlog: got %v, want ErrBusy", err)
	}
}

func TestSubmitSBOMRefusesWhenTheDiskIsFull(t *testing.T) {
	q, _ := setup(t, true)
	q.cfg.MinFreeBytes = 1 << 62
	_, err := q.SubmitSBOM(context.Background(), store.IngestMeta{Host: "vm1"}, strings.NewReader("{}"))
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v, want ErrBusy", err)
	}
}

func TestRematchUsesTheStoredSBOMAndLeavesTheHostAlone(t *testing.T) {
	q, st := setup(t, true)
	ctx := context.Background()
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	m := store.IngestMeta{Host: "vm1", Kind: "vm", Target: "/", RunID: "r1", Source: "agent",
		OS: "Debian 12", Arch: "x86_64", IP: "192.0.2.1", AgentVersion: "1.0.0", IntervalSec: 3600}
	if _, err := q.SubmitSBOM(ctx, m, strings.NewReader(`{"artifacts":[]}`)); err != nil {
		t.Fatal(err)
	}
	scans := func() int {
		l, err := st.ListScans(ctx, store.ScanFilter{}, store.Page{})
		if err != nil {
			return -1
		}
		return l.Total
	}
	waitFor(t, "first match", func() bool { ids, _ := st.LiveSBOMTargets(ctx); return len(ids) == 1 })
	host := func() store.HostRow {
		l, err := st.ListHosts(ctx, store.HostFilter{}, store.Page{})
		if err != nil || len(l.Items) != 1 {
			t.Fatalf("hosts: %v %v", l, err)
		}
		return l.Items[0]
	}
	// The host changed since: its later runs skipped the unchanged image.
	if _, err := st.Heartbeat(ctx, store.IngestMeta{Host: "vm1", Kind: "docker", OS: "Debian 13", Arch: "aarch64", IP: "192.0.2.2",
		HostFacts: true, AgentVersion: "2.0.0", IntervalSec: 86400}); err != nil {
		t.Fatal(err)
	}
	before := host()
	time.Sleep(1100 * time.Millisecond) // last_seen has second precision

	n, err := q.EnqueueRematches(ctx)
	if err != nil || n != 1 {
		t.Fatalf("queued %d re-matches, err %v; want 1", n, err)
	}
	waitFor(t, "re-match scan", func() bool { return scans() == 2 })
	waitFor(t, "last re-match in stats", func() bool {
		st, err := q.Stats(ctx)
		_, perr := time.Parse(time.RFC3339, st.LastRematch)
		return err == nil && perr == nil && st.Rematching == 0
	})
	if after := host(); !reflect.DeepEqual(after, before) {
		t.Fatalf("re-match changed the host from %+v to %+v", before, after)
	}
}

func TestEOLRefresh(t *testing.T) {
	ctx := t.Context()
	var fail bool
	q, st := setup(t, true, func(c *Config) {
		c.FetchEOL = func(context.Context) ([]eol.Cycle, error) {
			if fail {
				return nil, errors.New("feed unavailable")
			}
			return []eol.Cycle{{Product: "debian", Cycle: "12", FetchedAt: "2026-12-12T14:00:00Z"}}, nil
		}
	})
	if !q.EOLCheckEnabled() || (EOLUpdateArgs{}).InsertOpts().Queue != QueueDB {
		t.Fatal("EOL job not configured on DB queue")
	}
	w := &eolUpdateWorker{q: q}
	if err := w.Work(ctx, nil); err != nil {
		t.Fatal(err)
	}
	fail = true
	if err := w.Work(ctx, nil); err == nil {
		t.Fatal("expected failed refresh")
	}
	events, err := st.ListEvents(ctx, store.EventFilter{Level: []string{"warn"}, Q: "EOL refresh"}, store.Page{})
	if err != nil || events.Total != 1 {
		t.Fatalf("warnings: %+v, %v", events, err)
	}
	q.cfg.FetchEOL = nil
	if err := w.Work(ctx, nil); err != nil {
		t.Fatalf("disabled worker: %v", err)
	}
	m, fetched, n, err := st.EOLCycleMap(ctx)
	if err != nil || n != 1 || fetched != "2026-12-12T14:00:00Z" || m["debian|12"].Cycle != "12" {
		t.Fatalf("lost good cache: %+v, %v", m, err)
	}
}

// TestNotifyWorkersWiring runs the notify workers against a real notifier
// and store without starting the queue.
func TestNotifyWorkersWiring(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)
	q, st := setup(t, true)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	nt, err := notify.New(notify.Config{URL: ts.URL, MinSeverity: "Critical", Operational: true, Digest: "daily"},
		st, log)
	if err != nil {
		t.Fatal(err)
	}
	q.cfg.Notifier = nt
	ctx := context.Background()
	if _, err := st.IngestReport(ctx, store.IngestMeta{Host: "vm-1"}, reportFixture(t)); err != nil {
		t.Fatal(err)
	}
	if err := (&notifyFlushWorker{q: q}).Work(ctx, &river.Job[NotifyFlushArgs]{}); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("webhook calls = %d, want 1", got)
	}
	if err := (&opCheckWorker{q: q}).Work(ctx, &river.Job[OpCheckArgs]{}); err != nil {
		t.Fatal(err)
	}
	if err := (&digestWorker{q: q}).Work(ctx, &river.Job[DigestArgs]{JobRow: &rivertype.JobRow{CreatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 { // flush + digest; host is ok, no op alert
		t.Fatalf("webhook calls = %d, want 2", got)
	}
	// The DB update's terminal failure alerts once through the error handler.
	h := &errorHandler{st: st, log: log, nt: nt}
	row := &rivertype.JobRow{Kind: "db_update", Attempt: 5, MaxAttempts: 5}
	h.HandleError(ctx, row, errors.New("download failed"))
	h.HandleError(ctx, row, errors.New("download failed"))
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("webhook calls = %d, want 3", got)
	}
}

func reportFixture(t *testing.T) *grype.Report {
	t.Helper()
	f, err := os.Open("../grype/testdata/alpine312.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := grype.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestWeeklyAt(t *testing.T) {
	sched, err := WeeklyAt("07:30")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-11-09 is a Monday; the next weekly run after Sunday is Monday 07:30.
	from := time.Date(2026, 11, 8, 4, 0, 0, 0, time.Local)
	if got, want := sched.Next(from), time.Date(2026, 11, 9, 7, 30, 0, 0, time.Local); !got.Equal(want) {
		t.Fatalf("next = %s, want %s", got, want)
	}
	if _, err := WeeklyAt("x"); err == nil {
		t.Error("WeeklyAt accepted garbage")
	}
}

func TestDailyAt(t *testing.T) {
	sched, err := DailyAt("03:30")
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 11, 8, 4, 0, 0, 0, time.Local)
	if got, want := sched.Next(from), time.Date(2026, 11, 9, 3, 30, 0, 0, time.Local); !got.Equal(want) {
		t.Fatalf("next = %s, want %s", got, want)
	}
	for _, bad := range []string{"", "3", "25:00", "03:60", "* * * * *"} {
		if _, err := DailyAt(bad); err == nil {
			t.Errorf("DailyAt(%q) accepted", bad)
		}
	}
}

func TestRematchAllWorkerAndHandlePanic(t *testing.T) {
	q, st := setup(t, true)
	ctx := t.Context()

	if opts := (RematchAllArgs{}).InsertOpts(); opts.Queue != QueueMaint || opts.MaxAttempts != 10 || !opts.UniqueOpts.ByArgs {
		t.Fatalf("RematchAllArgs.InsertOpts = %+v", opts)
	}
	w := &rematchAllWorker{q: q}
	if err := w.Work(ctx, &river.Job[RematchAllArgs]{}); err != nil {
		t.Fatalf("empty rematchAllWorker: %v", err)
	}
	evs, err := st.ListEvents(ctx, store.EventFilter{Q: "re-matching"}, store.Page{Size: 10})
	if err != nil || evs.Total != 0 {
		t.Fatalf("events with no targets = %+v, err=%v", evs, err)
	}

	res, err := st.IngestReport(ctx, store.IngestMeta{Host: "vm-r", Target: "/"}, reportFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	sha, sz, err := q.sboms.Put(strings.NewReader(`{"artifacts":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTargetSBOM(ctx, res.TargetID, sha, sz, store.IngestMeta{Host: "vm-r", Target: "/"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Work(ctx, &river.Job[RematchAllArgs]{}); err != nil {
		t.Fatalf("rematchAllWorker with target: %v", err)
	}
	stats, err := q.Stats(ctx)
	if err != nil || stats.Rematching != 1 {
		t.Fatalf("stats after rematchAllWorker = %+v, err=%v", stats, err)
	}
	evs, err = st.ListEvents(ctx, store.EventFilter{Q: "re-matching 1 targets"}, store.Page{Size: 10})
	if err != nil || evs.Total != 1 {
		t.Fatalf("rematch event = %+v, err=%v", evs, err)
	}

	var buf strings.Builder
	h := &errorHandler{st: st, log: slog.New(slog.NewTextHandler(&buf, nil))}
	if got := h.HandlePanic(ctx, &rivertype.JobRow{Kind: "scan", ID: 42}, "boom", "stack"); got != nil {
		t.Fatalf("HandlePanic returned %+v, want nil", got)
	}
	if !strings.Contains(buf.String(), "job panicked") || !strings.Contains(buf.String(), "boom") {
		t.Fatalf("HandlePanic log = %q", buf.String())
	}
}

func TestWorkerInsertOptsAndTimeouts(t *testing.T) {
	q, _ := setup(t, false)
	ctx := t.Context()

	if o := (NotifyFlushArgs{}).InsertOpts(); o.Queue != QueueMaint || o.MaxAttempts != 3 || !o.UniqueOpts.ByArgs {
		t.Errorf("NotifyFlushArgs.InsertOpts = %+v", o)
	}
	if o := (OpCheckArgs{}).InsertOpts(); o.Queue != QueueMaint || o.MaxAttempts != 2 || !o.UniqueOpts.ByArgs {
		t.Errorf("OpCheckArgs.InsertOpts = %+v", o)
	}
	if o := (DigestArgs{}).InsertOpts(); o.Queue != QueueMaint || o.MaxAttempts != 2 || !o.UniqueOpts.ByArgs {
		t.Errorf("DigestArgs.InsertOpts = %+v", o)
	}
	if got := (&notifyFlushWorker{q: q}).Timeout(nil); got != 2*time.Minute {
		t.Errorf("notifyFlushWorker.Timeout = %v", got)
	}
	if got := (&opCheckWorker{q: q}).Timeout(nil); got != 5*time.Minute {
		t.Errorf("opCheckWorker.Timeout = %v", got)
	}
	if got := (&digestWorker{q: q}).Timeout(nil); got != 2*time.Minute {
		t.Errorf("digestWorker.Timeout = %v", got)
	}
	if got := (&eolUpdateWorker{q: q}).Timeout(nil); got != 5*time.Minute {
		t.Errorf("eolUpdateWorker.Timeout = %v", got)
	}
	// Notification workers no-op cleanly when Notifier is nil.
	if err := (&notifyFlushWorker{q: q}).Work(ctx, &river.Job[NotifyFlushArgs]{}); err != nil {
		t.Errorf("notifyFlushWorker nil notifier: %v", err)
	}
	if err := (&opCheckWorker{q: q}).Work(ctx, &river.Job[OpCheckArgs]{}); err != nil {
		t.Errorf("opCheckWorker nil notifier: %v", err)
	}
	if err := (&digestWorker{q: q}).Work(ctx, &river.Job[DigestArgs]{JobRow: &rivertype.JobRow{CreatedAt: time.Now()}}); err != nil {
		t.Errorf("digestWorker nil notifier: %v", err)
	}
}

func TestDBUpdateWorkerRetryQueuesRematch(t *testing.T) {
	q, _ := setup(t, true)
	ctx := t.Context()
	w := &dbUpdateWorker{q: q}

	count := func() int {
		t.Helper()
		var n int
		if err := q.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM river_job WHERE kind='rematch_all'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// First attempt with no DB update (fakeGrype returns updateAvailable:false) skips re-matching.
	if err := w.Work(ctx, &river.Job[DBUpdateArgs]{JobRow: &rivertype.JobRow{Attempt: 1}}); err != nil {
		t.Fatalf("attempt 1: %v", err)
	}
	if got := count(); got != 0 {
		t.Fatalf("rematch_all jobs after attempt 1 = %d, want 0", got)
	}

	// A retry still queues rematch_all because an earlier failed attempt may have swapped the DB.
	if err := w.Work(ctx, &river.Job[DBUpdateArgs]{JobRow: &rivertype.JobRow{Attempt: 2}}); err != nil {
		t.Fatalf("attempt 2: %v", err)
	}
	if got := count(); got != 1 {
		t.Fatalf("rematch_all jobs after retry attempt 2 = %d, want 1", got)
	}
}

func TestDBUpdateWorkerUpdateQueuesRematch(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	writeFakeDB(t, dbDir)
	nextDir := filepath.Join(dir, "next")
	writeFakeDB(t, nextDir)

	updatingGrype := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"version) echo '{\"version\":\"0.0.0-fake\"}' ;;\n" +
		"db) case \"$2\" in\n" +
		"  check) echo '{\"updateAvailable\":true}' ;;\n" +
		"  update) mkdir -p \"$GRYPE_DB_CACHE_DIR\" && cp -r " + nextDir + "/6 \"$GRYPE_DB_CACHE_DIR/6\" ;;\n" +
		"  esac ;;\n" +
		"esac\n"
	bin := filepath.Join(dir, "grype")
	if err := os.WriteFile(bin, []byte(updatingGrype), 0o755); err != nil {
		t.Fatal(err)
	}
	syftBin := filepath.Join(dir, "syft")
	if err := os.WriteFile(syftBin, []byte(fakeSyft), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRYPE_DB_CACHE_DIR", dbDir)

	ctx := t.Context()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sb, err := sboms.New(filepath.Join(dir, "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc := scanner.New(bin, syftBin, sb, st, log)
	sc.Init(ctx)
	q, err := Open(ctx, Config{Path: filepath.Join(dir, "queue.db"), ScanWorkers: 1, DBUpdateAt: "03:00", SBOMs: sb}, st, sc, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := q.Stop(stopCtx); err != nil {
			t.Errorf("stop queue: %v", err)
		}
	})

	count := func() int {
		t.Helper()
		var n int
		if err := q.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM river_job WHERE kind='rematch_all'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	w := &dbUpdateWorker{q: q}
	if err := w.Work(ctx, &river.Job[DBUpdateArgs]{JobRow: &rivertype.JobRow{Attempt: 1}}); err != nil {
		t.Fatalf("attempt 1 with update: %v", err)
	}
	if got := count(); got != 1 {
		t.Fatalf("rematch_all jobs after attempt 1 update = %d, want 1", got)
	}
	// Deduplicated while the first rematch_all is still pending.
	if err := w.Work(ctx, &river.Job[DBUpdateArgs]{JobRow: &rivertype.JobRow{Attempt: 2}}); err != nil {
		t.Fatalf("attempt 2: %v", err)
	}
	if got := count(); got != 1 {
		t.Fatalf("rematch_all jobs after retry while pending = %d, want 1", got)
	}
}

func TestQueueOpenPragmasAndURIEncoding(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "queue #1 %20?q")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sb, err := sboms.New(filepath.Join(t.TempDir(), "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc := scanner.New("", "", sb, st, log)
	qPath := filepath.Join(dir, "queue.db")
	q, err := Open(ctx, Config{Path: qPath, ScanWorkers: 1, DBUpdateAt: "03:00", SBOMs: sb}, st, sc, log)
	if err != nil {
		t.Fatalf("Open(%q): %v", qPath, err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Stop(stopCtx)
	})
	if _, err := os.Stat(qPath); err != nil {
		t.Fatalf("queue db not created at exact URI-encoded path %q: %v", qPath, err)
	}

	var mode string
	var busy, fk, syncMode, tempStore, cacheSize int
	if err := q.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("queue journal_mode = %q (%v), want wal", mode, err)
	}
	if err := q.db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 10000 {
		t.Fatalf("queue busy_timeout = %d (%v), want 10000", busy, err)
	}
	if err := q.db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("queue foreign_keys = %d (%v), want 1", fk, err)
	}
	if err := q.db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil || syncMode != 1 {
		t.Fatalf("queue synchronous = %d (%v), want 1", syncMode, err)
	}
	if err := q.db.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&tempStore); err != nil || tempStore != 2 {
		t.Fatalf("queue temp_store = %d (%v), want 2", tempStore, err)
	}
	if err := q.db.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cacheSize); err != nil || cacheSize != -8000 {
		t.Fatalf("queue cache_size = %d (%v), want -8000", cacheSize, err)
	}
}

func TestQueueStopOptimizesAndCheckpointsWAL(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sb, err := sboms.New(filepath.Join(dir, "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc := scanner.New("", "", sb, st, log)
	qPath := filepath.Join(dir, "queue.db")
	q, err := Open(ctx, Config{Path: qPath, ScanWorkers: 1, DBUpdateAt: "03:00", SBOMs: sb}, st, sc, log)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.EnqueueRematchAll(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Stats(ctx); err != nil {
		t.Fatal(err)
	}
	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := q.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if info, err := os.Stat(qPath + "-wal"); err == nil && info.Size() > 0 {
		t.Fatalf("queue WAL file not truncated on Stop: %d bytes", info.Size())
	}
	qDSN, err := queueDSN(qPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", qDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var statRows int
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_stat1`).Scan(&statRows); err != nil || statRows == 0 {
		t.Fatalf("expected PRAGMA optimize on Queue.Stop to populate sqlite_stat1: rows=%d err=%v", statRows, err)
	}
}

func TestQueueOpenRelativePath(t *testing.T) {
	ctx := t.Context()
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("data", 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sb, err := sboms.New(filepath.Join(t.TempDir(), "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc := scanner.New("", "", sb, st, log)
	q, err := Open(ctx, Config{Path: filepath.Join("data", "queue.db"), ScanWorkers: 1, DBUpdateAt: "03:00", SBOMs: sb}, st, sc, log)
	if err != nil {
		t.Fatalf("Open(relative queue path): %v", err)
	}
	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := q.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestInsertManyUniqueWithPendingStates(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sb, err := sboms.New(filepath.Join(t.TempDir(), "sboms"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sc := scanner.New("", "", sb, st, log)
	q, err := Open(ctx, Config{Path: filepath.Join(t.TempDir(), "queue.db"), ScanWorkers: 1, DBUpdateAt: "03:00", SBOMs: sb}, st, sc, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Stop(stopCtx)
	})

	// 1. In-batch duplicates are deduplicated before InsertMany.
	if n, err := q.insertRematches(ctx, []int64{10, 20, 10}); err != nil || n != 2 {
		t.Fatalf("insertRematches(first) = (%d, %v), want (2, nil)", n, err)
	}

	// 2. Overlapping batch with already-pending jobs + a brand-new job must skip
	// existing pending duplicates via ByState: pendingStates without aborting the batch.
	res, err := q.client.InsertMany(ctx, []river.InsertManyParams{
		{Args: RematchArgs{TargetID: 10}}, // already pending
		{Args: RematchArgs{TargetID: 30}}, // new
	})
	if err != nil {
		t.Fatalf("InsertMany overlapping pendingStates batch: %v", err)
	}
	if len(res) != 2 || !res[0].UniqueSkippedAsDuplicate || res[1].UniqueSkippedAsDuplicate {
		t.Fatalf("InsertMany results = [%+v, %+v], want [skipped=true, skipped=false]", res[0], res[1])
	}

	// 3. Same check for ImageCheckArgs fan-out helper with in-batch and cross-batch duplicates.
	// Overlapping batch returns only the newly inserted count (1), not skipped duplicates.
	if n, err := q.insertImageChecks(ctx, []string{"docker.io/library/nginx", "docker.io/library/nginx", "docker.io/library/alpine"}); err != nil || n != 2 {
		t.Fatalf("insertImageChecks(first) = (%d, %v), want (2, nil)", n, err)
	}
	if n, err := q.insertImageChecks(ctx, []string{"docker.io/library/nginx", "docker.io/library/redis"}); err != nil || n != 1 {
		t.Fatalf("insertImageChecks(overlap) = (%d, %v), want (1, nil)", n, err)
	}
	var imgJobs int
	if err := q.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM river_job WHERE kind = 'image_check'`).Scan(&imgJobs); err != nil || imgJobs != 3 {
		t.Fatalf("image_check rows = %d (err %v), want 3 (nginx, alpine, redis)", imgJobs, err)
	}

	// 4. Multi-chunk batch (> insertBatchSize) inserts cleanly and accurately counts new vs skipped.
	big := make([]int64, 650)
	for i := range big {
		big[i] = int64(1000 + i)
	}
	if n, err := q.insertRematches(ctx, big); err != nil || n != 650 {
		t.Fatalf("insertRematches(650) = (%d, %v), want (650, nil)", n, err)
	}
	overlap := make([]int64, 60)
	for i := range 50 {
		overlap[i] = int64(1000 + i) // already pending
	}
	for i := range 10 {
		overlap[50+i] = int64(2000 + i) // new
	}
	if n, err := q.insertRematches(ctx, overlap); err != nil || n != 10 {
		t.Fatalf("insertRematches(overlap 50+10) = (%d, %v), want (10, nil)", n, err)
	}
}
