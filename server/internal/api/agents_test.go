package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/coronas2k/labwarden/agent"
	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/sboms"
	"github.com/coronas2k/labwarden/server/internal/scanner"
	"github.com/coronas2k/labwarden/server/internal/store"
)

func postAgent(t *testing.T, ts *httptest.Server, tok, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestEnrollOverHTTP(t *testing.T) {
	ts, _ := newTestServer(t)
	code, out := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"vm-1"}`)
	cred, _ := out["credential"].(string)
	if code != http.StatusCreated || len(cred) < 40 || out["host"] != "vm-1" {
		t.Fatalf("enroll: status %d, body %v", code, out)
	}
	if code, _ := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"vm-1"}`); code != http.StatusConflict {
		t.Errorf("second enrollment of the same host: status %d, want 409", code)
	}
	if code, _ := postAgent(t, ts, "vxe_not_a_token_0000000000", "/api/v1/ingest/enroll", `{"host":"vm-2"}`); code != http.StatusUnauthorized {
		t.Errorf("unknown enrollment token: status %d, want 401", code)
	}
	if code, _ := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"-bad host"}`); code != http.StatusBadRequest {
		t.Errorf("bad host name: status %d, want 400", code)
	}
	// The credential cannot enroll further hosts.
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/enroll", `{"host":"vm-3"}`); code != http.StatusUnauthorized {
		t.Errorf("credential used to enroll: status %d, want 401", code)
	}
	run := `{"host":"vm-1","run_id":"r1","status":"started"}`
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", run); code != http.StatusAccepted {
		t.Errorf("run with the host's credential: status %d, want 202", code)
	}
}

// Sent but empty, a host fact is not known and clears the stored one; left
// out, it stays.
func TestRunHostFacts(t *testing.T) {
	ts, st := newTestServer(t)
	_, out := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"dock-1"}`)
	cred, _ := out["credential"].(string)
	for _, c := range []struct{ facts, os, ip string }{
		{`,"os":"Alpine Linux v3.25","ip":"172.18.0.3"`, "Alpine Linux v3.25", "172.18.0.3"},
		{``, "Alpine Linux v3.25", "172.18.0.3"},
		{`,"os":"Debian GNU/Linux 13 (trixie)","ip":""`, "Debian GNU/Linux 13 (trixie)", ""},
	} {
		body := `{"host":"dock-1","kind":"docker","run_id":"r1","status":"started"` + c.facts + `}`
		if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", body); code != http.StatusAccepted {
			t.Fatalf("run %s: status %d", c.facts, code)
		}
		hosts, err := st.ListHosts(t.Context(), store.HostFilter{Q: "dock-1"}, store.Page{Page: 1, Size: 10})
		if err != nil || len(hosts.Items) != 1 || hosts.Items[0].OS != c.os || hosts.Items[0].IP != c.ip {
			t.Errorf("after %q: %+v, %v", c.facts, hosts, err)
		}
	}
}

// Uploads wait in the queue, so a late one must not clear what a newer run
// report said.
func TestUploadNeverClearsHostFacts(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/ingest/sbom?host=dock-1&kind=docker&os=&ip=", nil)
	if m, err := metaFromQuery(r, "dock-1"); err != nil || m.HostFacts {
		t.Errorf("upload with empty facts: %+v, %v", m, err)
	}
}

// A credential speaks only for its own host: it cannot retire another host's
// targets, write its events or upload in its name.
func TestCredentialIsBoundToItsHost(t *testing.T) {
	ts, st := newTestServer(t)
	ingestFixture(t, st, "victim", "/srv")
	enroll(t, st, "victim")
	attacker := enroll(t, st, "attacker")

	for path, body := range map[string]string{
		"/api/v1/ingest/run":   `{"host":"victim","run_id":"r1","status":"ok","targets":[]}`,
		"/api/v1/ingest/event": `{"host":"victim","level":"error","message":"forged","run_id":"r1"}`,
	} {
		if code, _ := postAgent(t, ts, attacker, path, body); code != http.StatusForbidden {
			t.Errorf("%s as another host: status %d, want 403", path, code)
		}
	}
	if code, _ := postSBOM(t, ts, attacker, "victim", "/", "r1", []byte(`{"artifacts":[]}`), false); code != http.StatusForbidden {
		t.Errorf("sbom as another host: status %d, want 403", code)
	}

	c := login(t, ts, testPassword)
	var hosts struct {
		Items []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	getJSON(t, c, ts.URL+"/api/v1/hosts?q=victim", &hosts)
	if len(hosts.Items) != 1 {
		t.Fatalf("hosts = %+v", hosts.Items)
	}
	targets, err := st.HostTargets(context.Background(), hosts.Items[0].ID)
	if err != nil || len(targets) != 1 || targets[0].RetiredAt != "" {
		t.Fatalf("victim targets after the attempt = %+v, %v; want one active", targets, err)
	}
}

func TestIngestReportIsGone(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "h1")
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/report?host=h1", `{}`); code != http.StatusNotFound {
		t.Fatalf("/ingest/report: status %d, want 404", code)
	}
}

func TestAgentCannotReportCentralKind(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "h1")
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", `{"host":"h1","kind":"central","run_id":"r1","status":"started"}`); code != http.StatusBadRequest {
		t.Fatalf("kind central: status %d, want 400", code)
	}
}

// Guessing agent tokens gets a client locked out, and only one event per
// client reaches the event log.
func TestBadAgentTokensAreLimited(t *testing.T) {
	ts, st := newTestServer(t)
	last := 0
	for range 8 {
		last, _ = postAgent(t, ts, "vxa_guess_00000000000000000", "/api/v1/ingest/run", `{"host":"h1","run_id":"r1","status":"started"}`)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("after repeated bad tokens: status %d, want 429", last)
	}
	if code, _ := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"h1"}`); code != http.StatusTooManyRequests {
		t.Fatalf("enroll while locked out: status %d, want 429", code)
	}
	ev, err := st.ListEvents(context.Background(), store.EventFilter{Q: "rejected agent request"}, store.Page{Size: 50})
	if err != nil || len(ev.Items) != 1 {
		t.Fatalf("rejected-agent events = %d, %v; want 1", len(ev.Items), err)
	}
}

// A valid credential gets through while its address is locked out, so a
// client sending bad tokens cannot lock out the other agents behind the same
// NAT address (#8). Enrollment stays locked: an enrollment token may be a
// guessable bootstrap token. Successes do not lift the lockout.
func TestValidAgentTokensPassLockout(t *testing.T) {
	ts, st := newTestServer(t)
	good := enroll(t, st, "good")
	for range 5 {
		postAgent(t, ts, "vxa_guess_00000000000000000", "/api/v1/ingest/run", `{"host":"good","run_id":"r0","status":"started"}`)
	}
	if code, _ := postAgent(t, ts, "vxa_guess_00000000000000000", "/api/v1/ingest/run", `{"host":"good","run_id":"r0","status":"started"}`); code != http.StatusTooManyRequests {
		t.Fatalf("bad credential after five failures: status %d, want 429", code)
	}
	if code, _ := postAgent(t, ts, good, "/api/v1/ingest/run", `{"host":"good","run_id":"r1","status":"started"}`); code != http.StatusAccepted {
		t.Fatalf("valid credential while locked out: status %d, want 202", code)
	}
	if code, _ := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"new"}`); code != http.StatusTooManyRequests {
		t.Fatalf("valid enrollment token while locked out: status %d, want 429", code)
	}
	if code, _ := postAgent(t, ts, "vxa_guess_00000000000000000", "/api/v1/ingest/run", `{"host":"good","run_id":"r2","status":"started"}`); code != http.StatusTooManyRequests {
		t.Fatalf("bad credential after the successes: status %d, want 429", code)
	}
	if code, _ := postAgent(t, ts, "vxe_guess_00000000000000000", "/api/v1/ingest/enroll", `{"host":"other"}`); code != http.StatusTooManyRequests {
		t.Fatalf("bad enrollment token after the successes: status %d, want 429", code)
	}
}

func TestResetCredential(t *testing.T) {
	ts, st := newTestServer(t)
	cred := enroll(t, st, "h1")
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", `{"host":"h1","run_id":"r1","status":"started"}`); code != http.StatusAccepted {
		t.Fatalf("run: status %d", code)
	}
	c := login(t, ts, testPassword)
	var hosts struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	getJSON(t, c, ts.URL+"/api/v1/hosts?q=h1", &hosts)
	req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/hosts/"+strconv.FormatInt(hosts.Items[0].ID, 10)+"/credential", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset: status %d", resp.StatusCode)
	}
	if code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", `{"host":"h1","run_id":"r2","status":"started"}`); code != http.StatusUnauthorized {
		t.Fatalf("old credential after reset: status %d, want 401", code)
	}
	if code, _ := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"h1"}`); code != http.StatusCreated {
		t.Fatalf("enroll again after reset: status %d, want 201", code)
	}
}

func TestCreateEnrollmentToken(t *testing.T) {
	ts, _ := newTestServer(t)
	c := login(t, ts, testPassword)
	post := func(body string) (int, map[string]any) {
		resp, err := c.Post(ts.URL+"/api/v1/tokens", "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	code, out := post(`{"name":"lab"}`)
	tok, _ := out["token"].(map[string]any)
	if code != http.StatusCreated || tok["expires_at"] == "" {
		t.Fatalf("default token: status %d, body %v; want 201 and a 24 h expiry", code, out)
	}
	if code, out := post(`{"name":"forever","ttl_hours":0,"max_uses":2}`); code != http.StatusCreated ||
		out["token"].(map[string]any)["expires_at"] != "" || out["token"].(map[string]any)["max_uses"] != float64(2) {
		t.Fatalf("non-expiring token: status %d, body %v", code, out)
	}
	if code, _ := post(`{"name":"x","ttl_hours":-1}`); code != http.StatusBadRequest {
		t.Fatalf("negative ttl: status %d, want 400", code)
	}
}

// The served installer carries the checksum of the served agent script, and
// /system reports the installer's own checksum.
func TestInstallerCarriesAgentChecksum(t *testing.T) {
	files := loadAgentFiles(agent.FS, slog.New(slog.DiscardHandler))
	if len(files.install) == 0 || len(files.agent) == 0 {
		t.Fatal("agent scripts not loaded")
	}
	if bytes.Contains(files.install, []byte(agentSumPlaceholder)) {
		t.Fatal("served install.sh still has the checksum placeholder")
	}
	sum := sha256.Sum256(files.agent)
	if !bytes.Contains(files.install, []byte("AGENT_SHA256="+hex.EncodeToString(sum[:])+"\n")) {
		t.Fatal("served install.sh does not carry the agent script's SHA-256")
	}
	isum := sha256.Sum256(files.install)
	if files.installSum != hex.EncodeToString(isum[:]) {
		t.Fatalf("installSum = %q, want the SHA-256 of the served install.sh", files.installSum)
	}
	if files.version == "" {
		t.Fatal("embedded agent script reports no AGENT_VERSION")
	}
}

func TestAgentScriptVersion(t *testing.T) {
	for _, tc := range []struct{ name, script, want string }{
		{"release-please line", "#!/bin/sh\nset -eu\nAGENT_VERSION=\"0.4.0\" # x-release-please-version\n", "0.4.0"},
		{"plain line", "AGENT_VERSION=\"3.2.0\"\n", "3.2.0"},
		{"missing", "#!/bin/sh\necho \"agent $AGENT_VERSION\"\n", ""},
		{"not at line start", "echo AGENT_VERSION=\"9.9.9\"\n", ""},
		{"empty value", "AGENT_VERSION=\"\"\n", ""},
	} {
		if got := agentScriptVersion([]byte(tc.script)); got != tc.want {
			t.Errorf("%s: agentScriptVersion = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A central target cannot take an enrolled host's name, and an agent cannot
// enroll under a central target's host name (#9).
func TestCentralTargetAndAgentHostNamesClash(t *testing.T) {
	ts, st := newTestServer(t)
	enroll(t, st, "vm-1")
	c := login(t, ts, testPassword)
	resp, err := c.Post(ts.URL+"/api/v1/central-targets", "application/json",
		bytes.NewReader([]byte(`{"ref":"alpine:3.20","host_name":"vm-1"}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if msg, _ := out["error"].(string); resp.StatusCode != http.StatusConflict || !strings.Contains(msg, "vm-1 is an agent host") {
		t.Fatalf("central target named after an enrolled host: status %d, body %v; want 409", resp.StatusCode, out)
	}

	if _, err := st.CreateCentralTarget(context.Background(), store.CentralTarget{Ref: "alpine:3.20", HostName: "registry"}); err != nil {
		t.Fatal(err)
	}
	code, body := postAgent(t, ts, testToken, "/api/v1/ingest/enroll", `{"host":"registry"}`)
	if msg, _ := body["error"].(string); code != http.StatusConflict || !strings.Contains(msg, "registry scan") {
		t.Fatalf("enroll under a central target's name: status %d, body %v; want 409", code, body)
	}
}

func TestRevokeTokenAndListCredentials(t *testing.T) {
	ts, st := newTestServer(t)
	c := login(t, ts, testPassword)

	resp, err := c.Post(ts.URL+"/api/v1/tokens", "application/json", strings.NewReader(`{"name":"temp"}`))
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Token struct {
			ID int64 `json:"id"`
		} `json:"token"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create token: status %d", resp.StatusCode)
	}

	del := func(path string) int {
		req, _ := http.NewRequest(http.MethodDelete, ts.URL+path, nil)
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code := del("/api/v1/tokens/not-an-id"); code != http.StatusBadRequest {
		t.Errorf("revoke invalid id: status %d, want 400", code)
	}
	if code := del("/api/v1/tokens/99999"); code != http.StatusNotFound {
		t.Errorf("revoke missing id: status %d, want 404", code)
	}
	if code := del("/api/v1/tokens/" + strconv.FormatInt(created.Token.ID, 10)); code != http.StatusOK {
		t.Fatalf("revoke token: status %d, want 200", code)
	}
	if code, _ := postAgent(t, ts, created.Value, "/api/v1/ingest/enroll", `{"host":"vm-revoked"}`); code != http.StatusUnauthorized {
		t.Errorf("enroll with revoked token: status %d, want 401", code)
	}

	enroll(t, st, "vm-a")
	enroll(t, st, "vm-b")
	if err := st.RevokeCredential(t.Context(), "vm-b"); err != nil {
		t.Fatal(err)
	}
	if resp, err := http.Get(ts.URL + "/api/v1/agent-credentials"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauth listCredentials: status %d, want 401", resp.StatusCode)
		}
	}
	var creds []store.Credential
	if code := getJSON(t, c, ts.URL+"/api/v1/agent-credentials", &creds); code != http.StatusOK || len(creds) != 1 || creds[0].Host != "vm-a" {
		t.Fatalf("listCredentials: status %d, creds=%+v", code, creds)
	}

	if code := del("/api/v1/hosts/bad/credential"); code != http.StatusBadRequest {
		t.Errorf("resetCredential bad id: status %d, want 400", code)
	}
	if code := del("/api/v1/hosts/99999/credential"); code != http.StatusNotFound {
		t.Errorf("resetCredential missing host: status %d, want 404", code)
	}
}

func TestRunHostRepos(t *testing.T) {
	in := func(age int64, n int) *store.HostRepos {
		r := &store.HostRepos{Age: age}
		for range n {
			r.Packages = append(r.Packages, store.RepoPackage{Name: "a", Version: "1"})
		}
		return r
	}
	if _, err := hostRepos(in(0, maxRepoPackages+1)); err == nil {
		t.Error("too many packages accepted")
	}
	if _, err := hostRepos(in(-1, 1)); err == nil {
		t.Error("negative age accepted")
	}
	if out, err := hostRepos(nil); out != nil || err != nil {
		t.Errorf("no answer: %v, %v", out, err)
	}
	out, err := hostRepos(&store.HostRepos{Packages: []store.RepoPackage{
		{Name: "", Version: "1"}, {Name: "x", Version: "\x01"},
		{Name: "curl\x00", Version: "1", Candidate: "2", Origin: "Docker\n", Held: true, Source: "3\n"},
	}})
	if err != nil || len(out.Packages) != 1 || out.Packages[0] != (store.RepoPackage{Name: "curl", Version: "1", Candidate: "2", Origin: "Docker", Held: true, Source: "3"}) {
		t.Errorf("cleaned = %+v, %v", out, err)
	}

	ts, st := newTestServer(t)
	cred := enroll(t, st, "vm-1")
	run := func(repos string) int {
		code, _ := postAgent(t, ts, cred, "/api/v1/ingest/run", `{"host":"vm-1","run_id":"r","status":"ok","repos":`+repos+`}`)
		return code
	}
	if code := run(`{"age":5,"packages":[{"name":"curl","version":"1","candidate":"2","origin":"Docker","held":true,"source":"3"}]}`); code != http.StatusAccepted {
		t.Errorf("run with repos: status %d", code)
	}
	if code := run(`{"age":-5,"packages":[]}`); code != http.StatusBadRequest {
		t.Errorf("negative age: status %d, want 400", code)
	}
}

// fakeScanner has a Grype of this version and a DB of this build. The DB file
// is not one, so the scanner asks grype about it.
func fakeScanner(t *testing.T, files *sboms.Files, st *store.Store, version, built string) *scanner.Scanner {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "6"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"6/vulnerability.db": "not a database",
		"6/import.json":      `{"digest":"xxh64:0"}`,
		"grype": fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
version*) echo '{"version":%q}' ;;
"db check") echo '{"updateAvailable":false}' ;;
"db status") echo '{"schemaVersion":"v6.1.10","built":%q,"valid":true}' ;;
*) exit 1 ;;
esac
`, version, built),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GRYPE_DB_CACHE_DIR", dir)
	sc := scanner.New(filepath.Join(dir, "grype"), "", files, st, slog.New(slog.DiscardHandler))
	sc.Init(t.Context())
	if _, err := sc.UpdateDB(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if got := sc.Status(); got.GrypeVersion != version || got.DBBuilt != built {
		t.Fatalf("fake scanner status = %+v", got)
	}
	return sc
}

// TestAgentListsHeldSBOMs: an agent skips an image only when this list still
// has the SBOM it uploaded, so it must leave out whatever another upload would
// repair: no match, one made with an older Grype or DB, no package index, no file.
func TestAgentListsHeldSBOMs(t *testing.T) {
	dir := t.TempDir()
	files, err := sboms.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv, st := newTestAPI(t, func(c *Config) { c.SBOMs = files })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	ctx := t.Context()
	current, err := grype.Parse(bytes.NewReader(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	holdMatched := func(host, target, sbom, version, built string) (string, int64) {
		t.Helper()
		rep := *current
		rep.Descriptor.Version, rep.Descriptor.DB.Status.Built = version, built
		sha, size, err := files.Put(strings.NewReader(sbom))
		if err != nil {
			t.Fatal(err)
		}
		res, err := st.IngestReport(ctx, store.IngestMeta{Host: host, Kind: "docker", Target: target, RunID: "r1", Source: "agent",
			SBOMSHA: sha, SBOMSize: size}, &rep)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, target)
		return sha, res.TargetID
	}
	version, built := current.Descriptor.Version, current.DBBuilt()
	hold := func(host, target, sbom string) (string, int64) {
		t.Helper()
		return holdMatched(host, target, sbom, version, built)
	}
	get := func(cred, query string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ingest/sboms"+query, nil)
		if cred != "" {
			req.Header.Set("Authorization", "Bearer "+cred)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Errorf("content type %q", resp.Header.Get("Content-Type"))
		}
		return resp.StatusCode, string(b)
	}

	web, _ := hold("dock-1", "web:1 (alice)", `{"artifacts":[]}`)
	db, _ := hold("dock-1", "db:1", `{"artifacts": []}`)
	// A database restored without its SBOM files, and a file cut short.
	lost, _ := hold("dock-1", "lost:1", `{"artifacts":  []}`)
	if err := os.Remove(filepath.Join(dir, lost+".json.gz")); err != nil {
		t.Fatal(err)
	}
	empty, _ := hold("dock-1", "empty:1", `{"artifacts":   []}`)
	if err := os.Truncate(filepath.Join(dir, empty+".json.gz"), 0); err != nil {
		t.Fatal(err)
	}
	unindexed, id := hold("dock-1", "unindexed:1", `{"artifacts":    []}`)
	if err := st.MarkTargetPackagesFailed(ctx, id, unindexed, "cannot open stored SBOM"); err != nil {
		t.Fatal(err)
	}
	// Restored from a backup, or left by a re-match that gave up.
	holdMatched("dock-1", "old-db:1", `{"artifacts":     []}`, version, "2026-01-01T00:00:00Z")
	holdMatched("dock-1", "old-grype:1", `{"artifacts":      []}`, "0.1.0", built)
	if _, err := st.CompleteRun(ctx, store.IngestMeta{Host: "dock-1", Kind: "docker"}, "ok", targets); err != nil {
		t.Fatal(err)
	}
	hold("dock-1", "retired:1", `{"artifacts":       []}`)
	if _, err := st.CompleteRun(ctx, store.IngestMeta{Host: "dock-1", Kind: "docker"}, "ok", targets[:len(targets)-1]); err != nil {
		t.Fatal(err)
	}
	hold("dock-2", "other:1", `{"artifacts":[]}`)
	cred := enroll(t, st, "dock-1")
	if code, body := get(cred, ""); code != http.StatusOK || body != "" {
		t.Errorf("without a Grype DB: %d %q; want 200 and nothing", code, body)
	}
	srv.scan = fakeScanner(t, files, st, version, built)
	want := db + " db:1\n" + web + " web:1 (alice)\n"
	for _, q := range []string{"", "?host=dock-1"} {
		if code, body := get(cred, q); code != http.StatusOK || body != want {
			t.Errorf("GET /ingest/sboms%s = %d %q; want 200 %q", q, code, body, want)
		}
	}
	if code, body := get(enroll(t, st, "new"), ""); code != http.StatusOK || body != "" {
		t.Errorf("a host without scans: %d %q; want 200 and nothing", code, body)
	}
	if code, _ := get(cred, "?host=dock-2"); code != http.StatusForbidden {
		t.Errorf("another host's list: status %d, want 403", code)
	}
	for _, c := range []string{"", testToken} {
		if code, _ := get(c, ""); code != http.StatusUnauthorized {
			t.Errorf("without a host credential: status %d, want 401", code)
		}
	}
}
