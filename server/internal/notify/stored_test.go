package notify

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coronas2k/labwarden/server/internal/store"
)

func stored(t *testing.T, cfg Config) (*Notifier, *store.Store) {
	t.Helper()
	if cfg.KeyFile == "" {
		cfg.KeyFile = filepath.Join(t.TempDir(), "notify.key")
	}
	n, st := setup(t, cfg)
	if err := n.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	return n, st
}

func input(name, url string) ChannelInput {
	sev := "Low"
	return ChannelInput{Name: &name, URL: &url, MinSeverity: &sev}
}

func create(t *testing.T, n *Notifier, in ChannelInput) *ChannelInfo {
	t.Helper()
	c, err := n.CreateChannel(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func update(t *testing.T, n *Notifier, id int64, in ChannelInput) *ChannelInfo {
	t.Helper()
	c, err := n.UpdateChannel(t.Context(), id, in)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSealedURL(t *testing.T) {
	key, other := bytes.Repeat([]byte{1}, keySize), bytes.Repeat([]byte{2}, keySize)
	const plain = "https://hooks.example/s3cr3t"
	a, err := seal(key, 7, plain)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := seal(key, 7, plain)
	if bytes.Equal(a, b) || bytes.Contains(a, []byte("s3cr3t")) {
		t.Fatal("sealing must be randomized and hide the URL")
	}
	if got, err := unseal(key, 7, a); err != nil || got != plain {
		t.Fatalf("unseal = %q, %v", got, err)
	}
	flipped := bytes.Clone(a)
	flipped[len(flipped)-1] ^= 1
	version := bytes.Clone(a)
	version[0] = 2
	for name, try := range map[string]func() (string, error){
		"wrong key":       func() (string, error) { return unseal(other, 7, a) },
		"other channel":   func() (string, error) { return unseal(key, 8, a) },
		"tampered":        func() (string, error) { return unseal(key, 7, flipped) },
		"unknown version": func() (string, error) { return unseal(key, 7, version) },
		"truncated":       func() (string, error) { return unseal(key, 7, a[:5]) },
		"empty":           func() (string, error) { return unseal(key, 7, nil) },
	} {
		if got, err := try(); !errors.Is(err, errUnseal) || got != "" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestStoredChannelFollowsChanges(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := stored(t, Config{})
	alert := func(host string) {
		ingest(t, st, store.IngestMeta{Host: host}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	}
	alert("before") // no channel yet: nothing is kept for later ones
	c := create(t, n, input("Phone", ts.URL+"/s3cr3t"))
	if sent := flush(t, n); sent != 0 {
		t.Fatalf("a new channel got %d old alerts", sent)
	}
	alert("vm-1")
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1", sent)
	}
	if r, _ := wait(t, h); r.URL.Path != "/s3cr3t" {
		t.Fatalf("path = %s", r.URL.Path)
	}

	off, on := false, true
	update(t, n, c.ID, ChannelInput{Enabled: &off})
	alert("vm-2")
	if sent := flush(t, n); sent != 0 || n.Enabled() {
		t.Fatalf("a disabled channel sent %d", sent)
	}
	events := []string{"digest", "rematch"}
	got := update(t, n, c.ID, ChannelInput{Enabled: &on, Events: &events})
	if strings.Join(got.Events, " ") != "rematch digest" {
		t.Fatalf("events = %v", got.Events)
	}
	alert("vm-3")
	if sent := flush(t, n); sent != 0 {
		t.Fatalf("scan findings reached a channel without scan events: %d", sent)
	}
	// The digest is sent although LABWARDEN_NOTIFY_DIGEST is off.
	if err := n.SendDigest(t.Context(), "r1"); err != nil {
		t.Fatal(err)
	}
	if _, b := wait(t, h); !strings.Contains(string(b), "daily digest") {
		t.Fatalf("digest: %s", b)
	}

	if name, err := n.DeleteChannel(t.Context(), c.ID); err != nil || name != "Phone" {
		t.Fatalf("delete = %q, %v", name, err)
	}
	if n.Enabled() || pending(t, st, c.ID) != 0 {
		t.Fatal("a deleted channel is still live or has a queue")
	}
	if _, ok, err := st.GetOpState(t.Context(), c.ID, "digest", "last"); ok || err != nil {
		t.Fatalf("a deleted channel left its state: %v", err)
	}
	if again := create(t, n, input("Phone", ts.URL)); again.ID == c.ID {
		t.Fatal("a channel id was reused")
	}
}

func TestStoredChannelsNextToEnvironment(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := stored(t, Config{URL: ts.URL + "/env-s3cr3t", MinSeverity: "Low"})
	create(t, n, input("Phone", ts.URL+"/phone-s3cr3t"))
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	if sent := flush(t, n); sent != 2 {
		t.Fatalf("sent = %d, want 2", sent)
	}
	want(t, h, 2)
	chs, err := n.Channels(t.Context())
	if err != nil || len(chs) != 2 || !chs[0].ReadOnly || chs[1].ReadOnly || chs[1].Name != "Phone" {
		t.Fatalf("channels: %+v, %v", chs, err)
	}
	for _, c := range chs {
		if c.Target != ts.URL+"/…" || !c.HasSecret || c.Error != "" {
			t.Errorf("channel: %+v", c)
		}
	}
}

func TestKeyFile(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	dir := t.TempDir()
	key, db := filepath.Join(dir, "notify.key"), filepath.Join(dir, "t.db")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	start := func() *Notifier {
		t.Helper()
		n, err := New(Config{KeyFile: key}, st, log)
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Load(t.Context()); err != nil {
			t.Fatal(err)
		}
		return n
	}
	n := start()
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Fatalf("a key exists before the first channel: %v", err)
	}
	c := create(t, n, input("Phone", ts.URL+"/s3cr3t"))
	fi, err := os.Stat(key)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != keySize {
		t.Fatalf("key file: %v, %v", fi, err)
	}
	good, _ := os.ReadFile(key)
	if err := start().TestChannel(t.Context(), c.ID); err != nil { // after a restart
		t.Fatal(err)
	}
	wait(t, h)

	name, newURL, off := "Other", ts.URL, false
	for _, tc := range []struct {
		name    string
		content []byte // nil: missing
		reason  string
		refused bool // a new URL cannot be stored
	}{
		{"missing", nil, "is missing", true},
		{"damaged", good[:10], "is damaged", true},
		{"other key", bytes.Repeat([]byte{9}, keySize), "does not match", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.Remove(key)
			if tc.content != nil {
				if err := os.WriteFile(key, tc.content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			n := start() // the server still starts
			if n.Enabled() {
				t.Fatal("a locked channel is live")
			}
			chs, err := n.Channels(t.Context())
			if err != nil || len(chs) != 1 || !strings.Contains(chs[0].Error, tc.reason) {
				t.Fatalf("channels: %+v, %v", chs, err)
			}
			if err := n.TestChannel(t.Context(), c.ID); !errors.Is(err, store.ErrConflict) {
				t.Errorf("test: %v", err)
			}
			if tc.refused {
				if _, err := n.CreateChannel(t.Context(), input(name, newURL)); !errors.Is(err, store.ErrConflict) {
					t.Errorf("create: %v", err)
				}
				if _, err := n.UpdateChannel(t.Context(), c.ID, ChannelInput{URL: &newURL}); !errors.Is(err, store.ErrConflict) {
					t.Errorf("new url: %v", err)
				}
			}
			update(t, n, c.ID, ChannelInput{Enabled: &off}) // still possible without the key
			on := true
			update(t, n, c.ID, ChannelInput{Enabled: &on})
			if got, _ := os.ReadFile(key); !bytes.Equal(got, tc.content) {
				t.Fatal("the key file was replaced")
			}
		})
	}

	if err := os.WriteFile(key, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if n := start(); !n.Enabled() {
		t.Fatal("restoring the key must bring the channel back")
	}
	os.Remove(key)
	n = start()
	if _, err := n.DeleteChannel(t.Context(), c.ID); err != nil {
		t.Fatal(err)
	}
	create(t, n, input(name, newURL)) // nothing is locked any more: a new key
	msgs := events(t, st)
	if !strings.Contains(msgs, `notification channel "Phone" is off: the key file notify.key is missing`) || strings.Contains(msgs, "s3cr3t") {
		t.Errorf("events:\n%s", msgs)
	}
}

// Findings already waiting when a channel is turned on are not for it, also
// while another channel keeps the outbox in use.
func TestTurningOnSkipsWaitingAlerts(t *testing.T) {
	url, down, _ := switchable(t)
	n, st := stored(t, Config{URL: url, MinSeverity: "Low"})
	alert := func(host string) {
		ingest(t, st, store.IngestMeta{Host: host}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	}
	alert("vm-1")
	c := create(t, n, input("Phone", url))
	if sent := flush(t, n); sent != 1 {
		t.Fatalf("sent = %d, want 1: only the environment channel", sent)
	}

	// Off and on again between two flushes drops failed deliveries and what waited.
	down.Store(true)
	alert("vm-2")
	flush(t, n)
	if got := pending(t, st, c.ID); got != 1 {
		t.Fatalf("queued = %d, want 1", got)
	}
	off, on := false, true
	update(t, n, c.ID, ChannelInput{Enabled: &off})
	alert("vm-3")
	update(t, n, c.ID, ChannelInput{Enabled: &on})
	if a, b := pending(t, st, EnvChannel), pending(t, st, c.ID); a != 2 || b != 0 {
		t.Fatalf("queued = %d and %d, want 2 for the environment channel and 0", a, b)
	}
	alert("vm-4")
	down.Store(false)
	later(n, time.Hour)
	if sent := flush(t, n); sent != 4 {
		t.Fatalf("sent = %d, want 4: 3 hosts to the environment channel, 1 to the other", sent)
	}
}

func TestDamagedChannelStaysOff(t *testing.T) {
	ts, _ := receiver(t, http.StatusOK)
	path := filepath.Join(t.TempDir(), "t.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	n, err := New(Config{KeyFile: filepath.Join(t.TempDir(), "notify.key")}, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	bad, good := create(t, n, input("Bad", ts.URL)), create(t, n, input("Good", ts.URL))
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE notify_channels SET groups='["pro' WHERE id=?`, bad.ID); err != nil {
		t.Fatal(err)
	}

	if err := n.Load(t.Context()); err != nil {
		t.Fatalf("the server would not start: %v", err)
	}
	if live := n.live(); len(live) != 1 || live[0].ID != good.ID {
		t.Fatalf("live = %d channels, want only the good one", len(live))
	}
	chs, err := n.Channels(t.Context())
	if err != nil || len(chs) != 2 || !strings.Contains(chs[0].Error, "damaged") || chs[1].Error != "" {
		t.Fatalf("channels: %+v, %v", chs, err)
	}
	if err := n.TestChannel(t.Context(), bad.ID); !errors.Is(err, store.ErrConflict) {
		t.Errorf("test: %v", err)
	}
	on := true
	if _, err := n.UpdateChannel(t.Context(), bad.ID, ChannelInput{Enabled: &on}); !errors.Is(err, store.ErrConflict) {
		t.Errorf("update: %v", err)
	}
	create(t, n, input("Third", ts.URL)) // others can still be added
	if _, err := n.DeleteChannel(t.Context(), bad.ID); err != nil {
		t.Errorf("delete: %v", err)
	}
}

func TestChannelInputIsChecked(t *testing.T) {
	n, _ := stored(t, Config{})
	str := func(s string) *string { return &s }
	list := func(s ...string) *[]string { return &s }
	base := func(change func(*ChannelInput)) ChannelInput {
		in := input("ok", "https://hooks.example/s3cr3t")
		change(&in)
		return in
	}
	for name, in := range map[string]ChannelInput{
		"no name":         base(func(i *ChannelInput) { i.Name = nil }),
		"blank name":      base(func(i *ChannelInput) { i.Name = str("  ") }),
		"long name":       base(func(i *ChannelInput) { i.Name = str(strings.Repeat("x", 65)) }),
		"control in name": base(func(i *ChannelInput) { i.Name = str("a\nb") }),
		"no url":          base(func(i *ChannelInput) { i.URL = nil }),
		"file url":        base(func(i *ChannelInput) { i.URL = str("file:///etc/s3cr3t") }),
		"no host":         base(func(i *ChannelInput) { i.URL = str("https:///s3cr3t") }),
		"unparsable":      base(func(i *ChannelInput) { i.URL = str("https://h/%zz-s3cr3t") }),
		"metadata":        base(func(i *ChannelInput) { i.URL = str("http://169.254.169.254/s3cr3t") }),
		"mapped metadata": base(func(i *ChannelInput) { i.URL = str("http://[::ffff:169.254.169.254]/s3cr3t") }),
		"format":          base(func(i *ChannelInput) { i.Format = str("xml") }),
		"severity":        base(func(i *ChannelInput) { i.MinSeverity = str("Negligible") }),
		"no events":       base(func(i *ChannelInput) { i.Events = list() }),
		"unknown event":   base(func(i *ChannelInput) { i.Events = list("scan", "nope") }),
		"blank group":     base(func(i *ChannelInput) { i.Groups = list("prod", " ") }),
	} {
		if _, err := n.CreateChannel(t.Context(), in); !errors.Is(err, store.ErrInvalid) || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := create(t, n, input("Phone", "https://user:s3cr3t@hooks.example:8443/x?token=s3cr3t"))
	if c.Target != "https://hooks.example:8443/…" {
		t.Errorf("target = %s", c.Target)
	}
	if _, err := n.CreateChannel(t.Context(), input("phone", "https://hooks.example")); !errors.Is(err, store.ErrConflict) {
		t.Errorf("same name: %v", err)
	}
	if _, err := n.UpdateChannel(t.Context(), 99, ChannelInput{}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown id: %v", err)
	}
	for i := range 19 {
		create(t, n, input("c"+strings.Repeat("x", i), "https://hooks.example"))
	}
	if _, err := n.CreateChannel(t.Context(), input("one too many", "https://hooks.example")); !errors.Is(err, store.ErrConflict) {
		t.Errorf("limit: %v", err)
	}
}

func TestDestinationPolicy(t *testing.T) {
	for addr, want := range map[string][2]bool{ // by default, with LABWARDEN_NOTIFY_BLOCK_PRIVATE
		"203.0.113.9":              {true, true},
		"2001:db8::1":              {true, true},
		"192.168.1.10":             {true, false},
		"10.0.0.1":                 {true, false},
		"127.0.0.1":                {true, false},
		"::1":                      {true, false},
		"100.64.0.1":               {true, false},
		"fd12::1":                  {true, false},
		"::ffff:10.0.0.1":          {true, false},
		"169.254.169.254":          {false, false},
		"::ffff:169.254.169.254":   {false, false},
		"64:ff9b::169.254.169.254": {false, false},
		"fe80::1":                  {false, false},
		"fe80::1%eth0":             {false, false},
		"fd00:ec2::254":            {false, false},
		"0.0.0.0":                  {false, false},
		"0.1.2.3":                  {false, false},
		"::":                       {false, false},
		"224.0.0.1":                {false, false},
		"ff02::1":                  {false, false},
		"255.255.255.255":          {false, false},
	} {
		ip := netip.MustParseAddr(addr)
		if got := [2]bool{policy{}.allows(ip), policy{blockPrivate: true}.allows(ip)}; got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
}

// The address is checked when connecting: "localhost" is a name, so only the
// check after resolving it can catch it.
func TestBlockPrivateAppliesToResolvedNames(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	u, _ := url.Parse(ts.URL)
	byName := "http://localhost:" + u.Port() + "/s3cr3t"
	n, _ := stored(t, Config{URL: byName, BlockPrivate: true})
	c := create(t, n, input("Phone", byName))
	for _, err := range []error{n.Test(t.Context()), n.TestChannel(t.Context(), c.ID)} {
		if !errors.Is(err, errDestination) || strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("err = %v", err)
		}
	}
	want(t, h, 0)
	n, _ = stored(t, Config{URL: byName})
	if err := n.Test(t.Context()); err != nil {
		t.Errorf("a LAN receiver must work by default: %v", err)
	}
}

func TestTurningOperationalAlertsOnStartsAfresh(t *testing.T) {
	ts, h := receiver(t, http.StatusOK)
	n, st := stored(t, Config{})
	in := input("Phone", ts.URL)
	in.Events = &[]string{"op"}
	c := create(t, n, in)
	if _, err := st.CompleteRun(t.Context(), store.IngestMeta{Host: "vm-1"}, "error", nil); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		if sent, err := n.CheckOperational(t.Context()); err != nil || sent != want {
			t.Fatalf("sent = %d, %v; want %d", sent, err, want)
		}
	}
	check(1)
	name := "Renamed"
	update(t, n, c.ID, ChannelInput{Name: &name})
	check(0) // other changes repeat nothing
	off, on := false, true
	update(t, n, c.ID, ChannelInput{Enabled: &off})
	update(t, n, c.ID, ChannelInput{Enabled: &on})
	check(1)
	want(t, h, 2)
}

func TestFailureNamesTheChannel(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	t.Cleanup(ts.Close)
	n, st := stored(t, Config{})
	n.client.Timeout = time.Second
	create(t, n, input("Phone", ts.URL+"/s3cr3t"))
	ingest(t, st, store.IngestMeta{Host: "vm-1"}, synth(match("CVE-A", "Critical", "pkg-a", "fixed", false)))
	flush(t, n)
	if msgs := events(t, st); !strings.Contains(msgs, `notification to "Phone" failed: webhook returned 500 Internal Server Error`) {
		t.Fatalf("no event names the channel:\n%s", msgs)
	}
}

func events(t *testing.T, st *store.Store) string {
	t.Helper()
	l, err := st.ListEvents(t.Context(), store.EventFilter{}, store.Page{Page: 1, Size: 100})
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range l.Items {
		b.WriteString(e.Message + "\n")
	}
	return b.String()
}
