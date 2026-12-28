package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNotifyChannels(t *testing.T) {
	var path atomic.Value
	var status atomic.Int32
	status.Store(http.StatusOK)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		w.WriteHeader(int(status.Load()))
	}))
	t.Cleanup(hook.Close)
	ts, _ := newTestServer(t)
	c := login(t, ts, testPassword)
	base := ts.URL + "/api/v1/notify/channels"
	// call returns the raw answer too: no URL may ever be in it.
	call := func(method, url, body string, want int) string {
		t.Helper()
		req, _ := http.NewRequest(method, url, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Errorf("%s %s: status %d, want %d: %s", method, body, resp.StatusCode, want, b)
		}
		if strings.Contains(string(b), "s3cr3t") {
			t.Errorf("%s %s shows the URL: %s", method, body, b)
		}
		return string(b)
	}

	var made struct {
		ID      int64    `json:"id"`
		Enabled bool     `json:"enabled"`
		Events  []string `json:"events"`
	}
	if code := doJSON(t, c, http.MethodPost, base, fmt.Sprintf(`{"name":"Phone","url":%q}`, hook.URL+"/s3cr3t"), &made); code != http.StatusCreated || !made.Enabled || len(made.Events) != 2 {
		t.Fatalf("create: %d %+v", code, made)
	}
	one := fmt.Sprintf("%s/%d", base, made.ID)
	call(http.MethodPost, base, `{"name":"phone","url":"https://h.example/s3cr3t"}`, http.StatusConflict)
	call(http.MethodPost, base, `{"name":"x","url":"ftp://h.example/s3cr3t"}`, http.StatusBadRequest)
	call(http.MethodPost, base, `{"name":"x","link":"https://h.example/s3cr3t"}`, http.StatusBadRequest)
	if b := call(http.MethodGet, base, "", http.StatusOK); !strings.Contains(b, hook.URL+"/…") || !strings.Contains(b, `"has_secret":true`) {
		t.Errorf("list: %s", b)
	}
	call(http.MethodPost, one+"/test", "", http.StatusOK)
	if path.Load() != "/s3cr3t" {
		t.Errorf("test went to %v", path.Load())
	}
	status.Store(http.StatusInternalServerError)
	if b := call(http.MethodPost, one+"/test", "", http.StatusBadGateway); !strings.Contains(b, "500") {
		t.Errorf("failed test: %s", b)
	}
	if b := call(http.MethodPatch, one, `{"enabled":false,"groups":["prod"]}`, http.StatusOK); !strings.Contains(b, `"enabled":false`) || !strings.Contains(b, `"groups":["prod"]`) {
		t.Errorf("patch: %s", b)
	}
	call(http.MethodPatch, base+"/0", `{"enabled":false}`, http.StatusBadRequest) // the .env channel
	call(http.MethodPatch, base+"/99", `{"enabled":false}`, http.StatusNotFound)
	call(http.MethodPost, base+"/99/test", "", http.StatusNotFound)
	if b := call(http.MethodGet, ts.URL+"/api/v1/events", "", http.StatusOK); !strings.Contains(b, "notification channel created: Phone") {
		t.Errorf("events: %s", b)
	}
	call(http.MethodDelete, one, "", http.StatusOK)
	call(http.MethodDelete, one, "", http.StatusNotFound)
}

func TestNotifyChannelsReadOnlyWithoutPassword(t *testing.T) {
	ts, _ := newTestServerWith(t, func(c *Config) { c.AuthDisabled, c.AdminPassword = true, "" })
	base := ts.URL + "/api/v1/notify/channels"
	for _, tc := range []struct {
		method, url, body string
		want              int
	}{
		{http.MethodGet, base, "", http.StatusOK},
		{http.MethodPost, base, `{"name":"x","url":"https://h.example"}`, http.StatusForbidden},
		{http.MethodPatch, base + "/1", `{"enabled":true}`, http.StatusForbidden},
		{http.MethodDelete, base + "/1", "", http.StatusForbidden},
		{http.MethodPost, base + "/1/test", "", http.StatusForbidden},
	} {
		if code := doJSON(t, http.DefaultClient, tc.method, tc.url, tc.body, nil); code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.method, code, tc.want)
		}
	}
}
