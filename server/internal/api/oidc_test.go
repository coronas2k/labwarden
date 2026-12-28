package api

import (
	"cmp"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/oauth2"

	"github.com/coronas2k/labwarden/server/internal/store"
)

// fakeIdP is an identity provider that signs in "u1" without asking.
type fakeIdP struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu       sync.Mutex
	down     bool
	claims   map[string]any // overrides of the ID token; nil drops the claim
	userInfo map[string]any // nil: no answer
	signWith *rsa.PrivateKey
	alg      string                // of the ID token, instead of RS256
	echo     bool                  // refuse every request and repeat it in the answer
	tokens   int                   // token requests
	codes    map[string]url.Values // authorization requests by code
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{key: key, signWith: key, codes: map[string]url.Values{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if p.down {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		writeJSON(w, 200, map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/keys", "userinfo_endpoint": p.URL + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	b64 := base64.RawURLEncoding.EncodeToString
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []any{map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		q, code := r.URL.Query(), rand.Text()
		p.codes[code] = q
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.tokens++
		if p.echo {
			_, secret, _ := r.BasicAuth()
			http.Error(w, secret+" "+r.Form.Encode(), http.StatusBadGateway)
			return
		}
		q, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		id, secret, _ := r.BasicAuth()
		if !ok || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != b64(challenge[:]) || id != "labwarden" || secret != "s3cret" ||
			r.Form.Get("redirect_uri") != q.Get("redirect_uri") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{"iss": p.URL, "aud": "labwarden", "sub": "u1", "nonce": q.Get("nonce"), "iat": time.Now().Unix(),
			"exp": time.Now().Add(time.Minute).Unix(), "email": "sam@example.com", "email_verified": true, "preferred_username": "sam"}
		maps.Copy(claims, p.claims)
		maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
		body, _ := json.Marshal(claims)
		signed := b64([]byte(`{"alg":"`+cmp.Or(p.alg, "RS256")+`","kid":"k"}`)) + "." + b64(body)
		sum := sha256.Sum256([]byte(signed))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, p.signWith, crypto.SHA256, sum[:])
		switch p.alg {
		case "none":
			sig = nil
		case "HS256":
			m := hmac.New(sha256.New, []byte(secret))
			m.Write([]byte(signed))
			sig = m.Sum(nil)
		}
		writeJSON(w, 200, map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": signed + "." + b64(sig)})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if p.echo {
			http.Error(w, r.Header.Get("Authorization"), http.StatusBadGateway)
			return
		}
		if p.userInfo == nil || r.Header.Get("Authorization") != "Bearer at" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		writeJSON(w, 200, p.userInfo)
	})
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *fakeIdP) set(f func()) { p.mu.Lock(); defer p.mu.Unlock(); f() }

// oidcServer is a dashboard on its own public URL that trusts p.
func oidcServer(t *testing.T, p *fakeIdP, configure func(*Config)) (*httptest.Server, *store.Store) {
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	srv, st := newTestAPI(t, func(c *Config) {
		c.OIDC = &OIDCConfig{Issuer: p.URL, ClientID: "labwarden", ClientSecret: "s3cret", Scopes: []string{"openid", "email"},
			PublicURL: "http://" + ts.Listener.Addr().String(), AllowedEmails: []string{"Sam@example.com"}}
		if configure != nil {
			configure(c)
		}
	})
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	return ts, st
}

func browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

// ssoLogin follows every redirect of a login and returns its result.
func ssoLogin(t *testing.T, ts *httptest.Server, c *http.Client) string {
	t.Helper()
	resp, err := c.Get(ts.URL + "/api/v1/auth/oidc/start")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Request.URL.Path != "/" {
		t.Fatalf("login ended at %s (status %d)", resp.Request.URL.Path, resp.StatusCode)
	}
	return resp.Request.URL.Query().Get("login")
}

// stepLogin stops before the callback and returns its address.
func stepLogin(t *testing.T, ts *httptest.Server, c *http.Client) string {
	t.Helper()
	step := *c
	step.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	at := ts.URL + "/api/v1/auth/oidc/start"
	for range 2 {
		resp, err := step.Get(at)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		at = resp.Header.Get("Location")
	}
	return at
}

func finish(t *testing.T, c *http.Client, callback string) string {
	t.Helper()
	resp, err := c.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Request.URL.Query().Get("login")
}

type meReply struct {
	Authenticated bool   `json:"authenticated"`
	AuthEnabled   bool   `json:"auth_enabled"`
	PasswordLogin bool   `json:"password_login"`
	OIDCURL       string `json:"oidc_url"`
	OIDCIssuer    string `json:"oidc_issuer"`
	User          string `json:"user"`
}

func meOf(t *testing.T, ts *httptest.Server, c *http.Client) (m meReply) {
	t.Helper()
	if got := getJSON(t, c, ts.URL+"/api/v1/auth/me", &m); got != http.StatusOK {
		t.Fatalf("me: status %d", got)
	}
	return m
}

func TestOIDCLogin(t *testing.T) {
	p := newFakeIdP(t)
	ts, st := oidcServer(t, p, nil)
	c := browser()
	if m := meOf(t, ts, c); m.Authenticated || !m.PasswordLogin || m.OIDCURL != ts.URL+"/api/v1/auth/oidc/start" || m.OIDCIssuer != "" {
		t.Fatalf("me before login = %+v", m)
	}
	if got := ssoLogin(t, ts, c); got != "ok" {
		t.Fatalf("login = %q", got)
	}
	if m := meOf(t, ts, c); !m.Authenticated || m.User != "sam" || m.OIDCIssuer != p.URL {
		t.Fatalf("me = %+v", m)
	}
	if got := getJSON(t, c, ts.URL+"/api/v1/summary", nil); got != http.StatusOK {
		t.Fatalf("summary: status %d", got)
	}
	evs, err := st.ListEvents(t.Context(), store.EventFilter{}, store.Page{Size: 10, Page: 1})
	if err != nil || len(evs.Items) == 0 || !strings.Contains(evs.Items[0].Message, `by "sam" (subject "u1")`) {
		t.Errorf("events = %+v, %v", evs, err)
	}
	// Signing out everywhere ends sessions of both kinds.
	pass := login(t, ts, testPassword)
	resp, err := pass.Post(ts.URL+"/api/v1/auth/logout-all", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if meOf(t, ts, c).Authenticated || meOf(t, ts, pass).Authenticated {
		t.Error("a session survived logout-all")
	}
}

func TestOIDCWhoMaySignIn(t *testing.T) {
	p := newFakeIdP(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	info := func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	email := func(c *OIDCConfig) { c.AllowedEmails = []string{"sam@example.com"} }
	anyone := func(c *OIDCConfig) { c.AllowAnyUser = true }
	group := func(c *OIDCConfig) { c.AllowedGroups = []string{"admins"} }
	for _, tc := range []struct {
		name     string
		allow    func(*OIDCConfig)
		claims   map[string]any
		userInfo map[string]any
		sign     *rsa.PrivateKey
		want     string
	}{
		{"empty allowlist", func(*OIDCConfig) {}, nil, nil, nil, "refused"},
		{"email", email, nil, nil, nil, "ok"},
		{"email in other case", email, info("email", "SAM@Example.com"), nil, nil, "ok"},
		{"look-alike email", email, info("email", "\u017fam@example.com"), nil, nil, "refused"},
		{"other email", email, info("email", "eve@example.com"), nil, nil, "refused"},
		{"unverified email", email, info("email_verified", false), nil, nil, "refused"},
		{"unverified email, verified elsewhere", email, info("email_verified", false), info("sub", "u1", "email", "sam@example.com", "email_verified", true), nil, "refused"},
		{"verified as text", email, info("email_verified", "true"), nil, nil, "ok"},
		{"no word on verification", email, info("email_verified", nil), info("sub", "u1", "email", "sam@example.com"), nil, "refused"},
		// The address and its verification must come from the same answer.
		{"mixed answers", email, info("email_verified", nil), info("sub", "u1", "email", "eve@example.com", "email_verified", true), nil, "refused"},
		{"email in UserInfo", email, info("email", nil, "email_verified", nil), info("sub", "u1", "email", "sam@example.com", "email_verified", true), nil, "ok"},
		{"UserInfo of someone else", email, info("email", nil), info("sub", "u2", "email", "sam@example.com", "email_verified", true), nil, "failed"},
		{"group", group, info("groups", []string{"users", "admins"}), nil, nil, "ok"},
		{"one group as text", group, info("groups", "admins"), nil, nil, "ok"},
		{"group in other case", group, info("groups", []string{"Admins"}), nil, nil, "refused"},
		{"group in UserInfo", group, nil, info("sub", "u1", "groups", []string{"admins"}), nil, "ok"},
		{"no groups anywhere", group, nil, info("sub", "u1"), nil, "refused"},
		{"odd groups", group, info("groups", map[string]any{"admins": true}), info("sub", "u1"), nil, "refused"},
		{"subject", func(c *OIDCConfig) { c.AllowedSubjects = []string{"u1"} }, info("preferred_username", nil), nil, nil, "ok"},
		{"any list is enough", func(c *OIDCConfig) { c.AllowedSubjects = []string{"u9"}; group(c); email(c) }, info("groups", []string{}), nil, nil, "ok"},
		{"any user", anyone, info("email", "eve@example.com", "email_verified", false), nil, nil, "ok"},
		{"any user, only a subject", anyone, info("email", nil, "email_verified", nil, "preferred_username", nil), nil, nil, "ok"},
		{"any user, wrong nonce", anyone, info("nonce", "x"), nil, nil, "failed"},
		{"any user, wrong audience", anyone, info("aud", "other"), nil, nil, "failed"},
		{"any user, wrong issuer", anyone, info("iss", "https://evil.example"), nil, nil, "failed"},
		{"any user, expired", anyone, info("exp", time.Now().Add(-time.Hour).Unix()), nil, nil, "failed"},
		{"any user, wrong key", anyone, nil, nil, other, "failed"},
		{"any user, no subject", anyone, info("sub", nil), nil, nil, "failed"},
		{"wrong nonce", email, info("nonce", "x"), nil, nil, "failed"},
		{"no nonce", email, info("nonce", nil), nil, nil, "failed"},
		{"wrong audience", email, info("aud", "other"), nil, nil, "failed"},
		{"wrong issuer", email, info("iss", "https://evil.example"), nil, nil, "failed"},
		{"expired", email, info("exp", time.Now().Add(-time.Hour).Unix()), nil, nil, "failed"},
		{"wrong key", email, nil, nil, other, "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.set(func() {
				p.claims, p.userInfo, p.signWith = tc.claims, tc.userInfo, p.key
				if tc.sign != nil {
					p.signWith = tc.sign
				}
			})
			ts, _ := oidcServer(t, p, func(c *Config) { c.OIDC.AllowedEmails = nil; tc.allow(c.OIDC) })
			c := browser()
			if got := ssoLogin(t, ts, c); got != tc.want {
				t.Fatalf("login = %q, want %q", got, tc.want)
			}
			if got := meOf(t, ts, c).Authenticated; got != (tc.want == "ok") {
				t.Fatalf("signed in = %v", got)
			}
		})
	}
}

// Only the provider's own keys count, whatever the ID token says about itself.
func TestOIDCSigningAlgorithm(t *testing.T) {
	p := newFakeIdP(t)
	ts, _ := oidcServer(t, p, func(c *Config) { c.OIDC.AllowedEmails, c.OIDC.AllowAnyUser = nil, true })
	for alg, want := range map[string]string{"": "ok", "none": "failed", "HS256": "failed"} {
		p.set(func() { p.alg = alg })
		if got := ssoLogin(t, ts, browser()); got != want {
			t.Errorf("alg %q: login = %q, want %q", alg, got, want)
		}
	}
}

// A provider that repeats the request in an error must not put it in the log.
func TestOIDCErrorsHoldNoSecrets(t *testing.T) {
	p := newFakeIdP(t)
	o := newOIDCLogin(OIDCConfig{Issuer: p.URL, ClientID: "labwarden", ClientSecret: "s3cret", AllowedGroups: []string{"admins"}}, []byte("k"))
	p.set(func() { p.echo = true })
	_, _, err := o.identify(t.Context(), "the-code", "n", "the-verifier")
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("exchange: err = %v, want the status", err)
	}
	for _, secret := range []string{"s3cret", "the-code", "the-verifier"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("exchange: the error holds %q", secret)
		}
	}
	_, err = o.provider.UserInfo(t.Context(), oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "at-secret"}))
	if err == nil || !strings.Contains(err.Error(), "at-secret") {
		t.Fatalf("UserInfo: err = %v, want the repeated request", err)
	}
	if got := withoutBody(err).Error(); got != "the provider answered 502 Bad Gateway" {
		t.Errorf("UserInfo: %q", got)
	}
}

func TestOIDCStartIsLimitedPerClient(t *testing.T) {
	p := newFakeIdP(t)
	srv, _ := newTestAPI(t, func(c *Config) {
		c.OIDC = &OIDCConfig{Issuer: p.URL, ClientID: "labwarden", ClientSecret: "s3cret", Scopes: []string{"openid"}, PublicURL: "http://d"}
	})
	now := time.Now()
	srv.oidcStarts.now = func() time.Time { return now }
	h := srv.Handler()
	start := func(ip string) bool {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil)
		r.RemoteAddr = ip + ":5000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		to := w.Header().Get("Location")
		if to != "/?login=busy" && !strings.HasPrefix(to, p.URL+"/auth?") {
			t.Fatalf("start = %q", to)
		}
		return to != "/?login=busy"
	}
	for i := range oidcStartBudget {
		if !start("192.0.2.1") {
			t.Fatalf("start %d refused", i+1)
		}
	}
	if start("192.0.2.1") {
		t.Error("no limit")
	}
	if !start("192.0.2.2") {
		t.Error("another client is held back too")
	}
	now = now.Add(oidcStartWindow / oidcStartBudget)
	if !start("192.0.2.1") || start("192.0.2.1") {
		t.Error("want one more start after a while")
	}

	// A full table refuses new clients until the others have been quiet.
	srv.oidcStarts.max = 2
	if start("192.0.2.3") {
		t.Error("the table grew past its limit")
	}
	now = now.Add(oidcStartWindow)
	if !start("192.0.2.3") {
		t.Error("quiet clients were not forgotten")
	}
}

// Once a login worked, a failed one costs the provider one request, not two.
func TestOIDCFailedExchangeIsNotRepeated(t *testing.T) {
	p := newFakeIdP(t)
	ts, _ := oidcServer(t, p, nil)
	if got := ssoLogin(t, ts, browser()); got != "ok" {
		t.Fatalf("login = %q", got)
	}
	p.set(func() { p.tokens, p.echo = 0, true })
	if got := ssoLogin(t, ts, browser()); got != "failed" {
		t.Fatalf("login = %q", got)
	}
	p.set(func() {
		if p.tokens != 1 {
			t.Errorf("%d token requests, want 1", p.tokens)
		}
	})
}

func TestOIDCState(t *testing.T) {
	p := newFakeIdP(t)
	ts, st := oidcServer(t, p, nil)
	victim := browser()

	// A callback works only in the browser that started the login.
	at := stepLogin(t, ts, browser())
	if got := finish(t, victim, at); got != "expired" || meOf(t, ts, victim).Authenticated {
		t.Errorf("callback of another browser = %q", got)
	}
	for _, q := range []string{"", "?code=x", "?code=x&state=", "?code=x&state=made-up"} {
		if got := finish(t, victim, ts.URL+"/api/v1/auth/oidc/callback"+q); got != "expired" {
			t.Errorf("callback %q = %q, want expired", q, got)
		}
	}

	// It works once, even with the cookie put back.
	c := browser()
	at = stepLogin(t, ts, c)
	u, _ := url.Parse(ts.URL + "/api/v1/auth/oidc/callback")
	cookies := c.Jar.Cookies(u)
	if len(cookies) != 1 {
		t.Fatalf("%d cookies during a login, want 1", len(cookies))
	}
	if got := finish(t, c, at); got != "ok" {
		t.Fatalf("login = %q", got)
	}
	if slices.ContainsFunc(c.Jar.Cookies(u), func(ck *http.Cookie) bool { return ck.Name == cookies[0].Name }) {
		t.Error("the state cookie is left over")
	}
	again := browser()
	again.Jar.SetCookies(u, []*http.Cookie{{Name: cookies[0].Name, Value: cookies[0].Value, Path: "/api/v1/auth/oidc"}})
	if got := finish(t, again, at); got != "expired" {
		t.Errorf("replayed callback = %q, want expired", got)
	}

	// The provider's own refusal uses the state up too.
	c = browser()
	at = stepLogin(t, ts, c)
	back, _ := url.Parse(at)
	state := back.Query().Get("state")
	if got := finish(t, c, ts.URL+"/api/v1/auth/oidc/callback?error=access_denied&state="+state); got != "denied" {
		t.Errorf("refused at the provider = %q, want denied", got)
	}
	if _, _, ok, _ := st.TakeOIDCState(t.Context(), state); ok {
		t.Error("the state outlived a refused login")
	}
}

func TestOIDCCookies(t *testing.T) {
	p := newFakeIdP(t)
	srv, _ := newTestAPI(t, func(c *Config) {
		c.PublicURL = "https://labwarden.example"
		c.TrustedProxies, _ = ParseTrustedProxies("10.0.0.0/8")
		c.OIDC = &OIDCConfig{Issuer: p.URL, ClientID: "labwarden", ClientSecret: "s3cret", Scopes: []string{"openid"},
			PublicURL: "https://labwarden.example", AllowedSubjects: []string{"u1"}}
	})
	h := srv.Handler()
	get := func(target string, cookies ...*http.Cookie) *http.Response {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		r.Host, r.RemoteAddr = "labwarden.example", "10.0.0.2:5000"
		r.Header.Set("X-Forwarded-Proto", "https")
		for _, ck := range cookies {
			r.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Result()
	}
	start := get("/api/v1/auth/oidc/start")
	ck := start.Cookies()[0]
	if ck.Name != "__Host-labwarden_oidc" || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.Domain != "" || ck.MaxAge != 600 {
		t.Errorf("state cookie = %+v", ck)
	}
	to, _ := url.Parse(start.Header.Get("Location"))
	if q := to.Query(); q.Get("redirect_uri") != "https://labwarden.example/api/v1/auth/oidc/callback" || q.Get("code_challenge_method") != "S256" || strings.Contains(ck.Value, q.Get("state")) {
		t.Errorf("sent to %s", to)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(to.String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	back, _ := url.Parse(resp.Header.Get("Location"))
	done := get(back.RequestURI(), ck)
	if got := done.Header.Get("Location"); got != "/?login=ok" {
		t.Fatalf("login ended at %q", got)
	}
	for _, ck := range done.Cookies() {
		switch ck.Name {
		case "__Host-" + sessionCookie:
			if !ck.Secure || ck.SameSite != http.SameSiteStrictMode {
				t.Errorf("session cookie = %+v", ck)
			}
		case "__Host-labwarden_oidc":
			if ck.MaxAge != -1 {
				t.Errorf("state cookie is not deleted: %+v", ck)
			}
		default:
			t.Errorf("unexpected cookie %q", ck.Name)
		}
	}
}

func TestOIDCProviderDown(t *testing.T) {
	p := newFakeIdP(t)
	p.set(func() { p.down = true })
	srv, _ := newTestAPI(t, nil)
	srv.oidc = newOIDCLogin(OIDCConfig{Issuer: p.URL, ClientID: "x", PublicURL: "http://d"}, []byte("k"))
	start := func() string {
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/start", nil))
		return w.Header().Get("Location")
	}
	if got := start(); got != "/?login=unavailable" {
		t.Fatalf("start = %q", got)
	}
	p.set(func() { p.down = false })
	if got := start(); got != "/?login=unavailable" {
		t.Errorf("retried at once: %q", got)
	}
	srv.oidc.failed = time.Now().Add(-oidcRetryAfter)
	if got := start(); !strings.HasPrefix(got, p.URL+"/auth?") {
		t.Errorf("did not recover: %q", got)
	}
}

// Which way to sign in is on decides which login works and which sessions live.
func TestSignInModes(t *testing.T) {
	p := newFakeIdP(t)
	off := func(c *Config) { c.OIDC = nil }
	for _, tc := range []struct {
		name                string
		configure           func(*Config)
		password, sso, open bool
	}{
		{"password only", off, true, false, false},
		{"both", nil, true, true, false},
		{"identity provider only", func(c *Config) { c.AdminPassword = "" }, false, true, false},
		{"identity provider only, password still set", func(c *Config) { c.OIDC.DisablePassword = true }, false, true, false},
		{"open", func(c *Config) { c.OIDC, c.AdminPassword, c.AuthDisabled = nil, "", true }, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, _ := oidcServer(t, p, tc.configure)
			if m := meOf(t, ts, browser()); m.Authenticated != tc.open || m.AuthEnabled == tc.open || m.PasswordLogin != tc.password || (m.OIDCURL != "") != tc.sso {
				t.Errorf("me = %+v", m)
			}
			resp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"password":"`+testPassword+`"}`))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if tc.password != (len(resp.Cookies()) == 1) {
				t.Errorf("password login: status %d, %d cookies", resp.StatusCode, len(resp.Cookies()))
			}
			if tc.sso {
				if got := ssoLogin(t, ts, browser()); got != "ok" {
					t.Errorf("sso = %q", got)
				}
			} else if got := getJSON(t, http.DefaultClient, ts.URL+"/api/v1/auth/oidc/start", nil); got != http.StatusNotFound {
				t.Errorf("start: status %d, want 404", got)
			}
			want := http.StatusUnauthorized
			if tc.open {
				want = http.StatusOK
			}
			for _, body := range []string{`{"password":""}`, `{}`} {
				resp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if !tc.open && len(resp.Cookies()) > 0 {
					t.Errorf("login with %s set a cookie", body)
				}
			}
			if got := getJSON(t, http.DefaultClient, ts.URL+"/api/v1/summary", nil); got != want {
				t.Errorf("summary without a session: status %d, want %d", got, want)
			}
		})
	}
}

// Sessions follow the setting that let them in, across restarts.
func TestSessionsAcrossConfigChanges(t *testing.T) {
	p := newFakeIdP(t)
	srv, st := newTestAPI(t, func(c *Config) {
		c.OIDC = &OIDCConfig{Issuer: p.URL, ClientID: "labwarden", PublicURL: "http://d", AllowedEmails: []string{"a@b"}}
	})
	sso, err := st.CreateSession(t.Context(), "", "", store.Session{Method: store.AuthOIDC, Issuer: p.URL, Subject: "u1"}, srv.fps[store.AuthOIDC], sessionMaxAge)
	if err != nil {
		t.Fatal(err)
	}
	pass, _ := st.CreateSession(t.Context(), "", "", store.Session{Method: store.AuthPassword}, srv.fps[store.AuthPassword], sessionMaxAge)
	for _, tc := range []struct {
		name      string
		change    func(c *Config, o *OIDCConfig)
		sso, pass bool
	}{
		{"nothing", func(*Config, *OIDCConfig) {}, true, true},
		{"new password", func(c *Config, _ *OIDCConfig) { c.AdminPassword = "another-long-password" }, true, false},
		{"password sign-in off", func(c *Config, _ *OIDCConfig) { c.AdminPassword = "" }, true, false},
		{"new client secret", func(_ *Config, o *OIDCConfig) { o.ClientSecret = "new" }, true, true},
		{"new allowlist", func(_ *Config, o *OIDCConfig) { o.AllowedEmails = []string{"c@d"} }, false, true},
		{"any user instead of the list", func(_ *Config, o *OIDCConfig) { o.AllowedEmails, o.AllowAnyUser = nil, true }, false, true},
		{"new issuer", func(_ *Config, o *OIDCConfig) { o.Issuer = "https://other" }, false, true},
		{"no identity provider", func(c *Config, _ *OIDCConfig) { c.OIDC = nil }, false, true},
	} {
		cfg := srv.cfg
		o := *cfg.OIDC
		cfg.OIDC = &o
		tc.change(&cfg, &o)
		next := New(cfg, st, srv.scan, srv.jobs, srv.notify, srv.log, srv.webFS, fstest.MapFS{})
		for id, want := range map[string]bool{sso: tc.sso, pass: tc.pass} {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: id})
			if got := next.validSession(r); got != want {
				t.Errorf("%s: session (sso=%v) valid = %v, want %v", tc.name, id == sso, got, want)
			}
		}
	}
}

func TestOIDCFromEnv(t *testing.T) {
	base := map[string]string{"LABWARDEN_OIDC_ISSUER": "https://id.example", "LABWARDEN_OIDC_CLIENT_ID": "lw", "LABWARDEN_PUBLIC_URL": "https://lw.example/"}
	for _, tc := range []struct {
		name string
		set  map[string]string
		err  string
	}{
		{"valid", nil, ""},
		{"no issuer", map[string]string{"LABWARDEN_OIDC_ISSUER": ""}, "need both"},
		{"no client", map[string]string{"LABWARDEN_OIDC_CLIENT_ID": " "}, "need both"},
		{"sso only without provider", map[string]string{"LABWARDEN_OIDC_ISSUER": "", "LABWARDEN_OIDC_CLIENT_ID": "", "LABWARDEN_OIDC_DISABLE_PASSWORD": "true"}, "need both"},
		{"only an allowlist", map[string]string{"LABWARDEN_OIDC_ISSUER": "", "LABWARDEN_OIDC_CLIENT_ID": "", "LABWARDEN_OIDC_ALLOWED_EMAILS": "a@b"}, "need both"},
		{"open dashboard", map[string]string{"LABWARDEN_AUTH_DISABLED": "true"}, "both set"},
		{"unclear flag", map[string]string{"LABWARDEN_OIDC_DISABLE_PASSWORD": "yes"}, "true or false"},
		{"only any user", map[string]string{"LABWARDEN_OIDC_ISSUER": "", "LABWARDEN_OIDC_CLIENT_ID": "", "LABWARDEN_OIDC_ALLOW_ANY_USER": "true"}, "need both"},
		{"any user and a list", map[string]string{"LABWARDEN_OIDC_ALLOW_ANY_USER": "true", "LABWARDEN_OIDC_ALLOWED_GROUPS": "a"}, "both set"},
		{"unclear any user", map[string]string{"LABWARDEN_OIDC_ALLOW_ANY_USER": "1"}, "true or false"},
		{"no openid", map[string]string{"LABWARDEN_OIDC_SCOPES": "email"}, "openid"},
		{"odd issuer", map[string]string{"LABWARDEN_OIDC_ISSUER": "id.example"}, "ISSUER"},
		{"no public url", map[string]string{"LABWARDEN_PUBLIC_URL": ""}, "PUBLIC_URL"},
		{"public url with a path", map[string]string{"LABWARDEN_PUBLIC_URL": "https://lw.example/app"}, "PUBLIC_URL"},
		{"public url with a query", map[string]string{"LABWARDEN_PUBLIC_URL": "https://lw.example/?"}, "PUBLIC_URL"},
		{"public url with a login", map[string]string{"LABWARDEN_PUBLIC_URL": "https://a@lw.example"}, "PUBLIC_URL"},
	} {
		env := maps.Clone(base)
		maps.Copy(env, tc.set)
		c, err := OIDCFromEnv(func(k string) string { return env[k] })
		if tc.err == "" {
			if err != nil || c.callbackURL() != "https://lw.example/api/v1/auth/oidc/callback" || !slices.Equal(c.Scopes, []string{"openid", "profile", "email"}) {
				t.Errorf("%s: %+v, %v", tc.name, c, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: error %v, want one about %q", tc.name, err, tc.err)
		}
	}
	if c, err := OIDCFromEnv(func(string) string { return "" }); c != nil || err != nil {
		t.Errorf("nothing set: %+v, %v", c, err)
	}
	env := maps.Clone(base)
	for v, want := range map[string]bool{"": false, "false": false, "true": true} {
		env["LABWARDEN_OIDC_ALLOW_ANY_USER"] = v
		if c, err := OIDCFromEnv(func(k string) string { return env[k] }); err != nil || c.AllowAnyUser != want {
			t.Errorf("any user %q: %+v, %v", v, c, err)
		}
	}
	delete(env, "LABWARDEN_OIDC_ALLOW_ANY_USER")
	env["LABWARDEN_OIDC_ALLOWED_GROUPS"] = " b, a,,b "
	if c, err := OIDCFromEnv(func(k string) string { return env[k] }); err != nil || !slices.Equal(c.AllowedGroups, []string{"a", "b"}) {
		t.Errorf("groups: %+v, %v", c, err)
	}
}
