package api

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/coronas2k/labwarden/server/internal/store"
)

const (
	oidcPath         = "/auth/oidc" // below /api/v1
	oidcStateTTL     = 10 * time.Minute
	oidcTimeout      = 10 * time.Second // each request to the provider
	oidcRetryAfter   = 5 * time.Second  // between tries to reach a provider that failed
	oidcDefaultScope = "openid profile email"
	// Logins one client may start at once; all of them come back over the
	// window. Generous, because users behind an unlisted proxy share an address.
	oidcStartBudget = 60
	oidcStartWindow = 2 * time.Minute
)

// OIDCConfig is one identity provider and who may sign in through it. A user
// needs to match one entry of any list; with all lists empty nobody gets in,
// unless AllowAnyUser leaves the choice to the provider.
type OIDCConfig struct {
	Issuer          string
	ClientID        string
	ClientSecret    string // empty: a public client, PKCE only
	Scopes          []string
	PublicURL       string // origin of the dashboard, no trailing slash
	AllowedEmails   []string
	AllowedGroups   []string
	AllowedSubjects []string
	AllowAnyUser    bool // instead of the lists
	DisablePassword bool
}

// OIDCFromEnv reads LABWARDEN_OIDC_*. It returns nil when none is set, and an
// error for a combination that cannot work.
func OIDCFromEnv(getenv func(string) string) (*OIDCConfig, error) {
	get := func(name string) string { return strings.TrimSpace(getenv("LABWARDEN_OIDC_" + name)) }
	list := func(name string) []string {
		var out []string
		for _, v := range strings.Split(get(name), ",") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	c := &OIDCConfig{Issuer: get("ISSUER"), ClientID: get("CLIENT_ID"), ClientSecret: get("CLIENT_SECRET"),
		Scopes:        strings.Fields(cmp.Or(get("SCOPES"), oidcDefaultScope)),
		AllowedEmails: list("ALLOWED_EMAILS"), AllowedGroups: list("ALLOWED_GROUPS"), AllowedSubjects: list("ALLOWED_SUBJECTS")}
	for name, flag := range map[string]*bool{"DISABLE_PASSWORD": &c.DisablePassword, "ALLOW_ANY_USER": &c.AllowAnyUser} {
		switch get(name) {
		case "true":
			*flag = true
		case "", "false":
		default:
			return nil, errors.New("LABWARDEN_OIDC_" + name + " must be true or false")
		}
	}
	if c.Issuer == "" && c.ClientID == "" && c.ClientSecret == "" && get("SCOPES") == "" && !c.hasAllowlist() && !c.AllowAnyUser && !c.DisablePassword {
		return nil, nil
	}
	if c.Issuer == "" || c.ClientID == "" {
		return nil, errors.New("LABWARDEN_OIDC_* settings need both LABWARDEN_OIDC_ISSUER and LABWARDEN_OIDC_CLIENT_ID")
	}
	if getenv("LABWARDEN_AUTH_DISABLED") == "true" {
		return nil, errors.New("LABWARDEN_AUTH_DISABLED=true and LABWARDEN_OIDC_ISSUER are both set: unset one of them")
	}
	if c.AllowAnyUser && c.hasAllowlist() {
		return nil, errors.New("LABWARDEN_OIDC_ALLOW_ANY_USER=true and a LABWARDEN_OIDC_ALLOWED_* list are both set: unset one of them")
	}
	if !slices.Contains(c.Scopes, oidc.ScopeOpenID) {
		return nil, errors.New("LABWARDEN_OIDC_SCOPES must include openid")
	}
	if u, err := url.Parse(c.Issuer); err != nil || !isHTTP(u) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("LABWARDEN_OIDC_ISSUER must be the http(s) address of the identity provider, exactly as it names itself")
	}
	public := strings.TrimSpace(getenv("LABWARDEN_PUBLIC_URL"))
	u, err := url.Parse(public)
	if err != nil || !isHTTP(u) || u.User != nil || strings.Trim(u.Path, "/") != "" || strings.ContainsAny(public, "?#") {
		return nil, errors.New("sign-in through an identity provider needs LABWARDEN_PUBLIC_URL, the address of the dashboard without a path, such as https://labwarden.example.lan")
	}
	c.PublicURL = u.Scheme + "://" + u.Host
	return c, nil
}

func isHTTP(u *url.URL) bool { return (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" }

func (c *OIDCConfig) hasAllowlist() bool {
	return len(c.AllowedEmails)+len(c.AllowedGroups)+len(c.AllowedSubjects) > 0
}

// LogWarnings points out settings that start but are probably not meant.
func (c *OIDCConfig) LogWarnings(log *slog.Logger) {
	log.Info("sign-in through an identity provider is on", "issuer", c.Issuer, "callback", c.callbackURL(), "password_login", !c.DisablePassword)
	if c.AllowAnyUser {
		log.Warn("LABWARDEN_OIDC_ALLOW_ANY_USER=true: everyone the identity provider signs in for this client is an admin; limit who may use it there")
	} else if !c.hasAllowlist() {
		log.Warn("nobody can sign in through the identity provider: set LABWARDEN_OIDC_ALLOWED_EMAILS, LABWARDEN_OIDC_ALLOWED_GROUPS or LABWARDEN_OIDC_ALLOWED_SUBJECTS, or LABWARDEN_OIDC_ALLOW_ANY_USER=true")
	}
	if strings.HasPrefix(c.Issuer, "http:") || strings.HasPrefix(c.PublicURL, "http:") {
		log.Warn("the identity provider or the dashboard uses plain http: others on the network can take over a sign-in; use https for both")
	}
}

func (c *OIDCConfig) callbackURL() string { return c.PublicURL + "/api/v1" + oidcPath + "/callback" }

// oidcLogin runs the Authorization Code flow with PKCE.
type oidcLogin struct {
	OIDCConfig
	key    []byte
	client *http.Client

	mu       sync.Mutex
	provider *oidc.Provider // nil until the provider answered
	conf     *oauth2.Config // kept with provider: it remembers how the provider takes the client secret
	failed   time.Time
	err      error
}

func newOIDCLogin(cfg OIDCConfig, key []byte) *oidcLogin {
	return &oidcLogin{OIDCConfig: cfg, key: key, client: &http.Client{Timeout: oidcTimeout}}
}

func (o *oidcLogin) startURL() string { return o.PublicURL + "/api/v1" + oidcPath + "/start" }

func (o *oidcLogin) mac(purpose, value string) string {
	m := hmac.New(sha256.New, o.key)
	m.Write([]byte(purpose + "\x00" + value))
	return hex.EncodeToString(m.Sum(nil))
}

// fingerprint ties sessions to the provider and the allowlists that let them
// in: change those and every session of the provider ends.
func (o *oidcLogin) fingerprint() string {
	b, _ := json.Marshal([]any{o.Issuer, o.ClientID, o.AllowedEmails, o.AllowedGroups, o.AllowedSubjects, o.AllowAnyUser}) // plain values: cannot fail
	return o.mac("oidc-session", string(b))
}

// discover asks the provider for its endpoints, once. It happens at the first
// login rather than at startup, so LabWarden starts while the provider is down.
func (o *oidcLogin) discover() (*oidc.Provider, *oauth2.Config, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, o.conf, nil
	}
	if time.Since(o.failed) < oidcRetryAfter {
		return nil, nil, o.err
	}
	// Not the request's context: the answer is kept for later logins.
	p, err := oidc.NewProvider(oidc.ClientContext(context.Background(), o.client), o.Issuer)
	if err != nil {
		o.failed, o.err = time.Now(), err
		return nil, nil, err
	}
	ep := p.Endpoint()
	if o.ClientSecret == "" {
		ep.AuthStyle = oauth2.AuthStyleInParams
	}
	o.provider = p
	o.conf = &oauth2.Config{ClientID: o.ClientID, ClientSecret: o.ClientSecret, Endpoint: ep, RedirectURL: o.callbackURL(), Scopes: o.Scopes}
	return o.provider, o.conf, nil
}

// cookie binds a login to the browser that started it. It is SameSite=Lax
// because the provider sends the browser back from another site, where the
// Strict session cookie would be missing. Over HTTPS the __Host- prefix keeps
// other sites on the same domain from planting one, and needs Path=/.
func (o *oidcLogin) cookie(value string) *http.Cookie {
	c := &http.Cookie{Name: "labwarden_oidc", Value: value, Path: "/", MaxAge: int(oidcStateTTL.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if strings.HasPrefix(o.PublicURL, "https:") {
		c.Name, c.Secure = "__Host-"+c.Name, true
	}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

// oidcClaims are the claims LabWarden reads, from the ID token or UserInfo.
type oidcClaims struct {
	Email    string     `json:"email"`
	Verified *boolish   `json:"email_verified"`
	Groups   stringList `json:"groups"`
	Username string     `json:"preferred_username"`
	Name     string     `json:"name"`
}

// boolish accepts "true" too, which some providers send for email_verified.
type boolish bool

func (b *boolish) UnmarshalJSON(raw []byte) error {
	*b = string(raw) == "true" || string(raw) == `"true"`
	return nil
}

// stringList accepts a single string too. Any other shape holds no groups.
type stringList []string

func (l *stringList) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, (*[]string)(l)) != nil {
		*l = nil
		if json.Unmarshal(raw, &one) == nil && one != "" {
			*l = stringList{one}
		}
	}
	return nil
}

// asciiLower folds case for ASCII only: Unicode folding would make some other
// letters, such as the Kelvin sign, equal to ASCII ones.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func (c *OIDCConfig) allowed(subject string, cl oidcClaims) bool {
	if c.AllowAnyUser || slices.Contains(c.AllowedSubjects, subject) {
		return true
	}
	if cl.Email != "" && cl.Verified != nil && bool(*cl.Verified) &&
		slices.ContainsFunc(c.AllowedEmails, func(e string) bool { return asciiLower(e) == asciiLower(cl.Email) }) {
		return true
	}
	return slices.ContainsFunc(cl.Groups, func(g string) bool { return slices.Contains(c.AllowedGroups, g) })
}

// withoutBody drops the body of a provider's answer from err: a provider may
// repeat the request in it, and with that the client secret or a token.
func withoutBody(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		status := "an error"
		if re.Response != nil {
			status = re.Response.Status
		}
		return fmt.Errorf("the provider answered %s, error %q, description %q", status, re.ErrorCode, re.ErrorDescription)
	}
	// go-oidc reports an answer other than 200 as "<status>: <body>".
	if status, _, ok := strings.Cut(err.Error(), ": "); ok && status != "" && '1' <= status[0] && status[0] <= '5' {
		return errors.New("the provider answered " + status)
	}
	return err
}

// identify exchanges the code and returns who the provider says signed in.
func (o *oidcLogin) identify(ctx context.Context, code, nonce, verifier string) (subject string, cl oidcClaims, err error) {
	p, conf, err := o.discover()
	if err != nil {
		return "", cl, err
	}
	ctx = oidc.ClientContext(ctx, o.client)
	tok, err := conf.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return "", cl, fmt.Errorf("exchange the code: %w", withoutBody(err))
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", cl, errors.New("the provider sent no ID token")
	}
	id, err := p.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", cl, fmt.Errorf("verify the ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 {
		return "", cl, errors.New("the ID token has another nonce")
	}
	if id.Subject == "" {
		return "", cl, errors.New("the ID token has no subject")
	}
	if err := id.Claims(&cl); err != nil {
		return "", cl, fmt.Errorf("read the ID token: %w", err)
	}
	// Some providers put only the subject in the ID token and the rest in
	// UserInfo. What the ID token does say is kept.
	noEmail := cl.Email == "" || cl.Verified == nil
	noName := cl.Username == "" && cl.Name == ""
	if (noEmail && len(o.AllowedEmails) > 0 || cl.Groups == nil && len(o.AllowedGroups) > 0 || noName) && p.UserInfoEndpoint() != "" {
		var more oidcClaims
		info, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		if err == nil && info.Subject != id.Subject {
			err = errors.New("it is about another subject")
		}
		if err == nil {
			err = info.Claims(&more)
		}
		if err != nil {
			if o.allowed(id.Subject, cl) {
				return id.Subject, cl, nil // only the name is missing
			}
			return "", cl, fmt.Errorf("read UserInfo: %w", withoutBody(err))
		}
		if noEmail {
			cl.Email, cl.Verified = more.Email, more.Verified
		}
		if cl.Groups == nil {
			cl.Groups = more.Groups
		}
		if noName {
			cl.Username, cl.Name = more.Username, more.Name
		}
	}
	return id.Subject, cl, nil
}

// loginResult sends the browser back to the dashboard, which reads the result
// from the address (web/src/lib/login-result.ts) and then removes it.
func loginResult(w http.ResponseWriter, r *http.Request, result string) {
	http.Redirect(w, r, "/?login="+result, http.StatusSeeOther)
}

// oidcStart sends the browser to the identity provider.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	// Every login under way takes a place in a bounded table, and may cost the
	// provider a request. This limits both: a callback needs a started login.
	if !s.oidcStarts.allow(s.clientIP(r)) {
		loginResult(w, r, "busy")
		return
	}
	_, conf, err := s.oidc.discover()
	if err != nil {
		s.log.Error("identity provider", "err", clean(err.Error(), 300))
		loginResult(w, r, "unavailable")
		return
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	if err := s.st.CreateOIDCState(r.Context(), state, nonce, verifier, oidcStateTTL); err != nil {
		s.log.Error("start oidc login", "err", err)
		loginResult(w, r, "failed")
		return
	}
	http.SetCookie(w, s.oidc.cookie(s.oidc.mac("oidc-state", state)))
	http.Redirect(w, r, conf.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

// oidcCallback is where the identity provider sends the browser back to.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	q, ip := r.URL.Query(), s.clientIP(r)
	cookie, err := r.Cookie(s.oidc.cookie("").Name)
	http.SetCookie(w, s.oidc.cookie(""))
	state := q.Get("state")
	// The state must come from this browser, and works once.
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.oidc.mac("oidc-state", state))) != 1 {
		loginResult(w, r, "expired")
		return
	}
	nonce, verifier, ok, err := s.st.TakeOIDCState(r.Context(), state)
	if err != nil {
		s.log.Error("finish oidc login", "err", err)
		loginResult(w, r, "failed")
		return
	}
	if !ok {
		loginResult(w, r, "expired")
		return
	}
	if e := q.Get("error"); e != "" {
		s.log.Warn("the identity provider refused a login", "ip", ip, "error", clean(e, 100), "description", clean(q.Get("error_description"), 300))
		if e == "access_denied" {
			loginResult(w, r, "denied")
		} else {
			loginResult(w, r, "failed")
		}
		return
	}
	subject, cl, err := s.oidc.identify(r.Context(), q.Get("code"), nonce, verifier)
	if err != nil {
		msg := clean(err.Error(), 300)
		s.log.Error("finish oidc login", "ip", ip, "err", msg)
		if s.oidcEvents.allow(ip) {
			s.event(r, "warn", "auth", "", "", "sign-in through the identity provider failed from "+ip+": "+msg)
		}
		loginResult(w, r, "failed")
		return
	}
	display := clean(cmp.Or(cl.Username, cl.Name, cl.Email, subject), 100)
	who := fmt.Sprintf("%q (subject %q)", display, clean(subject, 255))
	if !s.oidc.allowed(subject, cl) {
		reason := "matches no LABWARDEN_OIDC_ALLOWED_* entry"
		if cl.Email != "" && (cl.Verified == nil || !bool(*cl.Verified)) && len(s.oidc.AllowedEmails) > 0 {
			reason += "; the provider does not confirm the email address"
		}
		s.log.Warn("refused oidc login", "ip", ip, "who", who, "reason", reason)
		if s.oidcEvents.allow("subject " + subject) {
			s.event(r, "warn", "auth", "", "", "refused sign-in through the identity provider by "+who+" from "+ip+": "+reason)
		}
		loginResult(w, r, "refused")
		return
	}
	id, err := s.st.CreateSession(r.Context(), ip, r.UserAgent(),
		store.Session{Method: store.AuthOIDC, Issuer: s.oidc.Issuer, Subject: subject, Display: display}, s.fps[store.AuthOIDC], sessionMaxAge)
	if err != nil {
		s.log.Error("create session", "err", err)
		loginResult(w, r, "failed")
		return
	}
	s.setSessionCookie(w, r, id)
	s.warnSecureCookieOverHTTP(r)
	s.event(r, "info", "auth", "", "", "admin login through the identity provider by "+who+" from "+ip)
	loginResult(w, r, "ok")
}
