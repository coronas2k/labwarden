// Package notify sends webhook alerts when scans turn up new serious findings.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// Formats: "json" posts {title, text, content, message, ...}, which Slack,
// Discord, Mattermost, Gotify and generic receivers accept; "ntfy" posts plain
// text with ntfy's Title/Priority/Tags headers.
var Formats = map[string]bool{"json": true, "ntfy": true}

type Config struct {
	URL         string // webhook URL; empty disables notifications. Never logged: it often embeds a secret.
	Format      string // json | ntfy
	MinSeverity string // Critical | High | Medium | Low
	KEV         bool   // also alert on known-exploited findings below MinSeverity
	PublicURL   string // dashboard base URL for links, optional
	Groups      []string // host group allowlist; empty alerts on every group
	FixableOnly bool     // only alert on findings with a released fix
	Window      time.Duration // alert coalescing window (default 60s, at least 30s)
	Operational bool     // also alert on stale/failing hosts, outdated vulnerable images and DB update failures
	Digest      string   // off | daily | weekly (Monday), default off
	DigestAt    string   // digest send time "HH:MM" in the server's TZ, default 07:30
	KeyFile     string // key that encrypts the URLs of stored channels; made with the first one
	BlockPrivate bool  // refuse webhook receivers on private addresses
}

// EnvChannel is the id of the channel set by the LABWARDEN_NOTIFY_* variables.
const EnvChannel int64 = 0

// Channel is one destination with its own filters. Each channel has its own
// queue, retries and record of what it was already told, so a failing one
// neither delays nor repeats messages on the others.
type Channel struct {
	ID          int64
	Name        string // empty for the environment channel
	URL         string // never logged: it often embeds a secret
	Format      string // json | ntfy
	MinSeverity string
	KEV         bool
	FixableOnly bool
	Groups      []string // empty = every group
	Scan        bool     // new findings of a scan
	Rematch     bool     // new findings of a vulnerability database update
	Operational bool
	Digest      bool
}

type Notifier struct {
	cfg      Config
	mu       sync.RWMutex
	channels []Channel // the enabled ones; read them with live
	editMu   sync.Mutex // one change to the stored channels or their key at a time
	st       *store.Store
	log      *slog.Logger
	client   *http.Client
	now      func() time.Time // replaced in tests
}

func New(cfg Config, st *store.Store, log *slog.Logger) (*Notifier, error) {
	if cfg.Format == "" {
		cfg.Format = "json"
	}
	if !Formats[cfg.Format] {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_FORMAT must be json or ntfy")
	}
	if cfg.MinSeverity == "" {
		cfg.MinSeverity = "Critical"
	}
	cfg.MinSeverity = grype.NormalizeSeverity(cfg.MinSeverity)
	if grype.SeverityRank(cfg.MinSeverity) < grype.SeverityRank("Low") {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_MIN_SEVERITY must be Critical, High, Medium or Low")
	}
	if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("LABWARDEN_NOTIFY_URL must be an http(s) URL")
		}
	}
	if cfg.Window == 0 {
		cfg.Window = 60 * time.Second
	} else if cfg.Window < 30*time.Second {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_WINDOW must be at least 30s")
	}
	switch cfg.Digest {
	case "":
		cfg.Digest = "off"
	case "off", "daily", "weekly":
	default:
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_DIGEST must be off, daily or weekly")
	}
	if cfg.DigestAt == "" {
		cfg.DigestAt = "07:30"
	}
	if _, err := time.Parse("15:04", cfg.DigestAt); err != nil {
		return nil, fmt.Errorf("LABWARDEN_NOTIFY_DIGEST_AT must be HH:MM")
	}
	cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	n := &Notifier{now: time.Now, cfg: cfg, st: st, log: log, client: &http.Client{
		Timeout: 15 * time.Second,
		// A redirect could send the alert somewhere the operator never chose.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     newTransport(policy{blockPrivate: cfg.BlockPrivate}),
	}}
	n.channels = n.envChannels()
	return n, nil
}

// envChannels returns the channel of the LABWARDEN_NOTIFY_* variables, if set.
func (n *Notifier) envChannels() []Channel {
	if n.cfg.URL == "" {
		return nil
	}
	return []Channel{{ID: EnvChannel, URL: n.cfg.URL, Format: n.cfg.Format, MinSeverity: n.cfg.MinSeverity,
		KEV: n.cfg.KEV, FixableOnly: n.cfg.FixableOnly, Groups: n.cfg.Groups, Scan: true, Rematch: true,
		Operational: n.cfg.Operational, Digest: n.cfg.Digest != "off"}}
}

// live returns the channels enabled right now.
func (n *Notifier) live() []Channel {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.Clone(n.channels)
}

func (n *Notifier) Enabled() bool { return len(n.live()) > 0 }

// each runs fn for the given channels at the same time, so one that hangs does
// not hold up the others, and adds up what they sent.
func each(chs []Channel, fn func(Channel) (int, error)) (sent int, err error) {
	counts, errs := make([]int, len(chs)), make([]error, len(chs))
	var wg sync.WaitGroup
	for i, ch := range chs {
		wg.Go(func() { counts[i], errs[i] = fn(ch) })
	}
	wg.Wait()
	for _, c := range counts {
		sent += c
	}
	return sent, errors.Join(errs...)
}

// operational returns the channels that want operational alerts.
func (n *Notifier) operational() []Channel {
	return slices.DeleteFunc(n.live(), func(c Channel) bool { return !c.Operational })
}

func (c Channel) wantsGroup(g string) bool { return len(c.Groups) == 0 || slices.Contains(c.Groups, g) }

// Accessors the job scheduler needs.
func (n *Notifier) Window() time.Duration { return n.cfg.Window }
func (n *Notifier) Digest() string        { return n.cfg.Digest }
func (n *Notifier) DigestAt() string      { return n.cfg.DigestAt }

// digestPeriod is daily or weekly. Stored channels can want a digest while
// LABWARDEN_NOTIFY_DIGEST is off, which then only concerns its own channel.
func (n *Notifier) digestPeriod() string {
	if n.cfg.Digest == "weekly" {
		return "weekly"
	}
	return "daily"
}

// Status describes the environment channel. It is safe to show in the UI: it never includes the URL.
func (n *Notifier) Status() map[string]any {
	groups := n.cfg.Groups
	if groups == nil {
		groups = []string{}
	}
	return map[string]any{
		"enabled":      n.cfg.URL != "",
		"format":       n.cfg.Format,
		"min_severity": n.cfg.MinSeverity,
		"kev":          n.cfg.KEV,
		"fixable_only": n.cfg.FixableOnly,
		"groups":       groups,
		"window_sec":   int(n.cfg.Window.Seconds()),
		"operational":  n.cfg.Operational,
		"digest":       n.cfg.Digest,
		"digest_at":    n.cfg.DigestAt,
	}
}

// Message is one alert.
type Message struct {
	Title    string
	Lines    []string
	Link     string
	Priority int // 1..5 (ntfy scale)
	Host     string
	Target   string
	Findings []store.NewFinding
}

const maxLines = 10

// flushLimit bounds one flush; a bigger backlog drains over the next windows.
const flushLimit = 5000

// maxDeliveries is how often a channel tries a pending alert before dropping it:
// with the pauses of BumpPendingAlertAttempts, for about a day.
const maxDeliveries = 30

// FlushPending hands the alerts IngestReport queued since the last run to every
// channel, then lets each channel deliver its own queue.
func (n *Notifier) FlushPending(ctx context.Context) (sent int, err error) {
	chs := n.live()
	// Without channels this empties the queue so it never grows unbounded.
	if err := n.st.RoutePendingAlerts(ctx, channelIDs(chs)); err != nil {
		return 0, err
	}
	return each(chs, func(ch Channel) (int, error) { return n.flushChannel(ctx, ch) })
}

func channelIDs(chs []Channel) []int64 {
	ids := make([]int64, len(chs))
	for i, ch := range chs {
		ids[i] = ch.ID
	}
	return ids
}

// flushChannel delivers one channel's queue. Everything in the window is
// coalesced: re-match findings become one message, scan findings one message
// per host.
func (n *Notifier) flushChannel(ctx context.Context, ch Channel) (sent int, err error) {
	rows, err := n.st.ListPendingAlerts(ctx, ch.ID, n.now(), flushLimit)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	log := n.log.With("channel", ch.ID)
	minRank := grype.SeverityRank(ch.MinSeverity)
	suppCache := map[[2]int64]map[string]bool{}
	var keep, drop []store.PendingAlert
	var dropIDs, resolvedIDs []int64
	for _, r := range rows {
		switch {
		case r.Resolved: // fixed while the receiver was down, or its image has another name now
			resolvedIDs = append(resolvedIDs, r.ID)
			continue
		case r.Kind == "rematch" && !ch.Rematch, r.Kind != "rematch" && !ch.Scan:
		case !ch.wantsGroup(r.Group):
		case ch.FixableOnly && r.FixState != "fixed":
		case grype.SeverityRank(r.Severity) < minRank && !(ch.KEV && r.KEV):
		default:
			k := [2]int64{r.HostID, r.TargetID}
			sup, ok := suppCache[k]
			if !ok {
				var serr error
				sup, serr = n.st.SuppressedVulnsForTarget(ctx, r.HostID, r.TargetID)
				if serr != nil {
					log.Warn("notification: read triage", "err", serr)
					sup = nil
				}
				suppCache[k] = sup
			}
			if !sup[r.VulnID] {
				keep = append(keep, r)
				continue
			}
		}
		dropIDs = append(dropIDs, r.ID)
	}
	// An upload and a re-match can both queue the same vulnerability on one
	// target; alert on it once.
	type vulnKey struct {
		v string
		t int64
	}
	seen := map[vulnKey]bool{}
	for _, r := range keep {
		k := vulnKey{r.VulnID, r.TargetID}
		if seen[k] {
			dropIDs = append(dropIDs, r.ID)
			continue
		}
		seen[k] = true
		drop = append(drop, r)
	}
	if err := n.st.DeletePendingAlerts(ctx, dropIDs); err != nil {
		return 0, err
	}
	if err := n.st.ResolvePendingAlerts(ctx, resolvedIDs); err != nil {
		return 0, err
	}

	var rematch []store.PendingAlert
	var hostOrder []int64
	byHost := map[int64][]store.PendingAlert{}
	hostName := map[int64]string{}
	for _, r := range drop {
		if r.Kind == "rematch" {
			rematch = append(rematch, r)
			continue
		}
		if _, ok := byHost[r.HostID]; !ok {
			hostOrder = append(hostOrder, r.HostID)
		}
		byHost[r.HostID] = append(byHost[r.HostID], r)
		hostName[r.HostID] = r.Host
	}
	type pendingMsg struct {
		msg   Message
		ids   []int64
		first bool // has alerts not tried before
	}
	untried := func(rs []store.PendingAlert) bool {
		return slices.ContainsFunc(rs, func(r store.PendingAlert) bool { return r.Attempts == 0 })
	}
	var msgs []pendingMsg
	if len(rematch) > 0 {
		msgs = append(msgs, pendingMsg{n.rematchMessage(rematch), idsOf(rematch), untried(rematch)})
	}
	for _, id := range hostOrder {
		rs := byHost[id]
		msgs = append(msgs, pendingMsg{n.scanMessage(hostName[id], id, rs), idsOf(rs), untried(rs)})
	}
	var down error // set once the receiver times out
	failed := false
	for _, p := range msgs {
		err := down
		if err == nil {
			err = n.send(ctx, ch, p.msg)
		}
		if err != nil {
			if ctx.Err() != nil { // the job was stopped: not the receiver's fault
				return sent, ctx.Err()
			}
			dropped, berr := n.st.BumpPendingAlertAttempts(ctx, p.ids, n.now(), maxDeliveries)
			if berr != nil {
				log.Warn("notification: bump attempts", "err", berr)
			}
			failed = true
			if dropped > 0 {
				log.Warn("notification dropped", "host", p.msg.Host, "err", err, "dropped", dropped)
				_ = n.st.AddEvent(ctx, store.Event{Level: "warn", Source: "system", Host: p.msg.Host,
					Message: fmt.Sprintf("%s; gave up on %d alert(s) after %d tries", ch.failure(err), dropped, maxDeliveries)})
			}
			if down != nil { // already reported; don't wait for the timeout again
				continue
			}
			if dropped == 0 {
				log.Warn("notification failed", "host", p.msg.Host, "err", err)
				if p.first { // the retries would fill the activity log
					_ = n.st.AddEvent(ctx, store.Event{Level: "warn", Source: "system", Host: p.msg.Host,
						Message: ch.failure(err) + "; retrying for up to a day"})
				}
			}
			if timedOut(err) {
				down = err
			}
			continue
		}
		if err := n.st.DeletePendingAlerts(ctx, p.ids); err != nil {
			return sent, err
		}
		sent++
	}
	if sent > 0 && !failed { // the receiver is back: send what still waits at the next flush
		return sent, n.st.WakePendingAlerts(ctx, ch.ID)
	}
	return sent, nil
}

// failure is the event text for a failed delivery.
func (c Channel) failure(err error) string {
	if c.Name == "" {
		return "notification failed: " + err.Error()
	}
	return fmt.Sprintf("notification to %q failed: %v", c.Name, err)
}

func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func idsOf(rows []store.PendingAlert) []int64 {
	ids := make([]int64, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	return ids
}

func sortPending(rows []store.PendingAlert) {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].KEV != rows[j].KEV {
			return rows[i].KEV
		}
		if grype.SeverityRank(rows[i].Severity) != grype.SeverityRank(rows[j].Severity) {
			return grype.SeverityRank(rows[i].Severity) > grype.SeverityRank(rows[j].Severity)
		}
		return rows[i].VulnID < rows[j].VulnID
	})
}

func pline(r store.PendingAlert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s", r.VulnID, r.Severity)
	if r.KEV {
		b.WriteString(", known exploited")
	}
	fmt.Fprintf(&b, ") in %s %s", r.PkgName, r.PkgVersion)
	if r.FixVersions != "" {
		b.WriteString(", fixed in " + r.FixVersions)
	}
	return b.String()
}

func priority(rows []store.PendingAlert) int {
	for _, r := range rows {
		if r.KEV || r.Severity == "Critical" {
			return 5
		}
	}
	return 4
}

func noun(n int) string {
	if n == 1 {
		return "vulnerability"
	}
	return "vulnerabilities"
}

// rematchMessage coalesces every re-match finding of the window into one
// alert, across hosts and targets.
func (n *Notifier) rematchMessage(rows []store.PendingAlert) Message {
	sortPending(rows)
	hosts := map[string]bool{}
	for _, r := range rows {
		hosts[r.Host] = true
	}
	msg := Message{
		Title:    fmt.Sprintf("%d new %s after the DB re-match (%d hosts)", len(rows), noun(len(rows)), len(hosts)),
		Priority: priority(rows),
	}
	for i, r := range rows {
		if i == maxLines {
			msg.Lines = append(msg.Lines, fmt.Sprintf("…and %d more", len(rows)-maxLines))
			break
		}
		msg.Lines = append(msg.Lines, pline(r)+" — "+r.Host+" "+r.Target)
	}
	if n.cfg.PublicURL != "" {
		msg.Link = n.cfg.PublicURL
	}
	return msg
}

// scanMessage groups the scan findings of one host, one alert per host.
func (n *Notifier) scanMessage(host string, hostID int64, rows []store.PendingAlert) Message {
	sortPending(rows)
	msg := Message{
		Title:    fmt.Sprintf("%d new %s on %s", len(rows), noun(len(rows)), host),
		Host:     host,
		Priority: priority(rows),
	}
	var target string
	for i, r := range rows {
		if i == maxLines {
			msg.Lines = append(msg.Lines, fmt.Sprintf("…and %d more", len(rows)-maxLines))
			break
		}
		if r.Target != target {
			target = r.Target
			msg.Lines = append(msg.Lines, "Target: "+target)
		}
		msg.Lines = append(msg.Lines, pline(r))
	}
	if n.cfg.PublicURL != "" {
		msg.Link = fmt.Sprintf("%s/hosts/%d", n.cfg.PublicURL, hostID)
	}
	return msg
}

// CheckOperational sends host-health and outdated-vulnerable-image alerts,
// each only when the situation changed since the channel was last told.
func (n *Notifier) CheckOperational(ctx context.Context) (sent int, err error) {
	chs := n.operational()
	if len(chs) == 0 {
		return 0, nil
	}
	hosts, err := n.st.HostStatuses(ctx)
	if err != nil {
		return 0, err
	}
	return each(chs, func(ch Channel) (int, error) { return n.checkChannel(ctx, ch, hosts) })
}

func (n *Notifier) checkChannel(ctx context.Context, ch Channel, hosts []store.HostHealth) (sent int, err error) {
	hostStates, err := n.st.ListOpState(ctx, ch.ID, "host")
	if err != nil {
		return 0, err
	}
	imageStates, err := n.st.ListOpState(ctx, ch.ID, "image")
	if err != nil {
		return 0, err
	}
	// Forget recovered hosts before sending anything: a receiver that times out
	// ends the check early, and their next outage must still alert. That holds for
	// hosts outside the channel's groups too: the groups can change.
	for _, h := range hosts {
		if h.Status == "ok" && hostStates[h.Name] != "" {
			if err := n.st.DeleteOpState(ctx, ch.ID, "host", h.Name); err != nil {
				return 0, err
			}
		}
	}
	for _, h := range hosts {
		if !ch.wantsGroup(h.Group) {
			continue
		}
		prev := hostStates[h.Name]
		switch h.Status {
		case "stale", "failing":
			if prev == h.Status {
				continue
			}
			text := "has not reported in"
			if h.Status == "failing" {
				text = "last reported a failed run"
			}
			msg := Message{Title: fmt.Sprintf("Host %s is %s", h.Name, h.Status), Host: h.Name,
				Priority: 4, Lines: []string{fmt.Sprintf("Host %s (%s): %s.", h.Name, h.Group, text)}}
			if err := n.sendOp(ctx, ch, msg); err != nil {
				if timedOut(err) || ctx.Err() != nil {
					return sent, ctx.Err() // the next check tries again
				}
				continue
			}
			if err := n.st.SetOpState(ctx, ch.ID, "host", h.Name, h.Status); err != nil {
				return sent, err
			}
			sent++
		}
	}
	imgs, err := n.st.OutdatedVulnerableImages(ctx, ch.Groups)
	if err != nil {
		return sent, err
	}
	for _, im := range imgs {
		subject := im.Repository + ":" + im.Tag
		state := im.UpstreamDigest
		if state == "" {
			state = im.NewestTag
		}
		if state == "" || imageStates[subject] == state {
			continue
		}
		var what string
		switch {
		case im.Drift && im.NewestTag != "":
			what = fmt.Sprintf("a rebuild upstream and a newer tag %s", im.NewestTag)
		case im.Drift:
			what = "a rebuild upstream"
		default:
			what = "a newer tag " + im.NewestTag
		}
		msg := Message{Title: fmt.Sprintf("Outdated vulnerable image %s", subject),
			Priority: 4,
			Lines: []string{
				fmt.Sprintf("%s (%s) has %s and %d critical, %d known-exploited vulnerabilities.",
					im.Repository+":"+im.Tag, strings.Join(im.Hosts, ", "), what, im.Critical, im.KEV),
			}}
		if n.cfg.PublicURL != "" {
			msg.Link = n.cfg.PublicURL + "/images"
		}
		if err := n.sendOp(ctx, ch, msg); err != nil {
			if timedOut(err) || ctx.Err() != nil {
				return sent, ctx.Err()
			}
			continue
		}
		if err := n.st.SetOpState(ctx, ch.ID, "image", subject, state); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

// sendOp delivers an operational alert; failures are logged and recorded
// without a URL (send strips it) and leave the op state unset for a retry.
func (n *Notifier) sendOp(ctx context.Context, ch Channel, msg Message) error {
	if err := n.send(ctx, ch, msg); err != nil {
		n.log.Warn("operational alert failed", "channel", ch.ID, "err", err)
		_ = n.st.AddEvent(ctx, store.Event{Level: "warn", Source: "system", Host: msg.Host,
			Message: ch.failure(err)})
		return err
	}
	return nil
}

// AlertDBFailure alerts each channel once while the vulnerability DB update
// keeps failing.
func (n *Notifier) AlertDBFailure(ctx context.Context, errMsg string) {
	if len(errMsg) > 500 {
		errMsg = errMsg[:500] + "…"
	}
	msg := Message{Title: "Vulnerability DB update is failing", Priority: 4,
		Lines: []string{"The daily Grype DB update keeps failing; scans use the previous DB.", errMsg}}
	_, err := each(n.operational(), func(ch Channel) (int, error) {
		prev, _, err := n.st.GetOpState(ctx, ch.ID, "db_update", "grype-db")
		if err != nil || prev == "failing" {
			return 0, err
		}
		if n.sendOp(ctx, ch, msg) != nil { // logged there
			return 0, nil
		}
		return 1, n.st.SetOpState(ctx, ch.ID, "db_update", "grype-db", "failing")
	})
	if err != nil {
		n.log.Warn("op state", "err", err)
	}
}

// ClearDBFailure resets the failure state after a successful DB update.
func (n *Notifier) ClearDBFailure(ctx context.Context) {
	for _, ch := range n.operational() {
		if err := n.st.DeleteOpState(ctx, ch.ID, "db_update", "grype-db"); err != nil {
			n.log.Warn("op state delete", "channel", ch.ID, "err", err)
		}
	}
}

// SendDigest posts the daily or weekly summary to every channel that wants it.
// run names this digest: a retry with the same run skips the channels that
// already have it.
func (n *Notifier) SendDigest(ctx context.Context, run string) error {
	_, err := each(n.live(), func(ch Channel) (int, error) {
		if !ch.Digest {
			return 0, nil
		}
		prev, _, err := n.st.GetOpState(ctx, ch.ID, "digest", "last")
		if err != nil || prev == run {
			return 0, err
		}
		if err := n.sendDigest(ctx, ch); err != nil {
			return 0, fmt.Errorf("digest to channel %d: %w", ch.ID, err)
		}
		return 1, n.st.SetOpState(ctx, ch.ID, "digest", "last", run)
	})
	return err
}

func (n *Notifier) sendDigest(ctx context.Context, ch Channel) error {
	days, period := 1, n.digestPeriod()
	if period == "weekly" {
		days = 7
	}
	d, err := n.st.DigestSummary(ctx, days, ch.Groups)
	if err != nil {
		return err
	}
	msg := Message{
		Title:    fmt.Sprintf("LabWarden %s digest", period),
		Priority: 3,
		Lines: []string{
			fmt.Sprintf("Last %d day(s): %d new findings, %d fixed.", d.Days, d.NewFindings, d.FixedFindings),
			fmt.Sprintf("Open now: %d critical, %d high, %d known-exploited.", d.OpenCritical, d.OpenHigh, d.OpenKEV),
			fmt.Sprintf("%d outdated images, %d stale hosts, %d failing hosts.", d.OutdatedImages, d.StaleHosts, d.FailingHosts),
		},
	}
	if d.EOLUnavailable {
		n.log.Warn("digest: end-of-life data unavailable")
		msg.Lines = append(msg.Lines, "End of life (EOL): unavailable.")
	} else if d.EOLHosts > 0 || d.EOLTargets > 0 {
		msg.Lines = append(msg.Lines, fmt.Sprintf("End of life (EOL): %d hosts, %d targets.", d.EOLHosts, d.EOLTargets))
	}
	if n.cfg.PublicURL != "" {
		msg.Link = n.cfg.PublicURL
	}
	return n.send(ctx, ch, msg)
}

// Alerting returns the findings worth an alert: at or above MinSeverity, or
// known-exploited when KEV is on, minus anything triaged away. Each
// vulnerability appears once.
func (n *Notifier) Alerting(found []store.NewFinding, suppressed map[string]bool) []store.NewFinding {
	minRank := grype.SeverityRank(n.cfg.MinSeverity)
	seen := map[string]bool{}
	var out []store.NewFinding
	for _, f := range found {
		if seen[f.VulnID] || suppressed[f.VulnID] {
			continue
		}
		if grype.SeverityRank(f.Severity) >= minRank || (n.cfg.KEV && f.KEV) {
			seen[f.VulnID] = true
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		return grype.SeverityRank(out[i].Severity) > grype.SeverityRank(out[j].Severity)
	})
	return out
}

// Test sends a sample alert to the environment channel so the configuration can be checked from the UI.
func (n *Notifier) Test(ctx context.Context) error {
	if n.cfg.URL == "" {
		return errors.New("notifications are not configured (set LABWARDEN_NOTIFY_URL)")
	}
	return n.Send(ctx, n.testMessage(n.envChannels()[0]))
}

func (n *Notifier) testMessage(ch Channel) Message {
	msg := Message{Title: "LabWarden test notification", Priority: 3, Lines: []string{"Notifications are working."}}
	if ch.Scan || ch.Rematch {
		msg.Lines[0] += " You will be alerted about new " + ch.MinSeverity + "+ findings"
		if ch.KEV {
			msg.Lines[0] += " and known-exploited ones"
		}
		msg.Lines[0] += "."
	}
	if n.cfg.PublicURL != "" {
		msg.Link = n.cfg.PublicURL
	}
	return msg
}

// Send delivers one message to the environment channel.
func (n *Notifier) Send(ctx context.Context, msg Message) error {
	return n.send(ctx, Channel{URL: n.cfg.URL, Format: n.cfg.Format}, msg)
}

// send delivers one message to a channel. Errors never contain its URL.
func (n *Notifier) send(ctx context.Context, ch Channel, msg Message) error {
	text := strings.Join(msg.Lines, "\n")
	if msg.Link != "" {
		text += "\n" + msg.Link
	}
	var body []byte
	header := http.Header{}
	switch ch.Format {
	case "ntfy":
		body = []byte(text)
		header.Set("Content-Type", "text/plain; charset=utf-8")
		header.Set("Title", msg.Title)
		header.Set("Priority", fmt.Sprint(msg.Priority))
		header.Set("Tags", "rotating_light")
		if msg.Link != "" {
			header.Set("Click", msg.Link)
		}
	default:
		full := "**" + msg.Title + "**\n" + text
		if len(full) > 1900 { // Discord rejects content over 2000 characters
			full = full[:1900] + "…"
		}
		payload := map[string]any{
			"title":   msg.Title,
			"text":    full,
			"content": full,
			"message": text,
			"host":    msg.Host,
			"target":  msg.Target,
			"link":    msg.Link,
		}
		if msg.Findings != nil {
			payload["findings"] = msg.Findings
		}
		var err error
		if body, err = json.Marshal(payload); err != nil {
			return err
		}
		header.Set("Content-Type", "application/json")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook request")
	}
	req.Header = header
	resp, err := n.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // strip the URL, which may embed a secret
			err = ue.Err
		}
		return fmt.Errorf("webhook request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("webhook returned %s: redirects are not followed, use the final URL", status(resp.StatusCode))
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned %s", status(resp.StatusCode))
	}
	return nil
}

// status leaves out the receiver's own wording, which could repeat the URL.
func status(code int) string { return strings.TrimSpace(fmt.Sprintf("%d %s", code, http.StatusText(code))) }
