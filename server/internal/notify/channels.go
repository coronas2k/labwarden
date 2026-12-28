package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/coronas2k/labwarden/server/internal/grype"
	"github.com/coronas2k/labwarden/server/internal/store"
)

// Channels managed in the dashboard. Their URLs are write-only: encrypted in
// the database with the key file, and never returned, logged or put in events.

var errDamaged = errors.New("the stored settings of this channel are damaged; delete it and add it again")

// Events a channel can subscribe to.
var channelEvents = []string{"scan", "rematch", "op", "digest"}

// ChannelInfo describes a channel without its URL.
type ChannelInfo struct {
	store.NotifyChannel
	HasSecret bool   `json:"has_secret"`
	ReadOnly  bool   `json:"read_only"`       // set by LABWARDEN_NOTIFY_*
	Error     string `json:"error,omitempty"` // why it cannot send
}

// ChannelInput changes a channel; nil fields keep their value (or, for a new
// channel, get the default).
type ChannelInput struct {
	Name        *string   `json:"name"`
	URL         *string   `json:"url"`
	Enabled     *bool     `json:"enabled"`
	Format      *string   `json:"format"`
	MinSeverity *string   `json:"min_severity"`
	KEV         *bool     `json:"kev"`
	FixableOnly *bool     `json:"fixable_only"`
	Groups      *[]string `json:"groups"`
	Events      *[]string `json:"events"`
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", store.ErrInvalid, fmt.Sprintf(format, args...))
}

func hasControl(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl)
}

// apply checks the input and copies it onto c, all but the URL.
func (in ChannelInput) apply(c *store.NotifyChannel) error {
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || utf8.RuneCountInString(name) > 64 || hasControl(name) {
			return invalid("name must have 1-64 characters")
		}
		c.Name = name
	}
	if in.Enabled != nil {
		c.Enabled = *in.Enabled
	}
	if in.Format != nil {
		if !Formats[*in.Format] {
			return invalid("format must be json or ntfy")
		}
		c.Format = *in.Format
	}
	if in.MinSeverity != nil {
		sev := grype.NormalizeSeverity(*in.MinSeverity)
		if grype.SeverityRank(sev) < grype.SeverityRank("Low") {
			return invalid("min_severity must be Critical, High, Medium or Low")
		}
		c.MinSeverity = sev
	}
	if in.KEV != nil {
		c.KEV = *in.KEV
	}
	if in.FixableOnly != nil {
		c.FixableOnly = *in.FixableOnly
	}
	if in.Groups != nil {
		groups := []string{}
		for _, g := range *in.Groups {
			g = strings.TrimSpace(g)
			if g == "" || len(g) > 64 || hasControl(g) {
				return invalid("groups must have 1-64 characters each")
			}
			if !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
		}
		if len(groups) > 50 {
			return invalid("at most 50 groups")
		}
		c.Groups = groups
	}
	if in.Events != nil {
		for _, e := range *in.Events {
			if !slices.Contains(channelEvents, e) {
				return invalid("events must be from: %s", strings.Join(channelEvents, ", "))
			}
		}
		if len(*in.Events) == 0 {
			return invalid("choose at least one event")
		}
		// Kept in a fixed order, each once.
		c.Events = slices.DeleteFunc(slices.Clone(channelEvents), func(e string) bool { return !slices.Contains(*in.Events, e) })
	}
	return nil
}

// checkURL validates a webhook URL and returns the part that is safe to show.
// Its errors never repeat the URL.
func (n *Notifier) checkURL(raw string) (target string, err error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || len(raw) > 2048 || hasControl(raw) {
		return "", invalid("url must be an http(s) URL of at most 2048 characters")
	}
	if err := (policy{blockPrivate: n.cfg.BlockPrivate}).checkHost(u); err != nil {
		return "", invalid("%v", err)
	}
	return redact(u), nil
}

func redact(u *url.URL) string { return u.Scheme + "://" + u.Host + "/…" }

// Load reads the stored channels at startup. A channel whose URL cannot be
// decrypted stays off and says so; the others and the dashboard keep working.
func (n *Notifier) Load(ctx context.Context) error {
	n.editMu.Lock()
	defer n.editMu.Unlock()
	locked, err := n.reload(ctx)
	if err != nil {
		return err
	}
	for name, reason := range locked {
		n.log.Error("notification channel is off", "channel", name, "err", reason)
		_ = n.st.AddEvent(ctx, store.Event{Level: "error", Source: "system",
			Message: fmt.Sprintf("notification channel %q is off: %v", name, reason)})
	}
	return nil
}

// reload makes the stored channels the live ones and returns the enabled ones
// that cannot send. Callers hold editMu.
func (n *Notifier) reload(ctx context.Context) (locked map[string]error, err error) {
	stored, err := n.st.ListNotifyChannels(ctx)
	if err != nil {
		return nil, err
	}
	live := n.envChannels()
	locked = map[string]error{}
	key, keyErr := readKey(n.cfg.KeyFile)
	for _, c := range stored {
		if !c.Enabled {
			continue
		}
		ch, err := open(c, key, keyErr)
		if err != nil {
			locked[c.Name] = err
			continue
		}
		live = append(live, ch)
	}
	n.mu.Lock()
	n.channels = live
	n.mu.Unlock()
	n.st.SetNotificationsEnabled(len(live) > 0)
	return locked, nil
}

// open decrypts a stored channel.
func open(c store.NotifyChannel, key []byte, keyErr error) (Channel, error) {
	if c.Damaged {
		return Channel{}, errDamaged
	}
	if keyErr != nil {
		return Channel{}, keyErr
	}
	u, err := unseal(key, c.ID, c.SealedURL)
	if err != nil {
		return Channel{}, err
	}
	wants := func(e string) bool { return slices.Contains(c.Events, e) }
	return Channel{ID: c.ID, Name: c.Name, URL: u, Format: c.Format, MinSeverity: c.MinSeverity, KEV: c.KEV,
		FixableOnly: c.FixableOnly, Groups: c.Groups,
		Scan: wants("scan"), Rematch: wants("rematch"), Operational: wants("op"), Digest: wants("digest")}, nil
}

// Channels lists every channel, the environment one first.
func (n *Notifier) Channels(ctx context.Context) ([]ChannelInfo, error) {
	stored, err := n.st.ListNotifyChannels(ctx)
	if err != nil {
		return nil, err
	}
	out := []ChannelInfo{}
	for _, ch := range n.envChannels() {
		u, err := url.Parse(ch.URL)
		if err != nil {
			return nil, errors.New("invalid LABWARDEN_NOTIFY_URL")
		}
		c := store.NotifyChannel{ID: ch.ID, Name: "LABWARDEN_NOTIFY_URL", Enabled: true, Format: ch.Format,
			MinSeverity: ch.MinSeverity, KEV: ch.KEV, FixableOnly: ch.FixableOnly, Groups: append([]string{}, ch.Groups...),
			Events: []string{"scan", "rematch"}, Target: redact(u)}
		if ch.Operational {
			c.Events = append(c.Events, "op")
		}
		if ch.Digest {
			c.Events = append(c.Events, "digest")
		}
		out = append(out, ChannelInfo{NotifyChannel: c, HasSecret: true, ReadOnly: true})
	}
	key, keyErr := readKey(n.cfg.KeyFile)
	for _, c := range stored {
		out = append(out, info(c, key, keyErr))
	}
	return out, nil
}

func info(c store.NotifyChannel, key []byte, keyErr error) ChannelInfo {
	i := ChannelInfo{NotifyChannel: c, HasSecret: true}
	if _, err := open(c, key, keyErr); err != nil {
		i.Error = err.Error()
	}
	return i
}

// writeKey returns the key for encrypting a URL. It makes one only while no
// channel is stored: a new key next to channels sealed with a lost one would
// hide that they need the old file back. For the same reason the key must open
// every stored channel: otherwise no single key would open them all.
func (n *Notifier) writeKey(ctx context.Context) ([]byte, error) {
	stored, err := n.st.ListNotifyChannels(ctx)
	if err != nil {
		return nil, err
	}
	key, err := readKey(n.cfg.KeyFile)
	if errors.Is(err, errKeyMissing) {
		if len(stored) == 0 {
			if key, err = createKey(n.cfg.KeyFile); err != nil {
				return nil, fmt.Errorf("create notify.key: %w", err)
			}
			return key, nil
		}
		return nil, fmt.Errorf("%w: %v; restore it from a backup, or delete the stored channels and add them again", store.ErrConflict, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v; restore it from a backup, or delete the stored channels and the file", store.ErrConflict, err)
	}
	for _, c := range stored {
		if _, err := unseal(key, c.ID, c.SealedURL); err != nil {
			return nil, fmt.Errorf("%w: channel %q: %v; restore the right key file from a backup, or delete this channel and add it again", store.ErrConflict, c.Name, err)
		}
	}
	return key, nil
}

// routeEarlier hands the waiting alerts to the channels live now, so a channel
// about to be turned on gets only later ones.
func (n *Notifier) routeEarlier(ctx context.Context) error {
	return n.st.RoutePendingAlerts(ctx, channelIDs(n.live()))
}

// CreateChannel stores a channel and starts using it.
func (n *Notifier) CreateChannel(ctx context.Context, in ChannelInput) (*ChannelInfo, error) {
	if in.Name == nil || in.URL == nil {
		return nil, invalid("name and url are required")
	}
	c := store.NotifyChannel{Enabled: true, Format: "json", MinSeverity: "Critical", KEV: true, Events: []string{"scan", "rematch"}, Groups: []string{}}
	if err := in.apply(&c); err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(*in.URL)
	var err error
	if c.Target, err = n.checkURL(raw); err != nil {
		return nil, err
	}
	n.editMu.Lock()
	defer n.editMu.Unlock()
	key, err := n.writeKey(ctx)
	if err != nil {
		return nil, err
	}
	if err := n.routeEarlier(ctx); err != nil {
		return nil, err
	}
	saved, err := n.st.CreateNotifyChannel(ctx, c, func(id int64) ([]byte, error) { return seal(key, id, raw) })
	if err != nil {
		return nil, err
	}
	return n.changed(ctx, saved)
}

// UpdateChannel changes a stored channel; without a new URL it keeps the old one.
func (n *Notifier) UpdateChannel(ctx context.Context, id int64, in ChannelInput) (*ChannelInfo, error) {
	n.editMu.Lock()
	defer n.editMu.Unlock()
	var sealed []byte
	var target string
	if in.URL != nil {
		raw := strings.TrimSpace(*in.URL)
		var err error
		if target, err = n.checkURL(raw); err != nil {
			return nil, err
		}
		key, err := n.writeKey(ctx)
		if err != nil {
			return nil, err
		}
		if sealed, err = seal(key, id, raw); err != nil {
			return nil, err
		}
	}
	if in.Enabled != nil && *in.Enabled {
		if err := n.routeEarlier(ctx); err != nil {
			return nil, err
		}
	}
	saved, err := n.st.UpdateNotifyChannel(ctx, id, func(c *store.NotifyChannel) error {
		if sealed != nil {
			c.SealedURL, c.Target = sealed, target
		}
		return in.apply(c)
	})
	if err != nil {
		return nil, err
	}
	return n.changed(ctx, saved)
}

// changed puts a saved change into effect, even when the client has gone.
func (n *Notifier) changed(ctx context.Context, c *store.NotifyChannel) (*ChannelInfo, error) {
	if _, err := n.reload(context.WithoutCancel(ctx)); err != nil {
		return nil, err
	}
	key, keyErr := readKey(n.cfg.KeyFile)
	i := info(*c, key, keyErr)
	return &i, nil
}

// DeleteChannel removes a stored channel and returns its name.
func (n *Notifier) DeleteChannel(ctx context.Context, id int64) (string, error) {
	n.editMu.Lock()
	defer n.editMu.Unlock()
	name, err := n.st.DeleteNotifyChannel(ctx, id)
	if err != nil {
		return "", err
	}
	_, err = n.reload(context.WithoutCancel(ctx))
	return name, err
}

// TestChannel sends a sample alert to a stored channel, enabled or not.
func (n *Notifier) TestChannel(ctx context.Context, id int64) error {
	c, err := n.st.GetNotifyChannel(ctx, id)
	if err != nil {
		return err
	}
	key, keyErr := readKey(n.cfg.KeyFile)
	ch, err := open(*c, key, keyErr)
	if err != nil {
		return fmt.Errorf("%w: %v", store.ErrConflict, err)
	}
	if err := n.send(ctx, ch, n.testMessage(ch)); err != nil {
		return &DeliveryError{err}
	}
	return nil
}

// DeliveryError is a failure of the receiver, safe to show: send keeps the URL
// out of its errors.
type DeliveryError struct{ err error }

func (e *DeliveryError) Error() string { return e.err.Error() }
func (e *DeliveryError) Unwrap() error { return e.err }
