// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// Channel kinds.
const (
	KindSlack     = "slack"     // incoming webhook: alerts with a link
	KindSlackApp  = "slack-app" // a Slack app: buttons answer in Slack
	KindTeams     = "teams"
	KindDiscord   = "discord"
	KindEmail     = "email"
	KindWebhook   = "webhook"
	KindPagerDuty = "pagerduty"
	KindDesktop   = "desktop"
)

// Kinds lists the channel kinds in the order they are shown.
var Kinds = []string{KindSlack, KindSlackApp, KindTeams, KindDiscord, KindEmail, KindWebhook, KindPagerDuty, KindDesktop}

// KindLabel is the name of a kind.
func KindLabel(kind string) string {
	switch kind {
	case KindSlack:
		return "Slack (alerts only)"
	case KindSlackApp:
		return "Slack (answer in Slack)"
	case KindTeams:
		return "Microsoft Teams"
	case KindDiscord:
		return "Discord"
	case KindEmail:
		return "Email"
	case KindWebhook:
		return "Webhook"
	case KindPagerDuty:
		return "PagerDuty"
	case KindDesktop:
		return "This computer"
	}
	return kind
}

func init() {
	store.Register("notify", 2, `
CREATE TABLE notify_channels(
	id           TEXT PRIMARY KEY,
	kind         TEXT NOT NULL,
	enabled      INTEGER NOT NULL DEFAULT 1,
	categories   TEXT NOT NULL,
	ignore_quiet INTEGER NOT NULL DEFAULT 0,
	settings     TEXT NOT NULL,
	created_at   TEXT NOT NULL,
	created_by   TEXT NOT NULL DEFAULT '',
	changed_at   TEXT NOT NULL,
	changed_by   TEXT NOT NULL DEFAULT ''
);
CREATE TABLE notify_settings(
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	value      TEXT NOT NULL,
	changed_at TEXT NOT NULL,
	changed_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE notify_marks(name TEXT PRIMARY KEY, value TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE notify_queue(
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	key           TEXT NOT NULL,
	channel       TEXT NOT NULL,
	category      TEXT NOT NULL,
	urgent        INTEGER NOT NULL DEFAULT 0,
	event         TEXT NOT NULL,
	state         TEXT NOT NULL CHECK(state IN ('waiting','sending','sent','failed','dropped')),
	not_before_ms INTEGER NOT NULL,
	expires_ms    INTEGER NOT NULL DEFAULT 0,
	lease_ms      INTEGER NOT NULL DEFAULT 0,
	lease_by      TEXT NOT NULL DEFAULT '',
	tries         INTEGER NOT NULL DEFAULT 0,
	error         TEXT NOT NULL DEFAULT '',
	message       TEXT NOT NULL DEFAULT '',
	created_ms    INTEGER NOT NULL,
	done_ms       INTEGER NOT NULL DEFAULT 0,
	UNIQUE(key, channel)
);
CREATE INDEX notify_queue_due ON notify_queue(state, not_before_ms);
CREATE INDEX notify_queue_done ON notify_queue(channel, done_ms);
CREATE TABLE notify_slack_messages(
	thread  TEXT NOT NULL,
	channel TEXT NOT NULL,
	place   TEXT NOT NULL,
	ts      TEXT NOT NULL,
	event   TEXT NOT NULL,
	at      TEXT NOT NULL,
	PRIMARY KEY(thread, channel, ts)
);`)
}

// ChannelSettings are the parts of a channel that are not secret.
type ChannelSettings struct {
	Label string `json:"label,omitempty"`
	// Email.
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Security string   `json:"security,omitempty"`
	Username string   `json:"username,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	// URL is the address of a webhook or of PagerDuty. The address of a chat
	// webhook is a secret and is not kept here.
	URL string `json:"url,omitempty"`
	// SlackChannel is where a Slack app posts.
	SlackChannel string `json:"slack_channel,omitempty"`
	SlackAPI     string `json:"slack_api,omitempty"`
	// Env names environment variables that hold secrets, by secret name.
	Env map[string]string `json:"env,omitempty"`
}

// Channel is one place alerts go to.
type Channel struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Enabled channels get alerts.
	Enabled    bool       `json:"enabled"`
	Categories []Category `json:"categories"`
	// IgnoreQuiet sends to this channel in quiet hours too.
	IgnoreQuiet bool            `json:"ignore_quiet"`
	Settings    ChannelSettings `json:"settings"`
	CreatedAt   time.Time       `json:"created_at,omitzero"`
	CreatedBy   string          `json:"created_by,omitempty"`
	ChangedAt   time.Time       `json:"changed_at,omitzero"`
	ChangedBy   string          `json:"changed_by,omitempty"`
	// FromFile is true for the channel named in the Kestiro settings file.
	FromFile bool `json:"from_file,omitempty"`
}

// Name is what people call the channel.
func (c Channel) Name() string {
	if c.Settings.Label != "" {
		return c.Settings.Label
	}
	return KindLabel(c.Kind)
}

// Wants reports whether the channel takes a category.
func (c Channel) Wants(cat Category) bool { return slices.Contains(c.Categories, cat) }

// SecretNames are the secrets a kind can have.
func SecretNames(kind string) []string {
	switch kind {
	case KindSlack, KindTeams, KindDiscord:
		return []string{"url"}
	case KindSlackApp:
		return []string{"bot_token", "app_token", "signing_secret"}
	case KindEmail:
		return []string{"password"}
	case KindWebhook:
		return []string{"secret"}
	case KindPagerDuty:
		return []string{"routing_key"}
	}
	return nil
}

// Secrets keeps channel secrets (pkg/keys: the system keychain or the
// encrypted key file).
type Secrets interface {
	Set(name, secret string) error
	Delete(name string) error
	Lookup(name string, envNames ...string) (secret, source string, err error)
}

// Errors.
var (
	ErrNoChannel  = errors.New("there is no such alert channel")
	ErrBadChannel = errors.New("the alert channel is not complete")
)

// ChannelStore keeps the channels a person set up.
type ChannelStore struct {
	DB   *store.DB
	Keys Secrets
	Now  func() time.Time
	// Getenv reads environment variables named in a channel (default os.Getenv).
	Getenv func(string) string
	// Client is used by HTTP channels (tests).
	Client *http.Client
	// Fallback are channels from the settings file. A stored channel with
	// the same id wins.
	Fallback []Channel
	// Offline sends nothing over the network: only this computer's own
	// notifications are left.
	Offline bool
	// DesktopRun replaces how this computer's notifications are shown.
	// Only tests set it.
	DesktopRun func(ctx context.Context, env []string, name string, args ...string) error
	// MailTLS replaces how the certificate of a mail server is checked. Only
	// tests set it.
	MailTLS *tls.Config
}

// Sends reports whether alerts go to a channel from this program.
func (s *ChannelStore) Sends(c Channel) bool {
	return c.Enabled && (!s.Offline || c.Kind == KindDesktop)
}

func (s *ChannelStore) now() time.Time { return clock(s.Now).UTC() }

func (s *ChannelStore) getenv(n string) string {
	if s.Getenv != nil {
		return s.Getenv(n)
	}
	return os.Getenv(n)
}

var channelID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// ChannelID makes the id of a channel from its kind and label.
func ChannelID(kind, label string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(strings.TrimSpace(label)) {
		switch {
		case (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'):
			b.WriteRune(c)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	id := kind
	if l := strings.Trim(b.String(), "-"); l != "" && l != kind {
		id += "-" + l
	}
	if len(id) > 40 {
		id = strings.TrimRight(id[:40], "-")
	}
	return id
}

func keyName(id string) string { return "alerts-" + id }

// List returns every channel: stored ones first, then those of the settings
// file.
func (s *ChannelStore) List(ctx context.Context) ([]Channel, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,kind,enabled,categories,ignore_quiet,settings,created_at,created_by,changed_at,changed_by
		FROM notify_channels ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list alert channels: %w", err)
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		var c Channel
		var enabled, quiet int
		var cats, set, created, changed string
		if err := rows.Scan(&c.ID, &c.Kind, &enabled, &cats, &quiet, &set, &created, &c.CreatedBy, &changed, &c.ChangedBy); err != nil {
			return nil, fmt.Errorf("list alert channels: %w", err)
		}
		c.Enabled, c.IgnoreQuiet = enabled == 1, quiet == 1
		if err := json.Unmarshal([]byte(cats), &c.Categories); err != nil {
			return nil, fmt.Errorf("read alert channel %s: %w", c.ID, err)
		}
		if err := json.Unmarshal([]byte(set), &c.Settings); err != nil {
			return nil, fmt.Errorf("read alert channel %s: %w", c.ID, err)
		}
		c.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		c.ChangedAt, _ = time.Parse(time.RFC3339Nano, changed)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, f := range s.Fallback {
		if !slices.ContainsFunc(out, func(c Channel) bool { return c.ID == f.ID }) {
			f.FromFile = true
			if len(f.Categories) == 0 {
				f.Categories = DefaultCategories()
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// Get returns one channel.
func (s *ChannelStore) Get(ctx context.Context, id string) (Channel, error) {
	all, err := s.List(ctx)
	if err != nil {
		return Channel{}, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return Channel{}, ErrNoChannel
}

// Save checks and stores a channel. secrets hold new secret values by name;
// a secret that is not in the map keeps its stored value. Values go to the
// key store, never to the database.
func (s *ChannelStore) Save(ctx context.Context, c Channel, secrets map[string]string, by string) (Channel, error) {
	if !slices.Contains(Kinds, c.Kind) {
		return Channel{}, fmt.Errorf("%w: unknown kind %q (use %s)", ErrBadChannel, c.Kind, strings.Join(Kinds, ", "))
	}
	if c.ID == "" {
		c.ID = ChannelID(c.Kind, c.Settings.Label)
	}
	if !channelID.MatchString(c.ID) {
		return Channel{}, fmt.Errorf("%w: a channel name may use lowercase letters, digits and -", ErrBadChannel)
	}
	old, err := s.Get(ctx, c.ID)
	if err != nil && !errors.Is(err, ErrNoChannel) {
		return Channel{}, err
	}
	if err == nil && !old.FromFile && old.Kind != c.Kind {
		return Channel{}, fmt.Errorf("%w: %s is already a %s channel", ErrBadChannel, c.ID, KindLabel(old.Kind))
	}
	if c.Categories == nil {
		c.Categories = DefaultCategories()
	}
	for _, cat := range c.Categories {
		if !cat.Known() {
			return Channel{}, fmt.Errorf("%w: unknown alert group %q", ErrBadChannel, cat)
		}
	}
	names := SecretNames(c.Kind)
	unknown := func(k string) error {
		if slices.Contains(names, k) {
			return nil
		}
		return fmt.Errorf("%w: a %s channel has no secret %q", ErrBadChannel, KindLabel(c.Kind), k)
	}
	env := map[string]string{}
	for k, v := range c.Settings.Env {
		if err := unknown(k); err != nil {
			return Channel{}, err
		}
		if v != "" {
			env[k] = v
		}
	}
	changed := false
	fresh := map[string]string{}
	for k, v := range secrets {
		if err := unknown(k); err != nil {
			return Channel{}, err
		}
		if v = strings.TrimSpace(v); v != "" {
			fresh[k], changed = v, true
			delete(env, k)
		}
	}
	c.Settings.Env = env
	have, err := s.secrets(c)
	if err != nil {
		return Channel{}, err
	}
	for k, v := range fresh {
		have[k] = v
	}
	n, err := s.build(c, have)
	if err != nil {
		return Channel{}, err
	}
	if ck, ok := n.(interface{ Check() error }); ok {
		if err := ck.Check(); err != nil {
			return Channel{}, fmt.Errorf("%w: %w", ErrBadChannel, err)
		}
	}
	if changed {
		if s.Keys == nil {
			return Channel{}, errors.New("no key store is available on this computer, so the channel's secret cannot be kept; name an environment variable instead")
		}
		keep := map[string]string{}
		for k, v := range have {
			if env[k] == "" {
				keep[k] = v
			}
		}
		b, _ := json.Marshal(keep)
		if err := s.Keys.Set(keyName(c.ID), base64.RawURLEncoding.EncodeToString(b)); err != nil {
			return Channel{}, err
		}
	}
	cats, _ := json.Marshal(c.Categories)
	set, _ := json.Marshal(c.Settings)
	now := s.now().Format(time.RFC3339Nano)
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO notify_channels(id,kind,enabled,categories,ignore_quiet,settings,created_at,created_by,changed_at,changed_by)
		VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, categories=excluded.categories,
		ignore_quiet=excluded.ignore_quiet, settings=excluded.settings, changed_at=excluded.changed_at, changed_by=excluded.changed_by`,
		c.ID, c.Kind, bit(c.Enabled), string(cats), bit(c.IgnoreQuiet), string(set), now, by, now, by); err != nil {
		return Channel{}, fmt.Errorf("save alert channel: %w", err)
	}
	return s.Get(ctx, c.ID)
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Remove deletes a channel, its secrets and what still waits for it.
func (s *ChannelStore) Remove(ctx context.Context, id string) error {
	c, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if c.FromFile {
		return errors.New("this channel is named in the Kestiro settings file; remove notify.slack_webhook_env there")
	}
	if s.Keys != nil && len(SecretNames(c.Kind)) > 0 {
		if _, _, lerr := s.Keys.Lookup(keyName(id)); lerr == nil {
			if err := s.Keys.Delete(keyName(id)); err != nil {
				return err
			}
		}
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM notify_channels WHERE id=?`, id); err != nil {
		return fmt.Errorf("remove alert channel: %w", err)
	}
	_, err = s.DB.ExecContext(ctx, `UPDATE notify_queue SET state='dropped', error='the channel was removed', done_ms=? WHERE channel=? AND state='waiting'`,
		s.now().UnixMilli(), id)
	return err
}

// secrets reads a channel's secrets: named environment variables first, then
// the key store.
func (s *ChannelStore) secrets(c Channel) (map[string]string, error) {
	out := map[string]string{}
	names := SecretNames(c.Kind)
	if s.Keys != nil && len(names) > len(c.Settings.Env) {
		if v, _, err := s.Keys.Lookup(keyName(c.ID)); err == nil && v != "" {
			if b, err := base64.RawURLEncoding.DecodeString(v); err == nil {
				_ = json.Unmarshal(b, &out)
			}
		}
	}
	for k, name := range c.Settings.Env {
		v := strings.TrimSpace(s.getenv(name))
		if v == "" {
			return nil, fmt.Errorf("%w: environment variable %s is empty", ErrBadChannel, name)
		}
		out[k] = v
	}
	return out, nil
}

// Notifier builds the sender of a channel.
func (s *ChannelStore) Notifier(c Channel) (Notifier, error) {
	sec, err := s.secrets(c)
	if err != nil {
		return nil, err
	}
	n, err := s.build(c, sec)
	if err != nil {
		return nil, err
	}
	return named{Notifier: n, id: c.ID}, nil
}

// Secret returns one secret of a channel, for the part of Kestiro that
// listens for answers.
func (s *ChannelStore) Secret(c Channel, name string) (string, error) {
	sec, err := s.secrets(c)
	if err != nil {
		return "", err
	}
	return sec[name], nil
}

// named reports results under the channel's id.
type named struct {
	Notifier
	id string
}

// Name implements Notifier.
func (n named) Name() string { return n.id }

func (s *ChannelStore) build(c Channel, sec map[string]string) (Notifier, error) {
	need := func(name, what string) error {
		if sec[name] == "" {
			return fmt.Errorf("%w: %s", ErrBadChannel, what)
		}
		return nil
	}
	switch c.Kind {
	case KindSlack:
		if err := need("url", "give the Slack webhook address"); err != nil {
			return nil, err
		}
		return &Slack{WebhookURL: sec["url"], Client: s.Client, Now: s.Now}, nil
	case KindSlackApp:
		if err := need("bot_token", "give the Slack app's bot token (it starts with xoxb-)"); err != nil {
			return nil, err
		}
		return &SlackApp{ID: c.ID, BotToken: sec["bot_token"], Channel: c.Settings.SlackChannel, API: c.Settings.SlackAPI, DB: s.DB, Client: s.Client, Now: s.Now}, nil
	case KindTeams:
		if err := need("url", "give the Microsoft Teams webhook address"); err != nil {
			return nil, err
		}
		return &Teams{WebhookURL: sec["url"], Client: s.Client, Now: s.Now}, nil
	case KindDiscord:
		if err := need("url", "give the Discord webhook address"); err != nil {
			return nil, err
		}
		return &Discord{WebhookURL: sec["url"], Client: s.Client, Now: s.Now}, nil
	case KindEmail:
		e := c.Settings
		return &Email{Host: e.Host, Port: e.Port, Mode: TLSMode(strings.ToLower(e.Security)), Username: e.Username, Password: sec["password"],
			From: e.From, To: e.To, TLSConfig: s.MailTLS, Now: s.Now}, nil
	case KindWebhook:
		if err := need("secret", "the webhook has no signing secret"); err != nil {
			return nil, err
		}
		return &Webhook{Label: c.ID, URL: c.Settings.URL, Secret: sec["secret"], Client: s.Client, Now: s.Now}, nil
	case KindPagerDuty:
		if err := need("routing_key", "give the PagerDuty integration key"); err != nil {
			return nil, err
		}
		return &PagerDuty{RoutingKey: sec["routing_key"], URL: c.Settings.URL, Client: s.Client, Now: s.Now}, nil
	case KindDesktop:
		return &Desktop{Run: s.DesktopRun, Now: s.Now}, nil
	}
	return nil, fmt.Errorf("%w: unknown kind %q", ErrBadChannel, c.Kind)
}

// Test sends a test alert to one channel now, whatever its choices are.
func (s *ChannelStore) Test(ctx context.Context, id string) (Result, error) {
	c, err := s.Get(ctx, id)
	if err != nil {
		return Result{}, err
	}
	if s.Offline && c.Kind != KindDesktop {
		return Result{Channel: id, Error: "Kestiro is offline, so nothing was sent"}, nil
	}
	n, err := s.Notifier(c)
	if err != nil {
		return Result{Channel: id, Error: err.Error()}, nil
	}
	d := &Dispatcher{Channels: []Notifier{n}, Recorder: &DeliveryLog{DB: s.DB.DB, Now: s.Now}, Now: s.Now}
	res, err := d.Send(ctx, Event{ID: core.NewID("msg"), Type: EventTest, Title: "Test alert from Kestiro", Urgent: true,
		Summary: "This channel works. You get the alerts chosen for it in Kestiro."})
	if len(res) == 1 {
		return res[0], nil
	}
	return Result{Channel: id}, err
}

// Mark reads a named mark: how far a part of Kestiro has read, or a fact one
// program left for the others.
func (s *ChannelStore) Mark(ctx context.Context, name string) (string, bool, error) {
	var v string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM notify_marks WHERE name=?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// SetMark writes a named mark.
func (s *ChannelStore) SetMark(ctx context.Context, name, value string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO notify_marks(name,value,at) VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value, at=excluded.at`,
		name, value, s.now().Format(time.RFC3339Nano))
	return err
}
