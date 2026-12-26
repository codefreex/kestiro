// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

// Config describes the alert channels. Secrets are best given as the name of
// an environment variable (the *_env fields) so they never sit in a config
// file; a literal value is accepted for local testing.
type Config struct {
	// RelayURL is the phone and Slack approvals relay used for approval
	// buttons and links.
	RelayURL string          `json:"relay_url,omitempty" yaml:"relay_url,omitempty"`
	Slack    *SlackConfig    `json:"slack,omitempty" yaml:"slack,omitempty"`
	Email    *EmailConfig    `json:"email,omitempty" yaml:"email,omitempty"`
	Webhooks []WebhookConfig `json:"webhooks,omitempty" yaml:"webhooks,omitempty"`
}

// SlackConfig configures the Slack channel.
type SlackConfig struct {
	WebhookURL    string `json:"webhook_url,omitempty" yaml:"webhook_url,omitempty"`
	WebhookURLEnv string `json:"webhook_url_env,omitempty" yaml:"webhook_url_env,omitempty"`
}

// EmailConfig configures the email channel.
type EmailConfig struct {
	Host        string   `json:"host" yaml:"host"`
	Port        int      `json:"port,omitempty" yaml:"port,omitempty"`
	Security    string   `json:"security,omitempty" yaml:"security,omitempty"` // starttls (default) or tls
	Username    string   `json:"username,omitempty" yaml:"username,omitempty"`
	Password    string   `json:"password,omitempty" yaml:"password,omitempty"`
	PasswordEnv string   `json:"password_env,omitempty" yaml:"password_env,omitempty"`
	From        string   `json:"from" yaml:"from"`
	To          []string `json:"to" yaml:"to"`
}

// WebhookConfig configures one outbound webhook endpoint.
type WebhookConfig struct {
	Label     string   `json:"label,omitempty" yaml:"label,omitempty"`
	URL       string   `json:"url" yaml:"url"`
	Secret    string   `json:"secret,omitempty" yaml:"secret,omitempty"`
	SecretEnv string   `json:"secret_env,omitempty" yaml:"secret_env,omitempty"`
	Events    []string `json:"events,omitempty" yaml:"events,omitempty"`
}

func pick(literal, envName string, getenv func(string) string, what string) (string, error) {
	if envName != "" {
		v := strings.TrimSpace(getenv(envName))
		if v == "" {
			return "", fmt.Errorf("%s: environment variable %s is empty", what, envName)
		}
		return v, nil
	}
	return strings.TrimSpace(literal), nil
}

// Channels builds the configured channels. getenv defaults to os.Getenv.
func (c Config) Channels(getenv func(string) string) ([]Notifier, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	var out []Notifier
	var errs []error
	if c.Slack != nil {
		u, err := pick(c.Slack.WebhookURL, c.Slack.WebhookURLEnv, getenv, "Slack")
		if err == nil {
			s := &Slack{WebhookURL: u, RelayURL: c.RelayURL}
			if err = s.Check(); err == nil {
				out = append(out, s)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if c.Email != nil {
		pw, err := pick(c.Email.Password, c.Email.PasswordEnv, getenv, "email")
		if err == nil {
			m := &Email{
				Host: c.Email.Host, Port: c.Email.Port, Mode: TLSMode(strings.ToLower(c.Email.Security)),
				Username: c.Email.Username, Password: pw, From: c.Email.From, To: c.Email.To,
				RelayURL: c.RelayURL,
			}
			if err = m.Check(); err == nil {
				out = append(out, m)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	seen := map[string]bool{}
	for i, w := range c.Webhooks {
		label := w.Label
		if label == "" {
			label = fmt.Sprintf("%d", i+1)
		}
		if seen[label] {
			errs = append(errs, fmt.Errorf("webhook %q is listed twice", label))
			continue
		}
		seen[label] = true
		secret, err := pick(w.Secret, w.SecretEnv, getenv, "webhook "+label)
		if err == nil {
			for _, t := range w.Events {
				if t != "*" && !strings.HasSuffix(t, ".*") && !KnownEvent(t) {
					err = fmt.Errorf("webhook %s: unknown event type %q", label, t)
					break
				}
			}
		}
		if err == nil {
			wh := &Webhook{Label: label, URL: w.URL, Secret: secret, Events: w.Events}
			if err = wh.Check(); err == nil {
				out = append(out, wh)
			} else {
				err = fmt.Errorf("webhook %s: %w", label, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return out, errors.Join(errs...)
}

func init() {
	store.Register("notify", 1, `
CREATE TABLE notify_deliveries(
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id    TEXT NOT NULL,
	event_type  TEXT NOT NULL,
	channel     TEXT NOT NULL,
	ok          INTEGER NOT NULL,
	attempts    INTEGER NOT NULL,
	error       TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL,
	created_at  TEXT NOT NULL
);
CREATE INDEX notify_deliveries_event ON notify_deliveries(event_id);
CREATE INDEX notify_deliveries_created ON notify_deliveries(created_at);
`)
}

// DeliveryLog records every delivery attempt in the local database so the
// console can show what was sent where. Error text is redacted.
type DeliveryLog struct {
	DB  *sql.DB
	Now func() time.Time
}

// Record implements Recorder.
func (l *DeliveryLog) Record(ctx context.Context, e Event, r Result) error {
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	ok := 0
	if r.OK {
		ok = 1
	}
	_, err := l.DB.ExecContext(ctx, `INSERT INTO notify_deliveries
		(event_id, event_type, channel, ok, attempts, error, duration_ms, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.Type, r.Channel, ok, r.Attempts, redact.String(r.Error), r.Duration.Milliseconds(),
		now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("save delivery: %w", err)
	}
	return nil
}

// Delivery is one stored delivery row.
type Delivery struct {
	EventID   string    `json:"event_id"`
	EventType string    `json:"event_type"`
	Channel   string    `json:"channel"`
	OK        bool      `json:"ok"`
	Attempts  int       `json:"attempts"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Recent returns the newest deliveries first.
func (l *DeliveryLog) Recent(ctx context.Context, limit int) ([]Delivery, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := l.DB.QueryContext(ctx, `SELECT event_id, event_type, channel, ok, attempts, error, created_at
		FROM notify_deliveries ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list deliveries: %w", err)
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		var ok int
		var at string
		if err := rows.Scan(&d.EventID, &d.EventType, &d.Channel, &ok, &d.Attempts, &d.Error, &at); err != nil {
			return nil, fmt.Errorf("read delivery: %w", err)
		}
		d.OK = ok == 1
		d.CreatedAt, _ = time.Parse(time.RFC3339Nano, at)
		out = append(out, d)
	}
	return out, rows.Err()
}
