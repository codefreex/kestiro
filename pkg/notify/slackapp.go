// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// SlackAPI is the base address of Slack's Web API.
const SlackAPI = "https://slack.com/api"

// SlackApp posts alerts through a Slack app (chat.postMessage). Its approval
// buttons answer in Slack; package slackapp receives the clicks. A message
// about something that is over is changed to say so.
type SlackApp struct {
	ID string // the channel's id in Kestiro
	// BotToken is a secret (xoxb-...).
	BotToken string
	// Channel is the Slack channel id (C0123456789) or #name.
	Channel  string
	API      string // default SlackAPI
	DB       *store.DB
	Client   *http.Client
	Attempts int
	Backoff  func(attempt int) time.Duration
	Now      func() time.Time
}

// Name implements Notifier.
func (s *SlackApp) Name() string { return KindSlackApp }

func (s *SlackApp) api() string {
	if s.API == "" {
		return SlackAPI
	}
	return strings.TrimRight(s.API, "/")
}

var slackChannelRe = regexp.MustCompile(`^([CGD][A-Z0-9]{2,20}|#?[\p{L}\p{N}._-]{1,80})$`)

// Check validates the configuration without sending anything.
func (s *SlackApp) Check() error {
	if !strings.HasPrefix(s.BotToken, "xoxb-") {
		return errors.New("the Slack bot token starts with xoxb-")
	}
	if !slackChannelRe.MatchString(s.Channel) {
		return errors.New("give the Slack channel, for example #security or C0123456789")
	}
	_, err := checkEndpoint(s.api(), "Slack address")
	return err
}

// Send implements Notifier.
func (s *SlackApp) Send(ctx context.Context, e Event) (int, error) {
	if err := s.Check(); err != nil {
		return 0, err
	}
	now := clock(s.Now)
	e = e.Prepared(now)
	if e.Closes {
		n, err := s.close(ctx, e)
		if err != nil || e.Type == EventApprovalAnswered {
			return n, err
		}
	}
	msg, err := slackMessage(e, "", true)
	if err != nil {
		return 0, err
	}
	var out struct {
		Channel string `json:"channel"`
		TS      string `json:"ts"`
	}
	n, err := s.call(ctx, "chat.postMessage", map[string]any{"channel": s.Channel, "text": msg.Text, "blocks": msg.Blocks, "unfurl_links": false}, &out)
	if err != nil {
		return n, err
	}
	if e.Thread != "" && !e.Closes && s.DB != nil && out.TS != "" {
		b, _ := json.Marshal(e)
		if _, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO notify_slack_messages(thread,channel,place,ts,event,at) VALUES(?,?,?,?,?,?)`,
			e.Thread, s.ID, out.Channel, out.TS, string(b), now.UTC().Format(time.RFC3339Nano)); err != nil {
			return n, fmt.Errorf("remember the Slack message: %w", err)
		}
	}
	return n, nil
}

type slackSent struct {
	place, ts string
	event     Event
}

func (s *SlackApp) sentIn(ctx context.Context, thread string) ([]slackSent, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT place,ts,event FROM notify_slack_messages WHERE thread=? AND channel=?`, thread, s.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []slackSent
	for rows.Next() {
		var m slackSent
		var body string
		if err := rows.Scan(&m.place, &m.ts, &body); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(body), &m.event) == nil {
			list = append(list, m)
		}
	}
	return list, rows.Err()
}

// close rewrites the earlier messages of a thread: the buttons go and the
// outcome is shown.
func (s *SlackApp) close(ctx context.Context, e Event) (int, error) {
	if s.DB == nil || e.Thread == "" {
		return 0, nil
	}
	list, err := s.sentIn(ctx, e.Thread)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, m := range list {
		old := m.event
		old.Approval, old.Mentions = nil, nil
		old.Fields = append([]Field{{Label: "Answer", Value: e.Title}}, old.Fields...)
		p, err := slackMessage(old, "", true)
		if err != nil {
			return total, err
		}
		n, err := s.call(ctx, "chat.update", map[string]any{"channel": m.place, "ts": m.ts, "text": p.Text, "blocks": p.Blocks}, nil)
		total += n
		if err != nil {
			return total, err
		}
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM notify_slack_messages WHERE thread=? AND channel=? AND ts=?`, e.Thread, s.ID, m.ts); err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *SlackApp) call(ctx context.Context, method string, args map[string]any, out any) (int, error) {
	body, err := json.Marshal(args)
	if err != nil {
		return 0, fmt.Errorf("encode Slack message: %w", err)
	}
	client := httpClient(s.Client)
	return retryPolicy{Attempts: s.Attempts, Backoff: s.Backoff}.do(ctx, func(int) error {
		return CallSlack(ctx, client, s.api(), method, s.BotToken, body, out)
	})
}

// CallSlack calls one Slack Web API method. Slack answers 200 also when it
// refuses, with the reason in the answer.
func CallSlack(ctx context.Context, client *http.Client, api, method, token string, body []byte, out any) error {
	if client == nil {
		client = httpClient(nil)
	}
	text, err := postJSON(ctx, client, strings.TrimRight(api, "/")+"/"+method, body, map[string]string{"Authorization": "Bearer " + token}, "Slack")
	if err != nil {
		return err
	}
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return errors.New("Slack's answer could not be read")
	}
	if !r.OK {
		return slackRefused(r.Error)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			return errors.New("Slack's answer could not be read")
		}
	}
	return nil
}

func slackRefused(code string) error {
	switch code {
	case "ratelimited", "internal_error", "fatal_error", "service_unavailable", "request_timeout":
		return fmt.Errorf("Slack is busy (%s)", code)
	case "invalid_auth", "not_authed", "account_inactive", "token_revoked", "token_expired", "not_allowed_token_type":
		return permanent("Slack refused the token (%s); check the app in Slack", code)
	case "channel_not_found", "not_in_channel", "is_archived":
		return permanent("the Slack app cannot post in that channel (%s); invite it there with /invite", code)
	case "missing_scope":
		return permanent("the Slack app is missing a permission (it needs chat:write)")
	}
	return permanent("Slack refused the request (%s)", truncate(oneLine(code), 80))
}
