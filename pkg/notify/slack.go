// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Slack posts alerts to a Slack incoming webhook as Block Kit messages.
//
// Incoming webhooks cannot receive button clicks. With a RelayURL, approval
// requests get Approve, Deny and (optionally) Stop agents buttons that link
// to the approvals relay, which signs the person in and records the answer.
// Without one, the message links to the console and says how to answer in a
// terminal. A link carries only the approval id, never a token. SlackApp
// (slackapp.go) is the channel whose buttons answer in Slack itself.
type Slack struct {
	// WebhookURL is the Slack incoming webhook URL. It is a secret: it is
	// never logged or put in an error message.
	WebhookURL string
	// RelayURL is the base URL of the phone and Slack approvals relay, e.g.
	// https://relay.kestiro.io or http://127.0.0.1:7700 for the local console.
	RelayURL string
	Client   *http.Client
	Attempts int
	Backoff  func(attempt int) time.Duration
	Now      func() time.Time
}

// Name implements Notifier.
func (s *Slack) Name() string { return "slack" }

// Check validates the configuration without sending anything.
func (s *Slack) Check() error {
	if _, err := checkEndpoint(s.WebhookURL, "Slack webhook URL"); err != nil {
		return err
	}
	if s.RelayURL != "" {
		if _, err := checkEndpoint(s.RelayURL, "phone and Slack approvals address (relay_url)"); err != nil {
			return err
		}
	}
	return nil
}

// Send implements Notifier.
func (s *Slack) Send(ctx context.Context, e Event) (int, error) {
	if err := s.Check(); err != nil {
		return 0, permanent("%s", err)
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	e = e.Prepared(now())
	msg, err := SlackMessage(e, s.RelayURL)
	if err != nil {
		return 0, err
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("encode Slack message: %w", err)
	}
	client := httpClient(s.Client)
	p := retryPolicy{Attempts: s.Attempts, Backoff: s.Backoff}
	return p.do(ctx, func(int) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
		if err != nil {
			return permanent("build Slack request")
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("User-Agent", userAgent())
		return postAndCheck(client, req, "Slack")
	})
}

// Block Kit types (only the parts Kestiro uses).
type (
	slackText struct {
		Type  string `json:"type"`
		Text  string `json:"text"`
		Emoji bool   `json:"emoji,omitempty"`
	}
	slackConfirm struct {
		Title   slackText `json:"title"`
		Text    slackText `json:"text"`
		Confirm slackText `json:"confirm"`
		Deny    slackText `json:"deny"`
		Style   string    `json:"style,omitempty"`
	}
	slackElement struct {
		Type     string        `json:"type"`
		Text     *slackText    `json:"text,omitempty"`
		ActionID string        `json:"action_id,omitempty"`
		URL      string        `json:"url,omitempty"`
		Value    string        `json:"value,omitempty"`
		Style    string        `json:"style,omitempty"`
		Confirm  *slackConfirm `json:"confirm,omitempty"`
	}
	slackBlock struct {
		Type    string      `json:"type"`
		BlockID string      `json:"block_id,omitempty"`
		Text    *slackText  `json:"text,omitempty"`
		Fields  []slackText `json:"fields,omitempty"`
		// Elements holds buttons for an actions block and text objects
		// (slackText) for a context block; Slack accepts nothing else there.
		Elements []any `json:"elements,omitempty"`
	}
	// SlackPayload is the JSON posted to the incoming webhook.
	SlackPayload struct {
		Text   string       `json:"text"`
		Blocks []slackBlock `json:"blocks"`
	}
)

// Slack Block Kit limits, counted in characters after escaping.
const (
	slackMaxSectionText = 3000
	slackMaxFieldText   = 2000
	slackMaxHeaderText  = 150
	slackMaxContextText = 2000
	slackMaxFallback    = 3000
	slackMaxFields      = 10
)

var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// slackEscape escapes the three characters Slack treats as control
// characters in mrkdwn and plain text.
func slackEscape(s string) string { return slackEscaper.Replace(s) }

// slackEscapeMax escapes s and keeps the result within max characters,
// cutting before an entity rather than through it and marking the cut with
// an ellipsis. Escaping can make text up to five times longer, so the limit
// has to be applied after escaping or Slack rejects the whole message.
func slackEscapeMax(s string, max int) string {
	if max <= 1 {
		return ""
	}
	var b strings.Builder
	n := 0
	runes := []rune(s)
	for i, r := range runes {
		piece := string(r)
		switch r {
		case '&':
			piece = "&amp;"
		case '<':
			piece = "&lt;"
		case '>':
			piece = "&gt;"
		}
		w := len([]rune(piece))
		// Leave room for the ellipsis unless this is the last rune.
		limit := max - 1
		if i == len(runes)-1 {
			limit = max
		}
		if n+w > limit {
			b.WriteString("…")
			return b.String()
		}
		b.WriteString(piece)
		n += w
	}
	return b.String()
}

// SlackMessage renders a prepared event as a Block Kit message.
func SlackMessage(e Event, relayURL string) (*SlackPayload, error) {
	return slackMessage(e, relayURL, false)
}

// slackMessage renders e. live makes the approval buttons answer in Slack
// (they carry the approval id and no link).
func slackMessage(e Event, relayURL string, live bool) (*SlackPayload, error) {
	title := e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		title = lbl + ": " + title
	}
	fallback := title
	if sev := SeverityText(e.Severity); sev != "" {
		fallback = sev + " · " + fallback
	}
	p := &SlackPayload{Text: slackEscapeMax(truncate(fallback, 300), slackMaxFallback)}
	p.Blocks = append(p.Blocks, slackBlock{
		Type: "header",
		Text: &slackText{Type: "plain_text", Text: truncate(title, slackMaxHeaderText), Emoji: false},
	})
	if e.Summary != "" {
		p.Blocks = append(p.Blocks, slackBlock{
			Type: "section",
			Text: &slackText{Type: "mrkdwn", Text: slackEscapeMax(e.Summary, slackMaxSectionText)},
		})
	}
	if len(e.Mentions) > 0 && live {
		var who []string
		for _, m := range e.Mentions {
			if slackUserID.MatchString(m) {
				who = append(who, "<@"+m+">")
			}
		}
		if len(who) > 0 {
			p.Blocks = append(p.Blocks, slackBlock{Type: "section", Text: &slackText{Type: "mrkdwn", Text: "Can approve: " + strings.Join(who, " ")}})
		}
	}
	var fields []slackText
	if sev := SeverityText(e.Severity); sev != "" {
		fields = append(fields, slackText{Type: "mrkdwn", Text: "*Severity*\n" + sev})
	}
	for _, f := range e.Fields {
		if len(fields) >= slackMaxFields {
			break
		}
		label := "*" + slackEscapeMax(f.Label, 100) + "*\n"
		fields = append(fields, slackText{Type: "mrkdwn", Text: label + slackEscapeMax(f.Value, slackMaxFieldText-len([]rune(label)))})
	}
	if len(fields) > 0 {
		p.Blocks = append(p.Blocks, slackBlock{Type: "section", Fields: fields})
	}
	ctxLine := "Kestiro · " + e.Time.UTC().Format("2 Jan 2006 15:04 UTC")
	if e.Approval != nil && !e.Approval.ExpiresAt.IsZero() {
		ctxLine += " · No answer by " + e.Approval.ExpiresAt.UTC().Format("15:04 UTC") + " means deny"
	}
	p.Blocks = append(p.Blocks, slackBlock{
		Type:     "context",
		Elements: []any{slackText{Type: "mrkdwn", Text: slackEscapeMax(ctxLine, slackMaxContextText)}},
	})
	var actions []any
	if e.Approval != nil && (live || relayURL != "") {
		var approve, deny, stop string
		if !live {
			var err error
			if approve, deny, stop, err = ApprovalLinks(relayURL, e.Approval); err != nil {
				return nil, err
			}
		}
		if !live || !e.Approval.NeedsDevice {
			actions = append(actions, slackElement{
				Type: "button", ActionID: SlackApprove, Style: "primary", Value: e.Approval.ID,
				Text: &slackText{Type: "plain_text", Text: "Approve"},
				URL:  approve,
			})
		}
		actions = append(actions, slackElement{
			Type: "button", ActionID: SlackDeny, Style: "danger", Value: e.Approval.ID,
			Text: &slackText{Type: "plain_text", Text: "Deny"},
			URL:  deny,
		})
		if stop != "" || (live && e.Approval.AllowStop) {
			actions = append(actions, slackElement{
				Type: "button", ActionID: SlackStop, Value: e.Approval.ID,
				Text: &slackText{Type: "plain_text", Text: "Stop agents"},
				URL:  stop,
				Confirm: &slackConfirm{
					Title:   slackText{Type: "plain_text", Text: "Stop all agents?"},
					Text:    slackText{Type: "plain_text", Text: "Every agent Kestiro guards stops now. You can start them again from Kestiro."},
					Confirm: slackText{Type: "plain_text", Text: "Stop agents"},
					Deny:    slackText{Type: "plain_text", Text: "Cancel"},
					Style:   "danger",
				},
			})
		}
	}
	if e.Link != "" {
		actions = append(actions, slackElement{
			Type: "button", ActionID: SlackOpen,
			Text: &slackText{Type: "plain_text", Text: "Open in Kestiro"},
			URL:  e.Link,
		})
	}
	if len(actions) > 0 {
		p.Blocks = append(p.Blocks, slackBlock{Type: "actions", BlockID: "kestiro_actions", Elements: actions})
	}
	return p, nil
}

// The action ids of the buttons in a Slack message.
const (
	SlackApprove = "kestiro_approve"
	SlackDeny    = "kestiro_deny"
	SlackStop    = "kestiro_stop"
	SlackOpen    = "kestiro_open"
)

var slackUserID = regexp.MustCompile(`^[UW][A-Z0-9]{2,20}$`)

// SlackUserID reports whether s looks like a Slack member id.
func SlackUserID(s string) bool { return slackUserID.MatchString(s) }

func relayBase(raw string) (string, error) {
	u, err := checkEndpoint(raw, "phone and Slack approvals address (relay_url)")
	if err != nil {
		return "", err
	}
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimRight(u.String(), "/"), nil
}

// ApprovalLinks returns the relay links for an approval request, for
// channels (such as email) that show plain links instead of buttons.
func ApprovalLinks(relayURL string, a *Approval) (approve, deny, stop string, err error) {
	if a == nil {
		return "", "", "", nil
	}
	base, err := relayBase(relayURL)
	if err != nil {
		return "", "", "", err
	}
	id := url.PathEscape(a.ID)
	approve = base + "/approvals/" + id + "?decision=approve"
	deny = base + "/approvals/" + id + "?decision=deny"
	if a.AllowStop {
		stop = base + "/stop?approval=" + url.QueryEscape(a.ID)
	}
	return approve, deny, stop, nil
}
