// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Teams posts alerts to Microsoft Teams as an Adaptive Card, through the
// address of a "When a Teams webhook request is received" workflow (or an
// older incoming webhook, which takes the same message).
type Teams struct {
	// WebhookURL is a secret: whoever has it can post to the channel.
	WebhookURL string
	Client     *http.Client
	Attempts   int
	Backoff    func(attempt int) time.Duration
	Now        func() time.Time
}

// Name implements Notifier.
func (t *Teams) Name() string { return KindTeams }

// Check validates the configuration without sending anything.
func (t *Teams) Check() error {
	_, err := checkEndpoint(t.WebhookURL, "Microsoft Teams webhook address")
	return err
}

// Send implements Notifier.
func (t *Teams) Send(ctx context.Context, e Event) (int, error) {
	if err := t.Check(); err != nil {
		return 0, err
	}
	e = e.Prepared(clock(t.Now))
	body, err := json.Marshal(TeamsMessage(e))
	if err != nil {
		return 0, fmt.Errorf("encode Teams message: %w", err)
	}
	client := httpClient(t.Client)
	return retryPolicy{Attempts: t.Attempts, Backoff: t.Backoff}.do(ctx, func(int) error {
		text, err := postJSON(ctx, client, t.WebhookURL, body, nil, "Microsoft Teams")
		if err != nil {
			return err
		}
		// Older incoming webhooks answer 200 and put the failure in the text.
		if strings.Contains(text, "delivery failed") {
			return permanent("Microsoft Teams did not accept the message")
		}
		return nil
	})
}

func clock(now func() time.Time) time.Time {
	if now != nil {
		return now()
	}
	return time.Now()
}

// postJSON sends body and returns the start of the answer. The address may
// be a secret, so it never appears in an error.
func postJSON(ctx context.Context, client *http.Client, url string, body []byte, header map[string]string, what string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", permanent("build the request to %s", what)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent())
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", unreachable(what, scrubURLError(err))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyRead))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return string(b), nil
	}
	return "", &statusError{Code: resp.StatusCode, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")), What: what}
}

// TeamsMessage renders a prepared event. All text goes into text runs, which
// Teams shows as they are: links and formatting in an agent's text stay text.
func TeamsMessage(e Event) map[string]any {
	run := func(text string, extra map[string]any) map[string]any {
		m := map[string]any{"type": "TextRun", "text": text}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	para := func(inlines ...map[string]any) map[string]any {
		return map[string]any{"type": "RichTextBlock", "inlines": inlines}
	}
	title := e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		title = lbl + ": " + title
	}
	body := []any{para(run(title, map[string]any{"weight": "Bolder", "size": "Medium"}))}
	if e.Summary != "" {
		for _, line := range strings.Split(e.Summary, "\n") {
			if strings.TrimSpace(line) != "" {
				body = append(body, para(run(line, nil)))
			}
		}
	}
	if sev := SeverityText(e.Severity); sev != "" {
		color := "Default"
		switch e.Severity.Rank() {
		case 4, 5:
			color = "Attention"
		case 3:
			color = "Warning"
		}
		body = append(body, para(run("Severity: ", map[string]any{"weight": "Bolder"}), run(sev, map[string]any{"color": color})))
	}
	for _, f := range e.Fields {
		body = append(body, para(run(f.Label+": ", map[string]any{"weight": "Bolder"}), run(f.Value, nil)))
	}
	body = append(body, para(run("Kestiro · "+e.Time.UTC().Format("2 Jan 2006 15:04 UTC"), map[string]any{"isSubtle": true, "size": "Small"})))
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
		"body": body, "fallbackText": title, "msteams": map[string]any{"width": "Full"},
	}
	if e.Link != "" {
		card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in Kestiro", "url": e.Link}}
	}
	return map[string]any{"type": "message", "attachments": []any{
		map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card},
	}}
}
