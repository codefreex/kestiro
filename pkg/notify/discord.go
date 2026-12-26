// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Discord posts alerts to a Discord channel webhook as an embed.
type Discord struct {
	// WebhookURL is a secret: whoever has it can post to the channel.
	WebhookURL string
	Client     *http.Client
	Attempts   int
	Backoff    func(attempt int) time.Duration
	Now        func() time.Time
}

// Name implements Notifier.
func (d *Discord) Name() string { return KindDiscord }

// Check validates the configuration without sending anything.
func (d *Discord) Check() error {
	_, err := checkEndpoint(d.WebhookURL, "Discord webhook address")
	return err
}

// Send implements Notifier.
func (d *Discord) Send(ctx context.Context, e Event) (int, error) {
	if err := d.Check(); err != nil {
		return 0, err
	}
	body, err := json.Marshal(DiscordMessage(e.Prepared(clock(d.Now))))
	if err != nil {
		return 0, fmt.Errorf("encode Discord message: %w", err)
	}
	client := httpClient(d.Client)
	return retryPolicy{Attempts: d.Attempts, Backoff: d.Backoff}.do(ctx, func(int) error {
		_, err := postJSON(ctx, client, d.WebhookURL, body, nil, "Discord")
		return err
	})
}

// Discord's limits, in characters.
const (
	discordMaxTitle = 256
	discordMaxText  = 4096
	discordMaxLabel = 256
	discordMaxValue = 1024
	discordMaxTotal = 6000
)

var discordEscaper = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `_`, `\_`, `~`, `\~`, "`", "\\`", `|`, `\|`, `>`, `\>`,
	`[`, `\[`, `]`, `\]`, `(`, `\(`, `)`, `\)`, `#`, `\#`, `<`, `\<`)

// discordText escapes formatting, so an agent's text cannot become a link
// with a misleading name, and keeps it within max characters.
func discordText(s string, max int) string {
	out := truncate(discordEscaper.Replace(s), max)
	// A cut may leave half of an escape behind.
	if t := strings.TrimSuffix(out, "…"); t != out && strings.HasSuffix(t, `\`) && !strings.HasSuffix(t, `\\`) {
		return strings.TrimSuffix(t, `\`) + "…"
	}
	return out
}

// DiscordMessage renders a prepared event. No mention in the text pings
// anyone (allowed_mentions is empty).
func DiscordMessage(e Event) map[string]any {
	title := e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		title = lbl + ": " + title
	}
	embed := map[string]any{"title": discordText(title, discordMaxTitle), "timestamp": e.Time.UTC().Format(time.RFC3339),
		"footer": map[string]any{"text": "Kestiro"}, "color": discordColor(e)}
	used := len([]rune(title)) + 7
	if e.Summary != "" {
		t := discordText(e.Summary, min(discordMaxText, 3000))
		embed["description"] = t
		used += len([]rune(t))
	}
	if e.Link != "" {
		embed["url"] = e.Link
	}
	var fields []any
	add := func(label, value string) {
		label, value = discordText(label, discordMaxLabel), discordText(value, discordMaxValue)
		n := len([]rune(label)) + len([]rune(value))
		if value == "" || label == "" || used+n > discordMaxTotal {
			return
		}
		used += n
		fields = append(fields, map[string]any{"name": label, "value": value, "inline": n < 60})
	}
	add("Severity", SeverityText(e.Severity))
	for _, f := range e.Fields {
		add(f.Label, f.Value)
	}
	if len(fields) > 0 {
		embed["fields"] = fields
	}
	return map[string]any{"username": "Kestiro", "embeds": []any{embed}, "allowed_mentions": map[string]any{"parse": []string{}}}
}

func discordColor(e Event) int {
	switch e.Severity.Rank() {
	case 5:
		return 0xE5484D
	case 4:
		return 0xF76B15
	case 3:
		return 0xFFB224
	}
	return 0x7146FF
}
