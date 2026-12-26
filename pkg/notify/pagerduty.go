// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// PagerDutyURL is the address of PagerDuty's Events API v2 (US). Accounts in
// the EU use https://events.eu.pagerduty.com/v2/enqueue.
const PagerDutyURL = "https://events.pagerduty.com/v2/enqueue"

// PagerDuty raises alerts through the Events API v2. Services that accept
// the same format (for example a self-hosted on-call tool) work with their
// own URL.
type PagerDuty struct {
	// RoutingKey is the integration key of the service. It is a secret.
	RoutingKey string
	URL        string // default PagerDutyURL
	Client     *http.Client
	Attempts   int
	Backoff    func(attempt int) time.Duration
	Now        func() time.Time
}

// Name implements Notifier.
func (p *PagerDuty) Name() string { return KindPagerDuty }

func (p *PagerDuty) url() string {
	if p.URL == "" {
		return PagerDutyURL
	}
	return p.URL
}

var routingKey = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// Check validates the configuration without sending anything.
func (p *PagerDuty) Check() error {
	if !routingKey.MatchString(p.RoutingKey) {
		return errors.New("the PagerDuty integration key is not valid (copy it from the service's Events API v2 integration)")
	}
	_, err := checkEndpoint(p.url(), "PagerDuty address")
	return err
}

// Send implements Notifier.
func (p *PagerDuty) Send(ctx context.Context, e Event) (int, error) {
	if err := p.Check(); err != nil {
		return 0, err
	}
	msg := PagerDutyMessage(e.Prepared(clock(p.Now)))
	msg["routing_key"] = p.RoutingKey
	body, err := json.Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("encode PagerDuty event: %w", err)
	}
	client := httpClient(p.Client)
	return retryPolicy{Attempts: p.Attempts, Backoff: p.Backoff}.do(ctx, func(int) error {
		_, err := postJSON(ctx, client, p.url(), body, nil, "PagerDuty")
		return err
	})
}

// PagerDutyMessage renders a prepared event without the routing key.
func PagerDutyMessage(e Event) map[string]any {
	key := e.Thread
	if key == "" {
		key = e.ID
	}
	action := "trigger"
	if e.Closes {
		action = "resolve"
	}
	m := map[string]any{"event_action": action, "dedup_key": truncate("kestiro:"+key, 255)}
	if e.Closes {
		return m
	}
	title := e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		title = lbl + ": " + title
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "kestiro"
	}
	details := map[string]any{}
	if e.Summary != "" {
		details["Summary"] = e.Summary
	}
	for _, f := range e.Fields {
		details[f.Label] = f.Value
	}
	m["payload"] = map[string]any{"summary": truncate(strings.TrimSpace(title), 1024), "source": host, "severity": pagerSeverity(e),
		"timestamp": e.Time.UTC().Format(time.RFC3339), "component": "kestiro", "class": e.Type, "custom_details": details}
	m["client"] = "Kestiro"
	if e.Link != "" {
		m["client_url"] = e.Link
		m["links"] = []any{map[string]any{"href": e.Link, "text": "Open in Kestiro"}}
	}
	return m
}

func pagerSeverity(e Event) string {
	switch e.Severity {
	case core.SevCritical:
		return "critical"
	case core.SevHigh:
		return "error"
	case core.SevMedium:
		return "warning"
	case "":
		if e.Urgent {
			return "error"
		}
		return "warning"
	}
	return "info"
}
