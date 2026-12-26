// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// validateBlockKit checks a Slack incoming-webhook payload against the Block
// Kit rules Slack enforces (a message that breaks any of them is rejected
// with HTTP 400 "invalid_blocks" and the alert is lost).
func validateBlockKit(body []byte) error {
	var msg map[string]any
	if err := json.Unmarshal(body, &msg); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	if s, ok := msg["text"].(string); !ok || s == "" {
		return fmt.Errorf("top-level text (notification fallback) missing")
	}
	blocks, ok := msg["blocks"].([]any)
	if !ok || len(blocks) == 0 || len(blocks) > 50 {
		return fmt.Errorf("blocks must be a list of 1 to 50 items")
	}
	textObj := func(where string, v any, max int, kinds ...string) error {
		o, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: text object expected", where)
		}
		typ, _ := o["type"].(string)
		okType := false
		for _, k := range kinds {
			okType = okType || typ == k
		}
		if !okType {
			return fmt.Errorf("%s: text type %q not allowed", where, typ)
		}
		s, ok := o["text"].(string)
		if !ok {
			return fmt.Errorf("%s: text must be a string, got %T", where, o["text"])
		}
		if n := utf8.RuneCountInString(s); n == 0 || n > max {
			return fmt.Errorf("%s: text length %d outside 1..%d", where, n, max)
		}
		return nil
	}
	for i, raw := range blocks {
		b, _ := raw.(map[string]any)
		where := fmt.Sprintf("block %d (%v)", i, b["type"])
		switch b["type"] {
		case "header":
			if err := textObj(where, b["text"], 150, "plain_text"); err != nil {
				return err
			}
		case "section":
			_, hasText := b["text"]
			fields, _ := b["fields"].([]any)
			if !hasText && len(fields) == 0 {
				return fmt.Errorf("%s: needs text or fields", where)
			}
			if hasText {
				if err := textObj(where, b["text"], 3000, "mrkdwn", "plain_text"); err != nil {
					return err
				}
			}
			if len(fields) > 10 {
				return fmt.Errorf("%s: %d fields, at most 10", where, len(fields))
			}
			for j, f := range fields {
				if err := textObj(fmt.Sprintf("%s field %d", where, j), f, 2000, "mrkdwn", "plain_text"); err != nil {
					return err
				}
			}
		case "context":
			els, _ := b["elements"].([]any)
			if len(els) == 0 || len(els) > 10 {
				return fmt.Errorf("%s: 1 to 10 elements", where)
			}
			for j, el := range els {
				if err := textObj(fmt.Sprintf("%s element %d", where, j), el, 3000, "mrkdwn", "plain_text"); err != nil {
					return err
				}
			}
		case "actions":
			els, _ := b["elements"].([]any)
			if len(els) == 0 || len(els) > 25 {
				return fmt.Errorf("%s: 1 to 25 elements", where)
			}
			for j, raw := range els {
				el, _ := raw.(map[string]any)
				w := fmt.Sprintf("%s element %d", where, j)
				if el["type"] != "button" {
					return fmt.Errorf("%s: only buttons are used", w)
				}
				if err := textObj(w, el["text"], 75, "plain_text"); err != nil {
					return err
				}
				if u, _ := el["url"].(string); len(u) > 3000 {
					return fmt.Errorf("%s: url too long", w)
				}
				if v, _ := el["value"].(string); len(v) > 2000 {
					return fmt.Errorf("%s: value too long", w)
				}
				if st, ok := el["style"]; ok && st != "primary" && st != "danger" {
					return fmt.Errorf("%s: style %v", w, st)
				}
			}
		default:
			return fmt.Errorf("%s: block type not used by Kestiro", where)
		}
	}
	return nil
}

// Regression: the context block carried a nested text object, which Slack
// rejects, so no alert ever reached Slack.
func TestSlackMessageIsValidBlockKit(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	heavy := strings.Repeat("<&>", 2000) // every character grows when escaped
	tests := []struct {
		name  string
		event Event
		relay string
	}{
		{"approval request", testEvent(), "https://relay.example.com"},
		{"plain alert", Event{Type: EventGuardBlocked, Title: "Blocked"}, ""},
		{"text that grows when escaped", Event{
			Type: EventMonitorAlert, Title: heavy, Summary: heavy, Severity: core.SevCritical,
			Fields: []Field{{Label: heavy, Value: heavy}, {Label: "b", Value: heavy}},
		}, ""},
		{"many fields", Event{Type: EventMonitorAlert, Title: "x", Severity: core.SevLow, Fields: func() []Field {
			var f []Field
			for i := 0; i < 20; i++ {
				f = append(f, Field{Label: fmt.Sprint("f", i), Value: "v"})
			}
			return f
		}()}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := SlackMessage(tc.event.Prepared(now), tc.relay)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(msg)
			if err := validateBlockKit(b); err != nil {
				t.Fatalf("Slack would reject this message: %v", err)
			}
		})
	}
}

func TestSlackEscapeMaxNeverSplitsAnEntity(t *testing.T) {
	tests := []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 10, "abc"},
		{"abc", 3, "abc"},
		{"abcd", 3, "ab…"},
		{"a<b", 10, "a&lt;b"},
		{"a<b", 4, "a…"}, // "&lt;" would not fit with the ellipsis
		{"<", 4, "&lt;"},
		{"&&&", 9, "&amp;…"},
	}
	for _, tc := range tests {
		got := slackEscapeMax(tc.in, tc.max)
		if got != tc.want {
			t.Errorf("slackEscapeMax(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
		if n := utf8.RuneCountInString(got); n > tc.max {
			t.Errorf("slackEscapeMax(%q, %d) has %d characters", tc.in, tc.max, n)
		}
	}
}

// Regression: an error from QUIT after the server accepted the message was
// treated as a failed delivery and retried, so people got the alert twice.
func TestEmailNotResentWhenServerDropsAfterAccepting(t *testing.T) {
	addr, capt, pool := fakeSMTP(t, true)
	capt.mu.Lock()
	capt.dropAfterData = true
	capt.mu.Unlock()
	host, port := splitHostPort(t, addr)
	m := &Email{Host: host, Port: port, From: "kestiro@example.com", To: []string{"ops@example.com"},
		Username: "kestiro", Password: "s3cret-pass", TLSConfig: &tls.Config{RootCAs: pool}, Backoff: noWait}
	n, err := m.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"})
	if err != nil {
		t.Fatalf("the server accepted the message, so delivery succeeded: %v", err)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if n != 1 || capt.messages != 1 {
		t.Fatalf("attempts=%d, messages received=%d; want 1 and 1", n, capt.messages)
	}
}

// Regression: a long non-ASCII subject was written as one header line far
// over the 998-octet limit of RFC 5322, which mail servers may refuse.
func TestEmailHeaderLinesStayWithinRFC5322Limit(t *testing.T) {
	var to []string
	for i := 0; i < 60; i++ {
		to = append(to, fmt.Sprintf("Operations person %d <ops-%d@example.com>", i, i))
	}
	m := &Email{Host: "smtp.example.com", From: "k@example.com", To: to}
	title := strings.Repeat("警告", 200)
	now := time.Now()
	raw, err := m.Compose(Event{Type: EventGuardBlocked, Title: title, Severity: core.SevHigh, FindingSeq: 7}.Prepared(now), now)
	if err != nil {
		t.Fatal(err)
	}
	head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
	sc := bufio.NewScanner(strings.NewReader(head))
	for sc.Scan() {
		if len(sc.Text()) > 998 {
			t.Fatalf("header line of %d octets: %.60s...", len(sc.Text()), sc.Text())
		}
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	if list, err := msg.Header.AddressList("To"); err != nil || len(list) != len(to) {
		t.Fatalf("To header: %d addresses, %v", len(list), err)
	}
	want := "[High] KST-7: " + truncate(title, maxTitle)
	if subject != want {
		t.Fatalf("subject does not round-trip:\n got %q\nwant %q", subject, want)
	}
}

// Regression: errors that are not retried started with the internal marker
// "permanent failure:", which then showed in the delivery log, and named the
// relay by its internal name.
func TestPermanentErrorsReadPlainlyAndAreNotRetried(t *testing.T) {
	s := &Slack{WebhookURL: "http://hooks.slack.example/services/T/B/X", RelayURL: "ftp://relay.example", Attempts: 3, Backoff: noWait}
	n, err := s.Send(context.Background(), testEvent())
	if err == nil {
		t.Fatal("an address that is not https should fail")
	}
	if !errors.Is(err, errPermanent) || n != 0 {
		t.Fatalf("want a permanent failure with no attempts, got n=%d err=%v", n, err)
	}
	msg := err.Error()
	for _, bad := range []string{"permanent failure", "relay URL"} {
		if strings.Contains(msg, bad) {
			t.Fatalf("message shows %q: %s", bad, msg)
		}
	}
	if !retryable(errors.New("network down")) || retryable(permanent("bad config")) {
		t.Fatal("retry classification changed")
	}
}

// Regression: a webhook that does not subscribe to an event was reported and
// logged as a successful delivery although nothing was sent.
func TestDispatcherMarksUnsubscribedWebhookSkipped(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	secret, _ := NewSecret()
	log := &DeliveryLog{DB: db.DB}
	d := &Dispatcher{
		Channels: []Notifier{&Webhook{Label: "fixes", URL: "https://hooks.example.com/k", Secret: secret, Events: []string{"fix.*"}}},
		Recorder: log,
	}
	res, err := d.Send(ctx, Event{Type: EventGuardBlocked, Title: "Blocked"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || !res[0].Skipped || res[0].Attempts != 0 {
		t.Fatalf("result: %+v", res)
	}
	rows, err := log.Recent(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("skipped delivery was logged: %+v", rows)
	}
}

// Regression: Data values of types other than map[string]any, []any,
// []string and map[string]string (a slice of maps, a struct, a map of
// slices) were sent without redaction.
func TestDataIsRedactedWhateverItsGoType(t *testing.T) {
	type step struct {
		Command string `json:"command"`
		Exit    int    `json:"exit"`
	}
	token := "ghp_" + strings.Repeat("b", 36)
	tests := []struct {
		name string
		data map[string]any
	}{
		{"slice of maps", map[string]any{"steps": []map[string]any{{"cmd": "export AWS=" + awsKey}}}},
		{"struct", map[string]any{"step": step{Command: "curl -H 'Authorization: token " + token + "'", Exit: 1}}},
		{"map of slices", map[string]any{"env": map[string][]string{"AWS": {awsKey}}}},
		{"pointer to struct", map[string]any{"step": &step{Command: awsKey}}},
		{"nested any", map[string]any{"a": []any{map[string]any{"b": []string{awsKey}}}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := Event{Type: EventGuardBlocked, Title: "Blocked", Data: tc.data}.Prepared(time.Now())
			body, err := BuildPayload(e)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(body), awsKey) || strings.Contains(string(body), token) {
				t.Fatalf("secret left the machine: %s", body)
			}
			if !strings.Contains(string(body), `"details"`) {
				t.Fatalf("data was dropped instead of redacted: %s", body)
			}
		})
	}
	// Numbers keep their exact value.
	e := Event{Type: EventGuardBlocked, Title: "x", Data: map[string]any{"n": int64(9007199254740993)}}.Prepared(time.Now())
	body, _ := BuildPayload(e)
	if !strings.Contains(string(body), `"n":9007199254740993`) {
		t.Fatalf("large number changed: %s", body)
	}
}

// Regression: the event type and id went into raw mail headers unchecked,
// so a line break in either could add headers such as Bcc.
func TestEmailHeadersCannotBeInjected(t *testing.T) {
	m := &Email{Host: "smtp.example.com", From: "k@example.com", To: []string{"ops@example.com"}}
	now := time.Now()
	e := Event{
		ID:    "msg_1\r\nBcc: attacker@example.net",
		Type:  "guard.blocked\r\nBcc: attacker@example.net",
		Title: "Blocked",
	}.Prepared(now)
	raw, err := m.Compose(e, now)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.Header.Get("Bcc"); got != "" {
		t.Fatalf("injected Bcc header: %q", got)
	}
	if got := msg.Header.Get("X-Kestiro-Event"); strings.ContainsAny(got, " \r\n:@") {
		t.Fatalf("event header not sanitised: %q", got)
	}
}
