// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Standard Webhooks (https://www.standardwebhooks.com): every request carries
// webhook-id, webhook-timestamp and webhook-signature. The signature is
// "v1," + base64(HMAC-SHA256(secret, id + "." + timestamp + "." + body)).
const (
	HeaderWebhookID        = "webhook-id"
	HeaderWebhookTimestamp = "webhook-timestamp"
	HeaderWebhookSignature = "webhook-signature"
	// SecretPrefix starts every webhook signing secret.
	SecretPrefix = "whsec_"
	// DefaultTolerance is how far a timestamp may be from the receiver's clock.
	DefaultTolerance = 5 * time.Minute

	sigVersion     = "v1"
	minSecretBytes = 24
	maxSecretBytes = 64
	newSecretBytes = 32
)

// Verification errors. Receivers should answer 400 or 401 for all of them.
var (
	ErrMissingHeaders   = errors.New("webhook headers are missing")
	ErrInvalidTimestamp = errors.New("webhook timestamp is not a number")
	ErrTimestampTooOld  = errors.New("webhook timestamp is too old")
	ErrTimestampTooNew  = errors.New("webhook timestamp is in the future")
	ErrNoMatchingSig    = errors.New("no webhook signature matches")
	ErrBadSecret        = errors.New("webhook secret is not valid (expected whsec_ followed by base64)")
)

// NewSecret returns a fresh signing secret in the whsec_ format.
func NewSecret() (string, error) {
	b := make([]byte, newSecretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate webhook secret: %w", err)
	}
	return SecretPrefix + base64.StdEncoding.EncodeToString(b), nil
}

// decodeSecret accepts "whsec_<base64>" (and bare base64 for receivers that
// strip the prefix).
func decodeSecret(secret string) ([]byte, error) {
	s := strings.TrimPrefix(strings.TrimSpace(secret), SecretPrefix)
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) == 0 {
		return nil, ErrBadSecret
	}
	return key, nil
}

func checkSecretStrength(secret string) error {
	key, err := decodeSecret(secret)
	if err != nil {
		return err
	}
	if len(key) < minSecretBytes || len(key) > maxSecretBytes {
		return fmt.Errorf("webhook secret must decode to %d to %d bytes", minSecretBytes, maxSecretBytes)
	}
	return nil
}

// Sign returns the webhook-signature header value for one message.
func Sign(secret, msgID string, ts time.Time, body []byte) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	return sigVersion + "," + sign(key, msgID, strconv.FormatInt(ts.Unix(), 10), body), nil
}

func sign(key []byte, msgID, ts string, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msgID))
	m.Write([]byte{'.'})
	m.Write([]byte(ts))
	m.Write([]byte{'.'})
	m.Write(body)
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Verify checks a received webhook against the shared secret. now is the
// receiver's clock and tolerance the allowed skew (DefaultTolerance if 0).
// The body must be the exact bytes received.
func Verify(secret string, h http.Header, body []byte, now time.Time, tolerance time.Duration) error {
	key, err := decodeSecret(secret)
	if err != nil {
		return err
	}
	id, ts, sigs := h.Get(HeaderWebhookID), h.Get(HeaderWebhookTimestamp), h.Get(HeaderWebhookSignature)
	if id == "" || ts == "" || sigs == "" {
		return ErrMissingHeaders
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	t := time.Unix(sec, 0)
	if now.Sub(t) > tolerance {
		return ErrTimestampTooOld
	}
	if t.Sub(now) > tolerance {
		return ErrTimestampTooNew
	}
	want := []byte(sign(key, id, ts, body))
	for _, part := range strings.Fields(sigs) {
		v, s, ok := strings.Cut(part, ",")
		if !ok || v != sigVersion {
			continue
		}
		if hmac.Equal([]byte(s), want) {
			return nil
		}
	}
	return ErrNoMatchingSig
}

// Payload is the JSON body of an outbound webhook (Standard Webhooks shape:
// type, timestamp, data).
type Payload struct {
	Type      string      `json:"type"`
	Timestamp time.Time   `json:"timestamp"`
	Data      PayloadData `json:"data"`
}

// PayloadData carries the alert.
type PayloadData struct {
	ID       string         `json:"id"`
	Title    string         `json:"title"`
	Summary  string         `json:"summary,omitempty"`
	Severity string         `json:"severity,omitempty"`
	Finding  string         `json:"finding,omitempty"`
	Fields   []Field        `json:"fields,omitempty"`
	Link     string         `json:"link,omitempty"`
	Approval *Approval      `json:"approval,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
}

// BuildPayload renders a prepared event as a webhook body.
func BuildPayload(e Event) ([]byte, error) {
	p := Payload{
		Type:      e.Type,
		Timestamp: e.Time.UTC(),
		Data: PayloadData{
			ID: e.ID, Title: e.Title, Summary: e.Summary, Severity: string(e.Severity),
			Finding: FindingLabel(e.FindingSeq), Fields: e.Fields, Link: e.Link,
			Approval: e.Approval, Details: e.Data,
		},
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode webhook payload: %w", err)
	}
	return b, nil
}

// Webhook posts signed alerts to one endpoint.
type Webhook struct {
	// Label names the endpoint in results ("webhook:<label>").
	Label  string
	URL    string
	Secret string
	// Events limits delivery to these types; empty means all.
	Events []string
	Client *http.Client
	// Attempts (default 3) and Backoff control retries on network errors,
	// 408, 429 and 5xx. The same webhook-id is used for every attempt so the
	// receiver can drop duplicates.
	Attempts int
	Backoff  func(attempt int) time.Duration
	Now      func() time.Time
}

// Name implements Notifier.
func (w *Webhook) Name() string {
	if w.Label != "" {
		return "webhook:" + w.Label
	}
	return "webhook"
}

// Check validates the configuration without sending anything.
func (w *Webhook) Check() error {
	if _, err := checkEndpoint(w.URL, "webhook URL"); err != nil {
		return err
	}
	return checkSecretStrength(w.Secret)
}

// Wants reports whether this endpoint subscribes to an event type.
func (w *Webhook) Wants(eventType string) bool {
	if len(w.Events) == 0 {
		return true
	}
	for _, t := range w.Events {
		if t == eventType || t == "*" {
			return true
		}
		if strings.HasSuffix(t, ".*") && strings.HasPrefix(eventType, strings.TrimSuffix(t, "*")) {
			return true
		}
	}
	return false
}

// Send implements Notifier. Events the endpoint does not subscribe to are
// skipped without error (0 attempts).
func (w *Webhook) Send(ctx context.Context, e Event) (int, error) {
	if err := w.Check(); err != nil {
		return 0, err
	}
	if !w.Wants(e.Type) {
		return 0, nil
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	e = e.Prepared(now())
	body, err := BuildPayload(e)
	if err != nil {
		return 0, err
	}
	client := httpClient(w.Client)
	p := retryPolicy{Attempts: w.Attempts, Backoff: w.Backoff}
	return p.do(ctx, func(int) error {
		ts := now()
		sig, err := Sign(w.Secret, e.ID, ts, body)
		if err != nil {
			return permanent("%v", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
		if err != nil {
			return permanent("build webhook request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", userAgent())
		req.Header.Set(HeaderWebhookID, e.ID)
		req.Header.Set(HeaderWebhookTimestamp, strconv.FormatInt(ts.Unix(), 10))
		req.Header.Set(HeaderWebhookSignature, sig)
		return postAndCheck(client, req, "webhook endpoint")
	})
}

// postAndCheck sends req and turns non-2xx answers into statusError.
func postAndCheck(client *http.Client, req *http.Request, what string) error {
	resp, err := client.Do(req)
	if err != nil {
		if req.Context().Err() != nil {
			return req.Context().Err()
		}
		return unreachable(what, scrubURLError(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBodyRead))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return &statusError{Code: resp.StatusCode, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After")), What: what}
}

// scrubURLError removes the request URL from transport errors: Slack
// webhook URLs are secrets and must never reach a log.
func scrubURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return errors.New("network error")
}
