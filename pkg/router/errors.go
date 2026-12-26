// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package router

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/redact"
)

// ErrorKind classifies a failed model call.
type ErrorKind string

const (
	KindAuth          ErrorKind = "auth"           // key missing or rejected: fall back, no retry
	KindNoKey         ErrorKind = "no_key"         // nothing connected: fall back, no retry
	KindRateLimited   ErrorKind = "rate_limited"   // retry with backoff
	KindQuota         ErrorKind = "quota"          // account out of credit: fall back, no retry
	KindOverloaded    ErrorKind = "overloaded"     // retry
	KindServer        ErrorKind = "server"         // 5xx: retry
	KindTimeout       ErrorKind = "timeout"        // retry
	KindNetwork       ErrorKind = "network"        // retry
	KindBadRequest    ErrorKind = "bad_request"    // fall back, no retry
	KindTooLong       ErrorKind = "context_length" // fall back (another model may take it)
	KindNotFound      ErrorKind = "model_not_found"
	KindBlocked       ErrorKind = "blocked"      // provider refused the content
	KindBadResponse   ErrorKind = "bad_response" // unreadable answer
	KindOfflineDenied ErrorKind = "offline"
	KindInsecure      ErrorKind = "insecure" // key would travel over plain http: fall back, no retry
	KindCutOff        ErrorKind = "cut_off"  // the answer limit was used up before the answer: asked again with more room, then fall back
)

// Error is a failed model call. Message is already redacted.
type Error struct {
	Kind       ErrorKind
	Provider   string
	Model      string
	Status     int
	Message    string
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	where := e.Provider
	if e.Model != "" {
		where += ":" + e.Model
	}
	var hint string
	switch e.Kind {
	case KindAuth:
		hint = fmt.Sprintf("the key was rejected. Run kestiro models connect %s to replace it", e.Provider)
	case KindNoKey:
		hint = fmt.Sprintf("no key is connected. Run kestiro models connect %s", e.Provider)
	case KindRateLimited:
		hint = "the provider is limiting requests"
	case KindQuota:
		hint = "the provider account has no credit or quota left"
	case KindOverloaded:
		hint = "the provider is overloaded"
	case KindServer:
		hint = "the provider had an internal error"
	case KindTimeout:
		hint = "the request timed out"
	case KindNetwork:
		hint = "could not reach the provider"
	case KindBadRequest:
		hint = "the provider did not accept the request"
	case KindTooLong:
		hint = "the request is too long for this model"
	case KindNotFound:
		hint = "the provider does not offer this model (check the name with kestiro models list)"
	case KindBlocked:
		hint = "the provider declined to answer this content"
	case KindBadResponse:
		hint = "the provider's answer could not be read"
	case KindOfflineDenied:
		hint = "offline mode allows only a model on this machine or network"
	case KindCutOff:
		hint = "the model used up its answer limit before it finished the answer. Choose another model for this task, or raise model.max_output_tokens"
	case KindInsecure:
		hint = fmt.Sprintf("your key was not sent because the address uses plain http and is not on this machine, so the key would cross the network unencrypted. "+
			"Use an https address, or if the server is on your own network set providers.%s.allow_http to true", e.Provider)
	default:
		hint = string(e.Kind)
	}
	msg := where + ": " + hint
	if e.Status != 0 {
		msg += fmt.Sprintf(" (HTTP %d)", e.Status)
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// Retryable reports whether the same model should be tried again.
func (e *Error) Retryable() bool {
	switch e.Kind {
	case KindRateLimited, KindOverloaded, KindServer, KindTimeout, KindNetwork:
		return true
	}
	return false
}

// AsError extracts a router Error.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// classify maps an HTTP status and provider error details to an Error.
// errType and errCode are provider-specific strings from the error body.
func classify(provider, model string, status int, errType, errCode, message string, h http.Header) *Error {
	e := &Error{Provider: provider, Model: model, Status: status, Message: cleanMessage(message)}
	t := strings.ToLower(errType + " " + errCode + " " + message)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden ||
		strings.Contains(t, "authentication") || strings.Contains(t, "invalid_api_key") || strings.Contains(t, "permission_denied") || strings.Contains(t, "unauthenticated") || strings.Contains(t, "api key not valid"):
		e.Kind = KindAuth
	case status == http.StatusPaymentRequired || strings.Contains(t, "insufficient_quota") || strings.Contains(t, "billing") || strings.Contains(t, "credit balance") ||
		strings.Contains(t, "ai_credits_exhausted") || strings.Contains(t, "ai_budget_reached"):
		e.Kind = KindQuota
	case status == http.StatusTooManyRequests || strings.Contains(t, "rate_limit") || strings.Contains(t, "resource_exhausted"):
		e.Kind = KindRateLimited
	case status == 529 || strings.Contains(t, "overloaded"):
		e.Kind = KindOverloaded
	case status == http.StatusRequestTimeout || status == http.StatusGatewayTimeout:
		e.Kind = KindTimeout
	case status == http.StatusNotFound || strings.Contains(t, "model_not_found") || strings.Contains(t, "not_found_error"):
		e.Kind = KindNotFound
	case status == http.StatusRequestEntityTooLarge || strings.Contains(t, "context_length") || strings.Contains(t, "too long") ||
		strings.Contains(t, "maximum context") || strings.Contains(t, "too many tokens"):
		e.Kind = KindTooLong
	case status == http.StatusConflict || status >= 500:
		e.Kind = KindServer
	case status >= 400:
		e.Kind = KindBadRequest
	default:
		e.Kind = KindBadResponse
	}
	e.RetryAfter = retryAfter(h)
	return e
}

// retryAfter reads Retry-After (seconds or HTTP date) or retry-after-ms.
func retryAfter(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	if v := h.Get("retry-after-ms"); v != "" {
		var ms float64
		if _, err := fmt.Sscanf(v, "%g", &ms); err == nil && ms > 0 {
			return time.Duration(ms * float64(time.Millisecond))
		}
	}
	v := h.Get("Retry-After")
	if v == "" {
		return 0
	}
	var secs float64
	if _, err := fmt.Sscanf(v, "%g", &secs); err == nil && secs > 0 {
		return time.Duration(secs * float64(time.Second))
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// cleanMessage shortens and redacts provider error text before it can reach
// a log or the screen.
func cleanMessage(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return redact.String(s)
}

// scrubKey removes the exact key from an error's text. Pattern redaction
// cannot spot keys with no known prefix (Mistral, self-hosted servers), and
// a server may echo the key it rejected.
func scrubKey(err error, key string) error {
	if err == nil || len(key) < 8 {
		return err
	}
	if re, ok := AsError(err); ok {
		re.Message = strings.ReplaceAll(re.Message, key, "[REDACTED:key]")
		return err
	}
	if strings.Contains(err.Error(), key) {
		return errors.New(strings.ReplaceAll(err.Error(), key, "[REDACTED:key]"))
	}
	return err
}
