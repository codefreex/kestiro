// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cloudclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OAuth 2.0 device authorization grant (RFC 8628).
const (
	ClientID        = "kestiro-cli"
	DeviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"
	slowDownStep    = 5 * time.Second
	minInterval     = time.Second
	// maxNetFailures is how many connection failures in a row the poller
	// tolerates before giving up.
	maxNetFailures = 5
)

// DeviceCode is the start of a device sign-in.
type DeviceCode struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// User is the signed-in person.
type User struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Name      string `json:"name"`
	TwoFactor bool   `json:"two_factor_enabled"`
}

// Token is the result of an approved device sign-in.
type Token struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	User        User   `json:"user"`
}

// Device sign-in outcomes.
var (
	ErrDeviceDenied  = errors.New("the sign-in was denied in the browser")
	ErrDeviceExpired = errors.New("the sign-in code expired before it was approved; run the command again")
)

func (c *Client) form(ctx context.Context, path string, v url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, strings.NewReader(v.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	return c.send(req, out)
}

// StartDeviceLogin asks for a device code and the code to show the person.
func (c *Client) StartDeviceLogin(ctx context.Context) (*DeviceCode, error) {
	var dc DeviceCode
	if err := c.form(ctx, "/api/v1/auth/device/code", url.Values{"client_id": {ClientID}}, &dc); err != nil {
		return nil, err
	}
	if dc.DeviceCode == "" || dc.UserCode == "" {
		return nil, errors.New("Kestiro Cloud did not return a sign-in code")
	}
	if dc.Interval <= 0 {
		dc.Interval = 5
	}
	return &dc, nil
}

// Sleeper waits between polls; tests replace it.
type Sleeper func(ctx context.Context, d time.Duration) error

// RealSleep waits for d or until ctx ends.
func RealSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// PollDeviceToken polls the token endpoint at the server's interval until
// the person approves or denies the sign-in, or the code expires. It obeys
// slow_down by adding five seconds to the interval (RFC 8628 section 3.5).
func (c *Client) PollDeviceToken(ctx context.Context, dc *DeviceCode, sleep Sleeper) (*Token, error) {
	if sleep == nil {
		sleep = RealSleep
	}
	interval := time.Duration(dc.Interval) * time.Second
	if interval < minInterval {
		interval = minInterval
	}
	deadline := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	if dc.ExpiresIn <= 0 {
		deadline = time.Now().Add(15 * time.Minute)
	}
	form := url.Values{"grant_type": {DeviceGrantType}, "device_code": {dc.DeviceCode}, "client_id": {ClientID}}
	netFailures := 0
	for {
		wait := interval
		if netFailures > 0 {
			// Connection problems: back off exponentially (RFC 8628
			// section 3.5) instead of giving up on the first one.
			wait = interval << min(netFailures, 4)
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
		var tok Token
		err := c.form(ctx, "/api/v1/auth/device/token", form, &tok)
		if err == nil {
			if tok.AccessToken == "" {
				return nil, errors.New("Kestiro Cloud did not return a session")
			}
			return &tok, nil
		}
		var ae *APIError
		if !errors.As(err, &ae) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			netFailures++
			if netFailures > maxNetFailures || time.Now().After(deadline) {
				return nil, err
			}
			continue
		}
		netFailures = 0
		switch ae.Code {
		case "authorization_pending":
		case "slow_down":
			interval += slowDownStep
		case "access_denied":
			return nil, ErrDeviceDenied
		case "expired_token":
			return nil, ErrDeviceExpired
		default:
			return nil, fmt.Errorf("sign-in failed: %s", ae.Detail)
		}
		if time.Now().After(deadline) {
			return nil, ErrDeviceExpired
		}
	}
}
