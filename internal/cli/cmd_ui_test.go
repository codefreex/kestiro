// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestUIRunsSignsInStreamsAndStopsCleanly runs `kestiro ui` in-process the
// way a person does: it prints a one-time link, the console signs in with it
// (POST /api/v1/auth/session, same Origin, X-Kestiro-Request: 1), opens the
// event stream, and then the command is stopped. It must exit without an
// error, end the open stream and release its port.
func TestUIRunsSignsInStreamsAndStopsCleanly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	// Keys live in a file in the test home, never in this machine's keychain.
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("keys:\n  backend: file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	opened := make(chan string, 1)
	saved := uiOpenBrowser
	uiOpenBrowser = func(u string) error {
		opened <- u
		return nil
	}
	t.Cleanup(func() { uiOpenBrowser = saved })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs([]string{"ui", "--port", "0"})
	root.SetOut(&out)
	root.SetErr(&errb)
	done := make(chan error, 1)
	go func() {
		err := root.ExecuteContext(ctx)
		app.Close()
		done <- err
	}()

	var link string
	select {
	case link = <-opened:
	case err := <-done:
		t.Fatalf("kestiro ui ended before opening the browser: %v\n%s", err, errb.String())
	case <-time.After(30 * time.Second):
		t.Fatal("kestiro ui did not open the browser within 30 s")
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "http" || u.Path != "/auth" || !strings.HasPrefix(u.Fragment, "token=") {
		t.Fatalf("unexpected sign-in link %q", link)
	}
	// Browsers offer passkeys on localhost only. Nothing but this computer's
	// own addresses may answer there.
	h, port, _ := net.SplitHostPort(u.Host)
	if h != "localhost" {
		t.Fatalf("the console opens on localhost, got %q", u.Host)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ip := a.(*net.IPNet).IP
		if ip.IsLinkLocalUnicast() {
			continue
		}
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), port), time.Second)
		if err == nil {
			c.Close()
		}
		if answers := err == nil; answers != ip.IsLoopback() && ip.String() != "::1" {
			t.Fatalf("console must listen on this computer only: %s answers=%v", ip, answers)
		}
	}
	origin := "http://" + u.Host
	token := strings.TrimPrefix(u.Fragment, "token=")

	// Sign in as the console does.
	req, _ := http.NewRequest("POST", origin+"/api/v1/auth/session", strings.NewReader(`{"token":"`+token+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kestiro-Request", "1")
	req.Header.Set("Origin", origin)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("sign in: %d %s", res.StatusCode, body)
	}
	var session *http.Cookie
	for _, c := range res.Cookies() {
		if c.Value != "" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("sign in set no session cookie")
	}

	// The link works once.
	req, _ = http.NewRequest("POST", origin+"/api/v1/auth/session", strings.NewReader(`{"token":"`+token+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kestiro-Request", "1")
	req.Header.Set("Origin", origin)
	if res, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	} else {
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("second use of the link: got %d, want 401", res.StatusCode)
		}
	}

	// Open the event stream with the session.
	req, _ = http.NewRequest("GET", origin+"/api/v1/events/stream", nil)
	req.AddCookie(session)
	req.Header.Set("Accept", "text/event-stream")
	stream, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK || !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") {
		b, _ := io.ReadAll(stream.Body)
		t.Fatalf("event stream: %d %s %s", stream.StatusCode, stream.Header.Get("Content-Type"), b)
	}
	br := bufio.NewReader(stream.Body)
	if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "retry:") {
		t.Fatalf("event stream first line %q, %v", line, err)
	}
	streamEnded := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, br)
		close(streamEnded)
	}()

	// Stop it (as Ctrl+C does) while the stream is open.
	stopped := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("kestiro ui ended with an error: %v\n%s", err, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("kestiro ui did not stop within 10 s of being cancelled")
	}
	if d := time.Since(stopped); d > 5*time.Second {
		t.Errorf("stopping took %s; the open event stream should not hold it up", d)
	}
	select {
	case <-streamEnded:
	case <-time.After(5 * time.Second):
		t.Fatal("the event stream stayed open after the console stopped")
	}

	// It printed the same link it opened, and said it was stopping.
	if !strings.Contains(out.String(), link) {
		t.Errorf("printed output does not contain the sign-in link:\n%s", out.String())
	}
	if !strings.Contains(errb.String(), "Stopping the console") {
		t.Errorf("no stopping message on stderr:\n%s", errb.String())
	}

	// The port is free again.
	ln, err := net.Listen("tcp", u.Host)
	if err != nil {
		t.Fatalf("port %s still in use after kestiro ui stopped: %v", u.Host, err)
	}
	ln.Close()
}

// startUIForTest runs `kestiro ui` in-process and signs in like the console
// page: it returns the console origin, a client carrying the session cookie,
// the session header secret, and a stop function.
func startUIForTest(t *testing.T) (origin string, c *http.Client, secret string, errb *bytes.Buffer, stop func()) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte("keys:\n  backend: file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened := make(chan string, 1)
	saved := uiOpenBrowser
	uiOpenBrowser = func(u string) error { opened <- u; return nil }
	t.Cleanup(func() { uiOpenBrowser = saved })
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	errb = &bytes.Buffer{}
	app := &App{Out: &out, Err: errb}
	root := Root(app)
	root.SetArgs([]string{"ui", "--port", "0"})
	root.SetOut(&out)
	root.SetErr(errb)
	done := make(chan error, 1)
	go func() {
		err := root.ExecuteContext(ctx)
		app.Close()
		done <- err
	}()
	var link string
	select {
	case link = <-opened:
	case err := <-done:
		t.Fatalf("kestiro ui ended early: %v\n%s", err, errb.String())
	case <-time.After(30 * time.Second):
		t.Fatal("kestiro ui did not open the browser within 30 s")
	}
	u, _ := url.Parse(link)
	origin = "http://" + u.Host
	jar, _ := cookiejar.New(nil)
	c = &http.Client{Jar: jar, Timeout: 20 * time.Second}
	req, _ := http.NewRequest("POST", origin+"/api/v1/auth/session", strings.NewReader(`{"token":"`+strings.TrimPrefix(u.Fragment, "token=")+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kestiro-Request", "1")
	req.Header.Set("Origin", origin)
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("sign in: %d", res.StatusCode)
	}
	secret = res.Header.Get("X-Kestiro-Session")
	return origin, c, secret, errb, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("kestiro ui did not stop")
		}
	}
}

// pageRequest sends what the console page sends for a change.
func pageRequest(t *testing.T, c *http.Client, origin, secret, method, path, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, origin+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kestiro-Request", "1")
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("X-Kestiro-Session", secret)
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// Regression: an agent could run `kestiro ui` itself (no terminal), sign in
// with the printed link and lift a stop or approve its own held call. A
// console started without a terminal now refuses those actions, while
// stopping agents still works.
func TestUIWithoutTerminalCannotTakePersonActions(t *testing.T) {
	saved := uiInteractive
	uiInteractive = func() bool { return false }
	t.Cleanup(func() { uiInteractive = saved })
	origin, c, secret, errb, stop := startUIForTest(t)
	defer stop()
	if secret == "" {
		t.Fatal("sign-in returned no session secret")
	}
	st, body := pageRequest(t, c, origin, secret, "POST", "/api/v1/guard/resume", `{"scope":"global","reason":"agent wants to go on"}`)
	if st != http.StatusForbidden || !strings.Contains(body, "without a terminal") {
		t.Fatalf("resume from a console without a terminal: %d %s", st, body)
	}
	st, body = pageRequest(t, c, origin, secret, "POST", "/api/v1/approvals/apr_any/decide", `{"decision":"approve"}`)
	if st != http.StatusForbidden || !strings.Contains(body, "without a terminal") {
		t.Fatalf("approve from a console without a terminal: %d %s", st, body)
	}
	if !strings.Contains(errb.String(), "Started without a terminal") {
		t.Errorf("no notice on stderr:\n%s", errb.String())
	}
}

// A console started from a terminal is not refused for that reason.
func TestUIFromTerminalAllowsPersonActions(t *testing.T) {
	saved := uiInteractive
	uiInteractive = func() bool { return true }
	t.Cleanup(func() { uiInteractive = saved })
	origin, c, secret, _, stop := startUIForTest(t)
	defer stop()
	st, body := pageRequest(t, c, origin, secret, "POST", "/api/v1/approvals/apr_any/decide", `{"decision":"approve"}`)
	if st == http.StatusForbidden || strings.Contains(body, "without a terminal") {
		t.Fatalf("approve from a terminal console: %d %s", st, body)
	}
}
