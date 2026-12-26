// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEgressRuleMatching(t *testing.T) {
	tests := []struct {
		rule string
		host string
		port int
		want bool
	}{
		{"example.com", "example.com", 443, true},
		{"example.com", "example.com", 80, true},
		{"example.com", "example.com", 22, false},
		{"example.com", "EXAMPLE.com.", 443, true},
		{"example.com", "evil-example.com", 443, false},
		{"example.com", "example.com.evil.net", 443, false},
		{"example.com:8443", "example.com", 8443, true},
		{"example.com:8443", "example.com", 443, false},
		{"*.golang.org", "proxy.golang.org", 443, true},
		{"*.golang.org", "golang.org", 443, false},
		{"*.golang.org", "xgolang.org", 443, false},
		{"10.0.0.5:5432", "10.0.0.5", 5432, true},
	}
	for _, tc := range tests {
		r, err := parseEgressRule(tc.rule)
		if err != nil {
			t.Fatalf("%s: %v", tc.rule, err)
		}
		if got := r.matches(tc.host, tc.port); got != tc.want {
			t.Errorf("%s vs %s:%d = %v, want %v", tc.rule, tc.host, tc.port, got, tc.want)
		}
	}
	for _, bad := range []string{"", "http://x.com", "a.*.com", "x.com:0", "x.com:99999", "x.com/path", "user@x.com"} {
		if _, err := parseEgressRule(bad); err == nil {
			t.Errorf("rule %q accepted", bad)
		}
	}
}

func startProxy(t *testing.T, allow ...string) (*EgressProxy, string) {
	t.Helper()
	px, err := NewEgressProxy(allow)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go px.Serve(ln)
	t.Cleanup(func() { px.Close() })
	return px, ln.Addr().String()
}

func connect(t *testing.T, proxy, target string) (int, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, c
}

// TestREQ_ENT010_EgressAllowlistProxy proves the network filter that sits
// outside the sandbox lets through only listed destinations and never
// reaches internal addresses through a host name.
func TestREQ_ENT010_EgressAllowlistProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "upstream-ok") }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	port, _ := strconv.Atoi(u.Port())
	literal := u.Host // 127.0.0.1:port

	px, addr := startProxy(t, literal, "localhost:"+u.Port())

	t.Run("allowed literal CONNECT", func(t *testing.T) {
		code, c := connect(t, addr, literal)
		defer c.Close()
		if code != 200 {
			t.Fatalf("status %d", code)
		}
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", literal)
		b, _ := io.ReadAll(c)
		if !strings.Contains(string(b), "upstream-ok") {
			t.Fatalf("tunnel broken: %q", b)
		}
	})
	t.Run("allowed plain http", func(t *testing.T) {
		pu, _ := url.Parse("http://" + addr)
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
		resp, err := client.Get(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "upstream-ok" {
			t.Fatalf("body %q", b)
		}
	})
	t.Run("unlisted host blocked", func(t *testing.T) {
		code, c := connect(t, addr, "example.com:443")
		c.Close()
		if code != http.StatusForbidden {
			t.Fatalf("status %d", code)
		}
	})
	t.Run("unlisted port blocked", func(t *testing.T) {
		code, c := connect(t, addr, "127.0.0.1:"+strconv.Itoa(port+1))
		c.Close()
		if code != http.StatusForbidden {
			t.Fatalf("status %d", code)
		}
	})
	t.Run("host name resolving to loopback blocked", func(t *testing.T) {
		code, c := connect(t, addr, "localhost:"+u.Port())
		c.Close()
		if code != http.StatusBadGateway {
			t.Fatalf("status %d, internal address must be refused", code)
		}
	})
	seen := strings.Join(px.Seen(), ",")
	if !strings.Contains(seen, "allow "+literal) || !strings.Contains(seen, "block example.com:443") {
		t.Fatalf("decisions not recorded: %s", seen)
	}
}

func TestEgressProxyCloseStopsServe(t *testing.T) {
	px, err := NewEgressProxy([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	done := make(chan error, 1)
	go func() { done <- px.Serve(ln) }()
	time.Sleep(50 * time.Millisecond)
	px.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after Close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop")
	}
	if _, err := NewEgressProxy(nil); err == nil {
		t.Fatal("empty allowlist accepted")
	}
}

// Regression: special-purpose ranges outside net.IP's private/loopback
// helpers (carrier NAT, 0.0.0.0/8, NAT64 and 6to4 addresses that embed an
// internal IPv4 address) were treated as public.
func TestInternalIPRanges(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.1.2.3", true},
		{"169.254.169.254", true},
		{"::ffff:10.0.0.1", true},
		{"100.64.0.1", true},
		{"0.1.2.3", true},
		{"198.18.0.1", true},
		{"255.255.255.255", true},
		{"64:ff9b::7f00:1", true},
		{"2002:7f00:1::1", true},
		{"::7f00:1", true},
		{"fd00::1", true},
		{"fe80::1", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"2606:4700:4700::1111", false},
	}
	for _, tc := range tests {
		if got := internalIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("internalIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

// Regression: a plain HTTP request could name an allowed host in the URL and
// a different site in the Host header, which a shared server would route to
// the other site. The upstream now always sees the checked destination.
func TestEgressProxyPinsHostHeader(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "host="+r.Host) }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	_, addr := startProxy(t, u.Host)
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: forbidden.example\r\n\r\n", up.URL)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "host="+u.Host {
		t.Fatalf("upstream saw %q, want host=%s", b, u.Host)
	}
}

// Regression: request headers were read without a size limit, so code in the
// sandbox could grow host memory without bound.
func TestEgressProxyLimitsRequestHead(t *testing.T) {
	_, addr := startProxy(t, "example.com")
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	go func() {
		fmt.Fprintf(c, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n")
		line := "X-Fill: " + strings.Repeat("a", 1000) + "\r\n"
		for i := 0; i < 1000; i++ { // ~1 MB of headers, never finished
			if _, err := io.WriteString(c, line); err != nil {
				return
			}
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		// The proxy may also just drop the connection; it must not wait.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("proxy kept reading an oversized request head")
		}
		return
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("status %d, want 431", resp.StatusCode)
	}
}

// Close ends open tunnels on the upstream side too. (Upstream connections are
// now tracked and closed by Close; before, a silent upstream kept a goroutine
// and a socket until the remote end spoke or closed. This test checks the
// visible behaviour; a half-close already ended the read here before.)
func TestEgressProxyCloseDropsUpstream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	upstreamClosed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // returns when the proxy closes its side
		close(upstreamClosed)
	}()
	px, addr := startProxy(t, ln.Addr().String())
	code, c := connect(t, addr, ln.Addr().String())
	defer c.Close()
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	px.Close()
	select {
	case <-upstreamClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream connection left open after Close")
	}
}
