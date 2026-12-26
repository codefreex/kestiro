// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// registry is a real HTTPS server standing in for package registries, plus
// the proxy in front of it and a client that uses the proxy like a package
// manager in the container does.
type registry struct {
	srv    *httptest.Server
	port   string
	proxy  *DownloadProxy
	client *http.Client
	addr   string

	mu   sync.Mutex
	hits []string // "METHOD host path auth"
}

func (r *registry) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hits...)
}

func newRegistry(t *testing.T, hosts []DownloadHost, lookup func(host string) string, o DownloadOptions) *registry {
	t.Helper()
	r := &registry{}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		r.hits = append(r.hits, strings.TrimSpace(q.Method+" "+q.Host+" "+q.URL.Path+" "+q.Header.Get("Authorization")+q.Header.Get("Cookie")))
		r.mu.Unlock()
		switch q.URL.Path {
		case "/elsewhere":
			http.Redirect(w, q, q.URL.Query().Get("to"), http.StatusFound)
		case "/big":
			_, _ = w.Write(make([]byte, 1<<20))
		default:
			fmt.Fprint(w, "package bytes")
		}
	}))
	t.Cleanup(r.srv.Close)
	_, r.port, _ = net.SplitHostPort(r.srv.Listener.Addr().String())
	for i := range hosts {
		hosts[i].Host = strings.ReplaceAll(hosts[i].Host, "PORT", r.port)
	}
	o.RootCAs = x509.NewCertPool()
	o.RootCAs.AddCert(r.srv.Certificate())
	o.lookup = func(_ context.Context, host string) ([]net.IP, error) {
		if a := lookup(host); a != "" {
			return []net.IP{net.ParseIP(a)}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	px, err := NewDownloadProxy(hosts, o)
	if err != nil {
		t.Fatal(err)
	}
	// The test server's certificate names example.com and 127.0.0.1.
	px.tr.TLSClientConfig.ServerName = "example.com"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = px.Serve(ln) }()
	t.Cleanup(func() { px.Close(); ln.Close() })
	r.proxy, r.addr = px, ln.Addr().String()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(px.CertPEM())
	pu, _ := url.Parse("http://" + r.addr)
	r.client = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}}
	return r
}

func loopback(string) string { return "127.0.0.1" }

func (r *registry) get(t *testing.T, method, u string, header map[string]string, body io.Reader) (int, string, error) {
	t.Helper()
	req, err := http.NewRequest(method, strings.ReplaceAll(u, "PORT", r.port), body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// TestREQ_ENT010_PackageStepReachesOnlyRegistries: while packages are
// fetched, the project's registries work and nothing else does: no other
// host, no private or loopback address, no cloud metadata service; not
// directly, not through a redirect, and not through a name that points to an
// internal address.
func TestREQ_ENT010_PackageStepReachesOnlyRegistries(t *testing.T) {
	t.Run("a registry works", func(t *testing.T) {
		r := newRegistry(t, []DownloadHost{{Host: "registry.test:PORT", Private: true}}, loopback, DownloadOptions{})
		code, body, err := r.get(t, "GET", "https://registry.test:PORT/left-pad", nil, nil)
		if err != nil || code != 200 || body != "package bytes" {
			t.Fatalf("%d %q %v", code, body, err)
		}
		if s := r.proxy.Seen(); len(s) != 1 || s[0] != "allow registry.test:"+r.port {
			t.Fatalf("not recorded: %v", s)
		}
		if r.proxy.Bytes() != int64(len(body)) {
			t.Fatalf("counted %d bytes", r.proxy.Bytes())
		}
	})

	t.Run("nothing else is reachable", func(t *testing.T) {
		r := newRegistry(t, []DownloadHost{{Host: "registry.test:PORT", Private: true}, {Host: "registry.test:80", Private: true}}, loopback, DownloadOptions{})
		for _, u := range []string{
			"https://evil.test:PORT/", "https://registry.test.evil.test:PORT/", "https://notregistry.test:PORT/",
			"https://127.0.0.1:PORT/", "https://localhost:PORT/", "http://127.0.0.1/", "http://10.0.0.1/", "http://192.168.1.1/",
			"http://169.254.169.254/latest/meta-data/", "https://169.254.169.254/", "http://metadata.google.internal/",
			"http://[::1]/", "http://[::ffff:169.254.169.254]/", "http://[fd00:ec2::254]/", "http://2852039166/", "http://0x7f.1/", "http://0/",
			"https://registry.test:22/", "https://registry.test:8443/",
		} {
			code, body, err := r.get(t, "GET", u, nil, nil)
			if err == nil && code < 400 {
				t.Errorf("REACHED %s: %d %q", u, code, body)
			}
		}
		if h := r.seen(); len(h) != 0 {
			t.Fatalf("requests got through: %v", h)
		}
	})

	t.Run("a redirect is checked again", func(t *testing.T) {
		r := newRegistry(t, []DownloadHost{{Host: "registry.test:PORT", Private: true}}, loopback, DownloadOptions{})
		for _, to := range []string{"https://evil.test:PORT/x", "http://169.254.169.254/latest/meta-data/", "https://127.0.0.1:PORT/x", "http://10.1.2.3/"} {
			to = strings.ReplaceAll(to, "PORT", r.port)
			code, body, err := r.get(t, "GET", "https://registry.test:PORT/elsewhere?to="+url.QueryEscape(to), nil, nil)
			if err == nil && code < 400 {
				t.Errorf("REACHED %s through a redirect: %d %q", to, code, body)
			}
		}
		for _, h := range r.seen() {
			if !strings.Contains(h, "/elsewhere") {
				t.Fatalf("a redirect was followed: %v", r.seen())
			}
		}
		var blocked bool
		for _, s := range r.proxy.Seen() {
			blocked = blocked || s == "block evil.test:"+r.port
		}
		if !blocked {
			t.Fatalf("the blocked host is not recorded: %v", r.proxy.Seen())
		}
	})

	t.Run("a name that points inside is refused", func(t *testing.T) {
		for _, a := range []string{"127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.0.1", "169.254.169.254", "100.100.100.200", "::1", "fd00:ec2::254", "0.0.0.0", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"} {
			r := newRegistry(t, []DownloadHost{{Host: "registry.test:PORT"}}, func(string) string { return a }, DownloadOptions{})
			code, _, err := r.get(t, "GET", "https://registry.test:PORT/", nil, nil)
			if err == nil && code < 400 {
				t.Errorf("a registry name that resolves to %s was reached", a)
			}
			if h := r.seen(); len(h) != 0 {
				t.Errorf("%s: requests got through: %v", a, h)
			}
		}
	})

	t.Run("the address is checked at every connection", func(t *testing.T) {
		// First answer good, second answer internal: a rebinding name server.
		var n int
		var mu sync.Mutex
		r := newRegistry(t, []DownloadHost{{Host: "registry.test:PORT", Private: true}}, func(string) string {
			mu.Lock()
			defer mu.Unlock()
			n++
			if n == 1 {
				return "127.0.0.1"
			}
			return "169.254.169.254"
		}, DownloadOptions{})
		r.proxy.tr.DisableKeepAlives = true
		if code, _, err := r.get(t, "GET", "https://registry.test:PORT/a", nil, nil); err != nil || code != 200 {
			t.Fatalf("first: %d %v", code, err)
		}
		if code, _, err := r.get(t, "GET", "https://registry.test:PORT/b", nil, nil); err == nil && code < 400 {
			t.Fatal("the second, internal address was used")
		}
	})

	t.Run("a private registry never means the metadata service", func(t *testing.T) {
		for _, a := range []string{"169.254.169.254", "fd00:ec2::254", "100.100.100.200", "168.63.129.16", "fe80::1", "64:ff9b::a9fe:a9fe"} {
			r := newRegistry(t, []DownloadHost{{Host: "npm.corp.test:PORT", Private: true}}, func(string) string { return a }, DownloadOptions{})
			if code, _, err := r.get(t, "GET", "https://npm.corp.test:PORT/", nil, nil); err == nil && code < 400 {
				t.Errorf("reached %s", a)
			}
			if s := strings.Join(r.proxy.Seen(), " "); !strings.Contains(s, "internal address") {
				t.Errorf("%s: refused for another reason: %s", a, s)
			}
		}
	})
}

// TestREQ_ENT010_PackageStepCannotSendDataOut: the registries themselves are
// not a way to send project files or credentials out.
func TestREQ_ENT010_PackageStepCannotSendDataOut(t *testing.T) {
	r := newRegistry(t, []DownloadHost{
		{Host: "registry.test:PORT", Private: true},
		{Host: "git.test:PORT", Private: true, Git: true},
		{Host: "npm.corp.test:PORT", Private: true, Authorization: "Bearer from-the-user"},
	}, loopback, DownloadOptions{})
	for _, tc := range []struct {
		name, method, url string
		ok                bool
	}{
		{"publish a package", "PUT", "https://registry.test:PORT/left-pad", false},
		{"post a form", "POST", "https://registry.test:PORT/", false},
		{"delete", "DELETE", "https://registry.test:PORT/left-pad", false},
		{"a GET that carries data", "GET", "https://registry.test:PORT/", false},
		{"git push", "POST", "https://git.test:PORT/a/b.git/git-receive-pack", false},
		{"git push discovery", "GET", "https://git.test:PORT/a/b.git/info/refs?service=git-receive-pack", false},
		{"git fetch", "POST", "https://git.test:PORT/a/b.git/git-upload-pack", true},
		{"git fetch from a package registry", "POST", "https://registry.test:PORT/a/b.git/git-upload-pack", false},
		{"a very long address", "GET", "https://registry.test:PORT/" + strings.Repeat("a", 9000), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(r.seen())
			var body io.Reader
			if tc.method != "GET" || strings.Contains(tc.name, "carries") {
				body = strings.NewReader("project files")
			}
			code, _, err := r.get(t, tc.method, tc.url, nil, body)
			got := err == nil && code < 400
			if got != tc.ok {
				t.Fatalf("allowed=%v (%d, %v)", got, code, err)
			}
			if !tc.ok && len(r.seen()) != before {
				t.Fatalf("the request reached the registry: %v", r.seen())
			}
		})
	}

	t.Run("credentials from inside are dropped", func(t *testing.T) {
		if _, _, err := r.get(t, "GET", "https://registry.test:PORT/p", map[string]string{"Authorization": "Bearer stolen", "Cookie": "a=b"}, nil); err != nil {
			t.Fatal(err)
		}
		h := r.seen()
		if last := h[len(h)-1]; last != "GET registry.test:"+r.port+" /p" {
			t.Fatalf("the registry saw %q", last)
		}
	})
	t.Run("the user's registry credential is added outside", func(t *testing.T) {
		if _, _, err := r.get(t, "GET", "https://npm.corp.test:PORT/p", map[string]string{"Authorization": "Bearer guess"}, nil); err != nil {
			t.Fatal(err)
		}
		h := r.seen()
		if last := h[len(h)-1]; !strings.HasSuffix(last, "/p Bearer from-the-user") {
			t.Fatalf("the registry saw %q", last)
		}
	})
	t.Run("the checked host is the asked host", func(t *testing.T) {
		if _, _, err := r.get(t, "GET", "https://registry.test:PORT/p", map[string]string{"Host": "other-customer.test"}, nil); err != nil {
			t.Fatal(err)
		}
		h := r.seen()
		if last := h[len(h)-1]; !strings.HasPrefix(last, "GET registry.test:") {
			t.Fatalf("the registry saw %q", last)
		}
	})
	t.Run("the inner name must match too", func(t *testing.T) {
		c, br := openTunnel(t, r, "registry.test:"+r.port)
		defer c.Close()
		tc := tls.Client(&bufferedConn{Conn: c, r: br}, &tls.Config{ServerName: "evil.test", InsecureSkipVerify: true}) //nolint:gosec // the test plays the attacker
		if err := tc.Handshake(); err == nil {
			t.Fatal("a connection to one host was used to ask for another")
		}
	})
	t.Run("other protocols cannot pass", func(t *testing.T) {
		c, br := openTunnel(t, r, "registry.test:"+r.port)
		defer c.Close()
		before := len(r.seen())
		_, _ = c.Write([]byte("SSH-2.0-x\r\n"))
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, _ := io.ReadAll(br)
		if strings.Contains(string(b), "HTTP/1.1 200") || len(r.seen()) != before {
			t.Fatalf("raw bytes reached the registry: %q", b)
		}
	})
}

func openTunnel(t *testing.T, r *registry, hp string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hp, hp)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("connect: %v %v", resp, err)
	}
	return c, br
}

func TestDownloadLimitStopsTheStep(t *testing.T) {
	r := newRegistry(t, []DownloadHost{{Host: "registry.test:PORT", Private: true}}, loopback, DownloadOptions{MaxBytes: 1<<20 + 1<<19})
	if _, b, err := r.get(t, "GET", "https://registry.test:PORT/big", nil, nil); err != nil || len(b) != 1<<20 {
		t.Fatalf("first download: %d bytes, %v", len(b), err)
	}
	if _, b, err := r.get(t, "GET", "https://registry.test:PORT/big", nil, nil); err == nil && len(b) == 1<<20 {
		t.Fatal("the limit did not stop the second download")
	}
	if !r.proxy.LimitHit() {
		t.Fatal("the limit is not reported")
	}
}

func TestREQ_ENT010_SharedHostsAreLimitedToTheRegistryPart(t *testing.T) {
	r := newRegistry(t, []DownloadHost{{Host: "storage.test:PORT", Private: true, Paths: []string{"/proxy-golang-org-prod/"}}}, loopback, DownloadOptions{})
	if code, _, err := r.get(t, "GET", "https://storage.test:PORT/proxy-golang-org-prod/abc", nil, nil); err != nil || code != 200 {
		t.Fatalf("registry part: %d %v", code, err)
	}
	for _, p := range []string{"/someone-else/x", "/proxy-golang-org-prod/../someone-else/x", "/proxy-golang-org-prod/%2e%2e/someone-else/x",
		"/proxy-golang-org-prod/..%2fsomeone-else/x", "/proxy-golang-org-prod%2f..%2fx", "//proxy-golang-org-prod/x", "/"} {
		if code, _, err := r.get(t, "GET", "https://storage.test:PORT"+p, nil, nil); err == nil && code != 403 {
			t.Errorf("%s: got %d, want 403", p, code)
		}
	}
	if got := len(r.seen()); got != 1 {
		t.Errorf("the server saw %d requests, want 1", got)
	}
}

func TestDownloadProxyRefusesBadLists(t *testing.T) {
	for _, h := range [][]DownloadHost{nil, {{Host: "https://registry.npmjs.org/"}}, {{Host: "*"}}, {{Host: "10.0.0.1"}}, {{Host: "a.test", Authorization: "x\r\nHost: b"}}} {
		if _, err := NewDownloadProxy(h, DownloadOptions{}); err == nil {
			t.Errorf("accepted %+v", h)
		}
	}
}

func TestPrepareErrorIsPlain(t *testing.T) {
	e := &PrepareError{Stage: StagePackages, ExitCode: 1, Blocked: []string{"block nodejs.org:443", "block nodejs.org:80", "block registry.npmjs.org:443 (the name could not be found)"}}
	want := "the project's packages could not be installed (exit code 1); it asked for nodejs.org, which is not one of this project's package registries"
	if e.Error() != want {
		t.Fatalf("got  %s\nwant %s", e.Error(), want)
	}
	for _, port := range []int{80, 443} {
		if !strings.Contains(strings.Join(e.Blocked, " "), strconv.Itoa(port)) {
			t.Fatal("test data")
		}
	}
}

// TestQuietConnectionsAreNotReportedAsBlocked: a package manager opens many
// connections and may leave some unused while it is busy. Only a connection
// that asks for something that is not allowed counts as blocked.
func TestQuietConnectionsAreNotReportedAsBlocked(t *testing.T) {
	r := newRegistry(t, []DownloadHost{{Host: "registry.example:PORT"}}, loopback, DownloadOptions{})
	r.proxy.quiet = 300 * time.Millisecond
	open := func(first string) net.Conn {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "CONNECT registry.example:%s HTTP/1.1\r\nHost: x\r\n\r\n", r.port)
		buf := make([]byte, 256)
		if n, err := c.Read(buf); err != nil || !strings.Contains(string(buf[:n]), " 200 ") {
			t.Fatalf("%v %s", err, buf[:n])
		}
		if first != "" {
			fmt.Fprint(c, first)
		}
		return c
	}
	quiet := open("")
	defer quiet.Close()
	if _, err := io.ReadAll(quiet); err != nil {
		t.Fatalf("the proxy never closed a connection that stays quiet: %v", err)
	}
	if s := strings.Join(r.proxy.Seen(), "\n"); strings.Contains(s, "block") {
		t.Fatalf("reported as blocked: %s", s)
	}
	plain := open("this is not an encrypted connection\r\n\r\n")
	defer plain.Close()
	_, _ = io.ReadAll(plain)
	if s := strings.Join(r.proxy.Seen(), "\n"); !strings.Contains(s, "block registry.example:") {
		t.Fatalf("other data through a registry connection was not reported: %s", s)
	}
}
