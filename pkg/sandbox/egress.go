// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// egressRule is one allowed destination.
type egressRule struct {
	host     string // lower-case; for wildcard rules, the suffix without "*."
	wildcard bool
	port     int // 0 = 80 and 443
}

func parseEgressRule(s string) (egressRule, error) {
	raw := strings.TrimSpace(strings.ToLower(s))
	if raw == "" {
		return egressRule{}, errors.New("empty network destination")
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#@ ") {
		return egressRule{}, fmt.Errorf("network destination %q must be a host name, optionally with :port", s)
	}
	host, port := raw, 0
	if h, p, err := net.SplitHostPort(raw); err == nil {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return egressRule{}, fmt.Errorf("network destination %q has an invalid port", s)
		}
		host, port = h, n
	}
	r := egressRule{host: host, port: port}
	if strings.HasPrefix(host, "*.") {
		r.wildcard = true
		r.host = host[2:]
	}
	if r.host == "" || strings.Contains(r.host, "*") {
		return egressRule{}, fmt.Errorf("network destination %q: only a leading *. wildcard is allowed", s)
	}
	return r, nil
}

func (r egressRule) matches(host string, port int) bool {
	if r.port == 0 {
		if port != 80 && port != 443 {
			return false
		}
	} else if r.port != port {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if r.wildcard {
		// A wildcard names domains, never IP addresses: "*.0.1" must not
		// let 127.0.0.1 through.
		if net.ParseIP(host) != nil {
			return false
		}
		return strings.HasSuffix(host, "."+r.host)
	}
	return host == strings.TrimSuffix(r.host, ".")
}

// allowedLiterally reports whether an exact (non-wildcard) rule names the
// IP literal host. Only then may the proxy reach an internal address.
func (p *EgressProxy) allowedLiterally(host string, port int) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, r := range p.rules {
		if r.wildcard {
			continue
		}
		if rip := net.ParseIP(r.host); rip != nil && rip.Equal(ip) && r.matches(host, port) {
			return true
		}
	}
	return false
}

// EgressProxy is an HTTP forward proxy that only lets connections through to
// allowlisted destinations. It runs outside the sandbox: the sandbox has no
// other route out, so the allowlist is enforced even if the code inside
// ignores proxy settings. It supports CONNECT (any TCP protocol, including
// TLS) and plain HTTP requests with absolute URLs.
//
// Resolved addresses in loopback, private, link-local (including cloud
// metadata at 169.254.169.254), and unspecified ranges are refused unless the
// rule names that IP literally, which blocks DNS-rebinding tricks.
type EgressProxy struct {
	rules       []egressRule
	dialTimeout time.Duration

	mu      sync.Mutex
	log     []string
	conns   map[net.Conn]struct{}
	closed  bool
	servers []net.Listener
}

// NewEgressProxy builds a proxy for the given allowlist.
func NewEgressProxy(allow []string) (*EgressProxy, error) {
	p := &EgressProxy{dialTimeout: 10 * time.Second, conns: map[net.Conn]struct{}{}}
	for _, a := range allow {
		r, err := parseEgressRule(a)
		if err != nil {
			return nil, err
		}
		p.rules = append(p.rules, r)
	}
	if len(p.rules) == 0 {
		return nil, errors.New("network access list is empty")
	}
	return p, nil
}

// Allowed reports whether host:port is on the allowlist.
func (p *EgressProxy) Allowed(host string, port int) bool {
	for _, r := range p.rules {
		if r.matches(host, port) {
			return true
		}
	}
	return false
}

// Seen returns the decisions taken so far ("allow host:port", "block host:port").
func (p *EgressProxy) Seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.log...)
}

func (p *EgressProxy) record(allowed bool, hostport string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	verb := "block "
	if allowed {
		verb = "allow "
	}
	if len(p.log) < 1000 {
		p.log = append(p.log, verb+hostport)
	}
}

// Serve accepts connections on ln until Close. It returns nil after Close.
func (p *EgressProxy) Serve(ln net.Listener) error { return p.serve(ln, p.handle) }

func (p *EgressProxy) serve(ln net.Listener, handle func(net.Conn)) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		ln.Close()
		return nil
	}
	p.servers = append(p.servers, ln)
	p.mu.Unlock()
	for {
		c, err := ln.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		if !p.track(c) {
			c.Close()
			return nil
		}
		go handle(c)
	}
}

// Close stops every listener and drops open connections.
func (p *EgressProxy) Close() error {
	p.mu.Lock()
	p.closed = true
	lns := p.servers
	conns := p.conns
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
	for _, l := range lns {
		l.Close()
	}
	for c := range conns {
		c.Close()
	}
	return nil
}

func (p *EgressProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *EgressProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	c.Close()
}

// maxRequestHead bounds the request line and headers the proxy reads, so
// code in the sandbox cannot exhaust host memory with an endless header.
const maxRequestHead = 64 << 10

// headLimiter lets at most n bytes through until lifted.
type headLimiter struct {
	r      io.Reader
	n      int64
	lifted bool
}

func (h *headLimiter) Read(b []byte) (int, error) {
	if h.lifted {
		return h.r.Read(b)
	}
	if h.n <= 0 {
		return 0, errHeadTooLarge
	}
	if int64(len(b)) > h.n {
		b = b[:h.n]
	}
	n, err := h.r.Read(b)
	h.n -= int64(n)
	return n, err
}

func (p *EgressProxy) handle(c net.Conn) {
	defer p.untrack(c)
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	lim := &headLimiter{r: c, n: maxRequestHead}
	br := bufio.NewReader(lim)
	req, err := http.ReadRequest(br)
	if err != nil {
		if errors.Is(err, errHeadTooLarge) || strings.Contains(err.Error(), errHeadTooLarge.Error()) {
			writeStatus(c, http.StatusRequestHeaderFieldsTooLarge, "Kestiro: request headers too large")
		}
		return
	}
	lim.lifted = true
	_ = c.SetReadDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		p.handleConnect(c, br, req)
		return
	}
	p.handleHTTP(c, req)
}

var errHeadTooLarge = errors.New("request head too large")

func splitTarget(hostport string, defPort int) (string, int, error) {
	host, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		if defPort == 0 {
			return "", 0, err
		}
		return strings.Trim(hostport, "[]"), defPort, nil
	}
	n, err := strconv.Atoi(ps)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("bad port %q", ps)
	}
	return host, n, nil
}

func writeStatus(c net.Conn, code int, msg string) {
	body := msg + "\n"
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

func (p *EgressProxy) handleConnect(c net.Conn, br *bufio.Reader, req *http.Request) {
	host, port, err := splitTarget(req.Host, 0)
	if err != nil {
		writeStatus(c, http.StatusBadRequest, "bad destination")
		return
	}
	hp := net.JoinHostPort(host, strconv.Itoa(port))
	if !p.Allowed(host, port) {
		p.record(false, hp)
		writeStatus(c, http.StatusForbidden, "Kestiro: "+hp+" is not on the network access list")
		return
	}
	up, err := p.dial(host, port)
	if err != nil {
		p.record(false, hp)
		writeStatus(c, http.StatusBadGateway, "Kestiro: "+err.Error())
		return
	}
	if !p.track(up) {
		up.Close()
		return
	}
	defer p.untrack(up)
	p.record(true, hp)
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	pipe(c, br, up)
}

func (p *EgressProxy) handleHTTP(c net.Conn, req *http.Request) {
	if req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" {
		writeStatus(c, http.StatusBadRequest, "Kestiro's proxy accepts CONNECT or absolute http:// requests only")
		return
	}
	host, port, err := splitTarget(req.URL.Host, 80)
	if err != nil {
		writeStatus(c, http.StatusBadRequest, "bad destination")
		return
	}
	hp := net.JoinHostPort(host, strconv.Itoa(port))
	if !p.Allowed(host, port) {
		p.record(false, hp)
		writeStatus(c, http.StatusForbidden, "Kestiro: "+hp+" is not on the network access list")
		return
	}
	up, err := p.dial(host, port)
	if err != nil {
		p.record(false, hp)
		writeStatus(c, http.StatusBadGateway, "Kestiro: "+err.Error())
		return
	}
	if !p.track(up) {
		up.Close()
		return
	}
	defer p.untrack(up)
	p.record(true, hp)
	req.RequestURI = ""
	// The upstream sees the destination that was checked, never a different
	// Host header (which could reach another site on a shared server).
	req.Host = req.URL.Host
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true
	if err := req.Write(up); err != nil {
		return
	}
	_, _ = io.Copy(c, up)
}

// dial connects to host:port, refusing internal addresses unless the
// allowlist names that IP literally.
func (p *EgressProxy) dial(host string, port int) (net.Conn, error) {
	literal := p.allowedLiterally(host, port)
	d := net.Dialer{
		Timeout: p.dialTimeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(h)
			if ip == nil {
				return fmt.Errorf("refused address %s", h)
			}
			if internalIP(ip) && !literal {
				return fmt.Errorf("%s resolves to an internal address, which an isolated run never reaches", host)
			}
			return nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.dialTimeout)
	defer cancel()
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// internalPrefixes are special-purpose ranges the standard library does not
// classify as private but that still reach local or carrier networks.
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"; 0.x reaches the host on Linux
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT, VPN overlays
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, includes broadcast
	netip.MustParsePrefix("::/96"),          // IPv4-compatible IPv6 (deprecated)
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64: embeds an IPv4 address
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2002::/16"),      // 6to4: embeds an IPv4 address
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("fec0::/10"),      // deprecated site-local
}

func internalIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, pfx := range internalPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func pipe(client net.Conn, clientReader io.Reader, up net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, clientReader)
		if tc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		if tc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
