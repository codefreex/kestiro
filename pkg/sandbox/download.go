// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the Java key store format is defined with SHA-1
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
)

// DownloadHost is one place packages may be fetched from.
type DownloadHost struct {
	// Host is "host", "host:port" or "*.domain[:port]".
	Host string
	// Private marks a registry the user added themselves. It may live on a
	// private network or on this computer. Link-local addresses, which include
	// cloud metadata services, stay blocked even then.
	Private bool
	// Git allows reading Git repositories (clone and fetch) from the host.
	Git bool
	// Paths limits the host to addresses starting with one of these (empty =
	// the whole host). It keeps shared hosts, such as cloud storage, down to
	// the part that belongs to the registry.
	Paths []string
	// Authorization is sent as the Authorization header. It is added outside
	// the container, over HTTPS only, so the credential never enters it.
	Authorization string
}

// DownloadOptions tune a DownloadProxy.
type DownloadOptions struct {
	// MaxBytes ends the step after this many downloaded bytes (default 8 GiB).
	MaxBytes int64
	// RootCAs verifies the registries' certificates (default: this computer's).
	RootCAs *x509.CertPool
	// lookup overrides name resolution in tests.
	lookup func(ctx context.Context, host string) ([]net.IP, error)
}

// DownloadProxy is the only way out while packages are fetched. It is
// stricter than EgressProxy: it opens the encrypted connection itself, with a
// certificate made for this one step, so it can see each request and
//
//   - lets only downloads through (GET and HEAD, and reading a Git
//     repository), so code in the container cannot send data out;
//   - always asks the registry for the host that was checked, so the
//     connection cannot be turned to another site on the same servers;
//   - removes credentials found inside the container and adds the user's own
//     registry credentials outside it;
//   - checks the address after the name was resolved, at the moment of
//     connecting, and never follows a redirect itself: the program in the
//     container has to ask again, and is checked again.
type DownloadProxy struct {
	base     *EgressProxy
	hosts    []downloadRule
	opts     DownloadOptions
	tr       *http.Transport
	caCert   *x509.Certificate
	caPEM    []byte
	caKey    *ecdsa.PrivateKey
	certMu   sync.Mutex
	certs    map[string]*tls.Certificate
	bytes    atomic.Int64
	limitHit atomic.Bool
	// quiet is how long an open connection may say nothing. Package managers
	// open many at once and can be busy with other work for minutes.
	quiet time.Duration

	seenMu sync.Mutex
	seen   map[string]bool
}

type downloadRule struct {
	egressRule
	DownloadHost
}

const defaultMaxDownload = 8 << 30

// NewDownloadProxy builds the proxy and its one-time certificate.
func NewDownloadProxy(hosts []DownloadHost, o DownloadOptions) (*DownloadProxy, error) {
	if len(hosts) == 0 {
		return nil, errors.New("the list of package registries is empty")
	}
	return newDownloadProxy(hosts, o)
}

// newDownloadProxy also takes an empty list: a proxy that reaches nothing.
func newDownloadProxy(hosts []DownloadHost, o DownloadOptions) (*DownloadProxy, error) {
	if o.MaxBytes <= 0 {
		o.MaxBytes = defaultMaxDownload
	}
	p := &DownloadProxy{opts: o, certs: map[string]*tls.Certificate{}, seen: map[string]bool{},
		quiet: 5 * time.Minute,
		base:  &EgressProxy{dialTimeout: 20 * time.Second, conns: map[net.Conn]struct{}{}}}
	for _, h := range hosts {
		r, err := parseEgressRule(h.Host)
		if err != nil {
			return nil, err
		}
		if net.ParseIP(r.host) != nil && !h.Private {
			return nil, fmt.Errorf("package registry %q must be a host name, not an address", h.Host)
		}
		if strings.ContainsAny(h.Authorization, "\r\n") {
			return nil, fmt.Errorf("the credential for %s has a line break in it", h.Host)
		}
		p.hosts = append(p.hosts, downloadRule{egressRule: r, DownloadHost: h})
	}
	if err := p.makeCA(); err != nil {
		return nil, fmt.Errorf("make a one-time certificate: %w", err)
	}
	p.tr = &http.Transport{
		DialContext:           p.dialContext,
		TLSClientConfig:       &tls.Config{RootCAs: o.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 90 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConnsPerHost:   32,
		DisableCompression:    true, // hand bytes on exactly as the registry sent them
	}
	return p, nil
}

func (p *DownloadProxy) rule(host string, port int) *downloadRule {
	for i := range p.hosts {
		if p.hosts[i].matches(host, port) {
			return &p.hosts[i]
		}
	}
	return nil
}

// Allowed reports whether host:port is on the list.
func (p *DownloadProxy) Allowed(host string, port int) bool { return p.rule(host, port) != nil }

func (p *DownloadProxy) record(verb, what string) {
	p.seenMu.Lock()
	if len(p.seen) < 1000 {
		p.seen[verb+" "+what] = true
	}
	p.seenMu.Unlock()
}

// Seen lists each decision once: "allow host:port" and "block host:port".
func (p *DownloadProxy) Seen() []string {
	p.seenMu.Lock()
	defer p.seenMu.Unlock()
	out := make([]string, 0, len(p.seen))
	for k := range p.seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Bytes is how much was downloaded so far.
func (p *DownloadProxy) Bytes() int64 { return p.bytes.Load() }

// LimitHit reports that the step was stopped for downloading too much.
func (p *DownloadProxy) LimitHit() bool { return p.limitHit.Load() }

// Serve accepts connections until Close.
func (p *DownloadProxy) Serve(ln net.Listener) error {
	return p.base.serve(ln, p.handle)
}

// Close refuses new connections and drops the open ones.
func (p *DownloadProxy) Close() error {
	err := p.base.Close()
	p.tr.CloseIdleConnections()
	return err
}

// neverIP are addresses no registry may use, not even one the user added:
// link-local (cloud metadata), multicast, unspecified and reserved ranges.
func neverIP(ip net.IP) bool {
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, m := range metadataIPs {
		if m.Equal(ip) {
			return true
		}
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 0 || v4[0] >= 240
	}
	// Forms that carry an IPv4 address inside an IPv6 one.
	for _, pfx := range []string{"64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96"} {
		_, n, _ := net.ParseCIDR(pfx)
		if n.Contains(ip) && !ip.IsLoopback() {
			return true
		}
	}
	return false
}

// NeverARegistry says that host (with or without a port) can never be a
// package registry: a cloud metadata service, or an address no registry may
// use. The download proxy refuses these even when a user added them.
func NeverARegistry(host string) bool {
	h := strings.ToLower(host)
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	switch h {
	case "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && neverIP(ip)
}

// metadataIPs are cloud metadata services outside the link-local range.
var metadataIPs = []net.IP{
	net.ParseIP("fd00:ec2::254"),   // AWS over IPv6
	net.ParseIP("100.100.100.200"), // Alibaba Cloud
	net.ParseIP("192.0.0.192"),     // Oracle Cloud
	net.ParseIP("168.63.129.16"),   // Azure platform
}

func (p *DownloadProxy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := splitTarget(address, 0)
	if err != nil {
		return nil, err
	}
	r := p.rule(host, port)
	if r == nil {
		return nil, fmt.Errorf("%s is not on the list", address)
	}
	check := func(ip net.IP) error {
		if neverIP(ip) || (!r.Private && internalIP(ip)) {
			return fmt.Errorf("%s leads to an internal address, which is never reached", host)
		}
		return nil
	}
	d := net.Dialer{Timeout: p.base.dialTimeout, Control: func(_, a string, _ syscall.RawConn) error {
		h, _, err := net.SplitHostPort(a)
		if err != nil {
			return err
		}
		if i := strings.IndexByte(h, '%'); i >= 0 {
			h = h[:i]
		}
		ip := net.ParseIP(h)
		if ip == nil {
			return fmt.Errorf("refused address %s", h)
		}
		return check(ip)
	}}
	if p.opts.lookup == nil {
		return d.DialContext(ctx, network, address)
	}
	ips, err := p.opts.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	err = fmt.Errorf("%s has no address", host)
	for _, ip := range ips {
		var c net.Conn
		if c, err = d.DialContext(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(port))); err == nil {
			return c, nil
		}
	}
	return nil, err
}

func (p *DownloadProxy) handle(c net.Conn) {
	defer p.base.untrack(c)
	lim := &headLimiter{r: c, n: maxRequestHead}
	br := bufio.NewReader(lim)
	for {
		lim.n, lim.lifted = maxRequestHead, false
		_ = c.SetReadDeadline(time.Now().Add(p.quiet))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		lim.lifted = true
		_ = c.SetReadDeadline(time.Time{})
		if req.Method == http.MethodConnect {
			p.handleConnect(c, br, req)
			return
		}
		if req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" {
			writeStatus(c, http.StatusBadRequest, "Kestiro: only package downloads are possible here")
			return
		}
		host, port, err := splitTarget(req.URL.Host, 80)
		if err != nil {
			writeStatus(c, http.StatusBadRequest, "Kestiro: bad destination")
			return
		}
		if !p.serveOne(c, req, "http", host, port) {
			return
		}
	}
}

func (p *DownloadProxy) refuse(c net.Conn, host string, port int) {
	hp := net.JoinHostPort(host, strconv.Itoa(port))
	p.record("block", hp)
	writeStatus(c, http.StatusForbidden, "Kestiro: "+hp+" is not one of this project's package registries, so it was not contacted")
}

func (p *DownloadProxy) handleConnect(c net.Conn, br *bufio.Reader, req *http.Request) {
	host, port, err := splitTarget(req.Host, 0)
	if err != nil {
		writeStatus(c, http.StatusBadRequest, "Kestiro: bad destination")
		return
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if p.rule(host, port) == nil {
		p.refuse(c, host, port)
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	hp := net.JoinHostPort(host, strconv.Itoa(port))
	tc := tls.Server(&bufferedConn{Conn: c, r: br}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName != "" && !strings.EqualFold(strings.TrimSuffix(h.ServerName, "."), host) {
				p.record("block", h.ServerName+" (asked for through "+hp+")")
				return nil, errors.New("the encrypted connection asks for a different host")
			}
			return p.leaf(host)
		},
	})
	_ = c.SetDeadline(time.Now().Add(p.quiet))
	if err := tc.Handshake(); err != nil {
		// A tool that gives up a spare connection, or never uses it, is not a
		// blocked request.
		var slow net.Error
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, net.ErrClosed) && !(errors.As(err, &slow) && slow.Timeout()) {
			p.record("block", hp+" (not a normal HTTPS connection)")
		}
		return
	}
	_ = c.SetDeadline(time.Time{})
	lim := &headLimiter{r: tc}
	tbr := bufio.NewReader(lim)
	for {
		lim.n, lim.lifted = maxRequestHead, false
		_ = c.SetReadDeadline(time.Now().Add(p.quiet))
		r, err := http.ReadRequest(tbr)
		if err != nil {
			return
		}
		lim.lifted = true
		_ = c.SetReadDeadline(time.Time{})
		if !p.serveOne(tc, r, "https", host, port) {
			return
		}
	}
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// droppedHeaders never leave the container: credentials, and headers that
// belong to one connection only.
var droppedHeaders = []string{"Authorization", "Cookie", "Proxy-Authorization", "Proxy-Connection", "X-Nuget-Apikey",
	"Npm-Otp", "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Expect", "Forwarded", "X-Forwarded-Host", "X-Forwarded-For"}

const maxDownloadURL = 8 << 10

// serveOne answers one request and reports whether the connection stays open.
func (p *DownloadProxy) serveOne(c net.Conn, req *http.Request, scheme, host string, port int) bool {
	hp := net.JoinHostPort(host, strconv.Itoa(port))
	r := p.rule(host, port)
	if r == nil {
		p.refuse(c, host, port)
		return false
	}
	gitRead := r.Git && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/git-upload-pack")
	switch {
	case gitRead:
	case req.Method == http.MethodGet || req.Method == http.MethodHead:
		if req.ContentLength != 0 {
			p.record("block", hp+" (sending data)")
			writeStatus(c, http.StatusForbidden, "Kestiro: only downloads are allowed while packages are fetched")
			return false
		}
	default:
		p.record("block", hp+" (sending data)")
		writeStatus(c, http.StatusMethodNotAllowed, "Kestiro: only downloads are allowed while packages are fetched")
		return false
	}
	if len(req.URL.RequestURI()) > maxDownloadURL || req.URL.Query().Get("service") == "git-receive-pack" {
		p.record("block", hp+" (unusual request)")
		writeStatus(c, http.StatusForbidden, "Kestiro: this request is not a package download")
		return false
	}
	if !pathAllowed(r.Paths, req.URL) {
		p.record("block", hp+" (an address that is not part of the registry)")
		writeStatus(c, http.StatusForbidden, "Kestiro: this address on "+hp+" is not part of a package registry")
		return false
	}
	out := req.Clone(context.Background())
	out.RequestURI = ""
	out.URL.Scheme = scheme
	out.URL.User = nil
	out.URL.Host = hp
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		out.URL.Host = host
		if strings.Contains(host, ":") {
			out.URL.Host = "[" + host + "]"
		}
	}
	// The registry is asked for the host that was checked, whatever the Host
	// header inside the container says.
	out.Host = out.URL.Host
	for _, h := range droppedHeaders {
		out.Header.Del(h)
	}
	if r.Authorization != "" && scheme == "https" {
		out.Header.Set("Authorization", r.Authorization)
	}
	out.Close = false
	if gitRead {
		out.Body = io.NopCloser(io.LimitReader(req.Body, 32<<20))
	} else {
		out.Body = nil
	}
	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		p.record("block", hp+" ("+shortReason(err)+")")
		writeStatus(c, http.StatusBadGateway, "Kestiro: "+hp+": "+shortReason(err))
		return false
	}
	defer resp.Body.Close()
	p.record("allow", hp)
	resp.Header.Del("Set-Cookie")
	resp.Header.Del("Alt-Svc")
	resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
	resp.Request = req
	resp.Body = &countedBody{ReadCloser: resp.Body, p: p}
	if req.Close {
		resp.Close = true
	}
	if err := resp.Write(c); err != nil {
		return false
	}
	return !resp.Close && !req.Close
}

// pathAllowed checks the path as sent and as decoded, so an encoded slash or
// a ".." cannot step out of an allowed folder.
func pathAllowed(prefixes []string, u *url.URL) bool {
	if len(prefixes) == 0 {
		return true
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "\\") {
		return false
	}
	for _, pre := range prefixes {
		if strings.HasPrefix(u.EscapedPath(), pre) && strings.HasPrefix(u.Path, pre) {
			return true
		}
	}
	return false
}

// shortReason keeps the useful end of a network error.
func shortReason(err error) string {
	s := err.Error()
	if strings.Contains(s, "internal address") {
		return "leads to an internal address, which is never reached"
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return "the name could not be found"
	}
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

type countedBody struct {
	io.ReadCloser
	p *DownloadProxy
}

func (b *countedBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf)
	if b.p.bytes.Add(int64(n)) > b.p.opts.MaxBytes {
		b.p.limitHit.Store(true)
		return 0, errors.New("the download limit was reached")
	}
	return n, err
}

// ---------------------------------------------------------------------------
// One-time certificate

// CertPEM is the certificate programs in the container must trust during the
// download step. Its private key never leaves this process.
func (p *DownloadProxy) CertPEM() []byte { return p.caPEM }

func (p *DownloadProxy) makeCA() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Kestiro package download (one use)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(26 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	if p.caCert, err = x509.ParseCertificate(der); err != nil {
		return err
	}
	p.caKey = key
	p.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return nil
}

func (p *DownloadProxy) leaf(host string) (*tls.Certificate, error) {
	p.certMu.Lock()
	defer p.certMu.Unlock()
	if c := p.certs[host]; c != nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host},
		NotBefore: p.caCert.NotBefore, NotAfter: p.caCert.NotAfter, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: key}
	p.certs[host] = c
	return c, nil
}

// javaStorePassword protects nothing: the store holds one public certificate.
// Java insists on a value.
const javaStorePassword = "changeit"

// JavaTrustStore is the same certificate in the key store format Java reads.
func (p *DownloadProxy) JavaTrustStore() []byte {
	var b []byte
	str := func(s string) {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
		b = append(b, s...)
	}
	b = binary.BigEndian.AppendUint32(b, 0xFEEDFEED)
	b = binary.BigEndian.AppendUint32(b, 2) // version
	b = binary.BigEndian.AppendUint32(b, 1) // entries
	b = binary.BigEndian.AppendUint32(b, 2) // trusted certificate
	str("kestiro")
	b = binary.BigEndian.AppendUint64(b, uint64(p.caCert.NotBefore.UnixMilli()))
	str("X.509")
	b = binary.BigEndian.AppendUint32(b, uint32(len(p.caCert.Raw)))
	b = append(b, p.caCert.Raw...)
	h := sha1.New() //nolint:gosec // see the import
	for _, u := range utf16.Encode([]rune(javaStorePassword)) {
		h.Write([]byte{byte(u >> 8), byte(u)})
	}
	h.Write([]byte("Mighty Aphrodite")) // part of the format
	h.Write(b)
	return h.Sum(b)
}
