// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package outside checks registered, verified assets from the outside:
// certificates, email authentication, uptime and a simple grade (MON-011,
// MON-015, CMP-026). It never contacts a host that is not registered and
// verified.
package outside

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
)

// Check is one observation about an asset.
type Check struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail"`
	Skipped bool   `json:"skipped,omitempty"`
	// state names what was seen, so two results can be compared. It is empty
	// when the check could not tell.
	state string
}

// What a check saw.
const (
	stateOK        = "ok"
	stateExpiring  = "expiring"
	stateExpired   = "expired"
	stateUntrusted = "untrusted"
	stateMissing   = "missing"
	stateWeak      = "weak"
)

// Result is the outside view of one asset.
type Result struct {
	AssetID string    `json:"asset_id"`
	Host    string    `json:"host"`
	Grade   string    `json:"grade"`
	Score   int       `json:"score"`
	Reasons []string  `json:"reasons"`
	Checks  []Check   `json:"checks"`
	At      time.Time `json:"at"`
}

// Options control how checks run. Tests replace the network functions.
type Options struct {
	Now       func() time.Time
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	DialTLS   func(ctx context.Context, host string) (*tls.ConnectionState, error)
	HTTPGet   func(ctx context.Context, url string) (int, error)
	// Online reports whether this computer has a connection of its own.
	Online  func(ctx context.Context) bool
	Timeout time.Duration
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}

func (o Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 8 * time.Second
}

// Grade turns a score into a letter. The reasons are the checks that failed.
func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}

// Inspect checks one asset. Unverified assets are refused: nothing is sent.
func Inspect(ctx context.Context, reg *assets.Registry, a assets.Asset, o Options) (Result, error) {
	now := o.now()
	res := Result{AssetID: a.ID, Host: a.Host, At: now, Checks: []Check{}, Reasons: []string{}}
	if a.Host == "" {
		res.Grade, res.Score = "F", 0
		res.Reasons = []string{"this asset has no host name to check"}
		return res, nil
	}
	d, err := scope(ctx, reg, a)
	if err != nil {
		return res, err
	}
	score := 100
	add := func(c Check, penalty int) {
		res.Checks = append(res.Checks, c)
		if !c.OK && !c.Skipped {
			score -= penalty
			res.Reasons = append(res.Reasons, c.Detail)
		}
	}

	add(checkCert(ctx, d, a, o, now), 25)
	add(checkUptime(ctx, d, a, o), 20)
	if a.Kind == assets.KindDomain || a.Kind == assets.KindHost || a.Kind == assets.KindURL {
		add(checkSPF(ctx, a.Host, o), 15)
		add(checkDMARC(ctx, a.Host, o), 15)
	}
	if score < 0 {
		score = 0
	}
	res.Score = score
	res.Grade = Grade(score)
	if len(res.Reasons) == 0 {
		res.Reasons = []string{"every check that ran passed"}
	}
	return res, nil
}

// scope is the one gate before anything is sent to an asset. It asks for the
// address as it was registered, with its port and path.
func scope(ctx context.Context, reg *assets.Registry, a assets.Asset, opts ...assets.Option) (*assets.Decision, error) {
	if a.Env == assets.EnvProduction {
		// Outside checks are read-only (DNS, TLS, one GET). Ownership was
		// already proven when the asset was verified.
		opts = append(opts, assets.WithProductionConfirmed())
	}
	target := a.Host
	if u := address(a); u != nil {
		target = u.String()
	}
	return reg.ScopeCheck(ctx, target, opts...)
}

// address is the web address of an asset, or nil for one that is not on the
// web (a database, for example).
func address(a assets.Asset) *url.URL {
	u := &url.URL{Scheme: a.Scheme, Host: a.Host, Path: a.Path}
	if p, err := url.PathUnescape(a.Path); err == nil {
		u.Path, u.RawPath = p, a.Path
	}
	switch {
	case a.Scheme == "" && a.Port == 80:
		u.Scheme = "http"
	case a.Scheme == "":
		u.Scheme = "https"
	case a.Scheme != "http" && a.Scheme != "https":
		return nil
	}
	if strings.Contains(a.Host, ":") {
		u.Host = "[" + a.Host + "]"
	}
	if a.Port != 0 && (u.Scheme != "http" || a.Port != 80) && (u.Scheme != "https" || a.Port != 443) {
		u.Host = net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
	}
	return u
}

func checkCert(ctx context.Context, d *assets.Decision, a assets.Asset, o Options, now time.Time) Check {
	u := address(a)
	switch {
	case u == nil:
		return Check{Name: "certificate", Skipped: true, Detail: "this is not a web address"}
	case u.Scheme == "http" && a.Env == assets.EnvLab:
		return Check{Name: "certificate", Skipped: true, Detail: "this lab does not use https"}
	case u.Scheme == "http" && d.AllowedPort() != 0 && d.AllowedPort() != 443:
		return Check{Name: "certificate", Detail: "the registered address does not use https"}
	}
	dial := o.DialTLS
	if dial == nil {
		dial = defaultDialTLS(d, u, o.timeout())
	}
	st, err := dial(ctx, a.Host)
	if err != nil {
		return refusedCert(err, now)
	}
	if st == nil || len(st.PeerCertificates) == 0 {
		return Check{Name: "certificate", Detail: "the server sent no certificate"}
	}
	cert := st.PeerCertificates[0]
	left := cert.NotAfter.Sub(now)
	switch {
	case now.After(cert.NotAfter):
		return expiredCert(cert)
	case left < 14*24*time.Hour:
		return Check{Name: "certificate", Detail: fmt.Sprintf("the certificate expires in %d days", int(left.Hours()/24)), state: stateExpiring}
	}
	return Check{Name: "certificate", OK: true, Detail: "the certificate is valid until " + cert.NotAfter.UTC().Format("2 Jan 2006"), state: stateOK}
}

func expiredCert(c *x509.Certificate) Check {
	return Check{Name: "certificate", Detail: "the certificate expired on " + c.NotAfter.UTC().Format("2 Jan 2006"), state: stateExpired}
}

// refusedCert tells a certificate that browsers refuse from a server that
// could not be reached. Only the first says something about the certificate.
func refusedCert(err error, now time.Time) Check {
	var invalid x509.CertificateInvalidError
	var name x509.HostnameError
	var unknown x509.UnknownAuthorityError
	c := Check{Name: "certificate", state: stateUntrusted}
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired && invalid.Cert != nil && now.After(invalid.Cert.NotAfter):
		return expiredCert(invalid.Cert)
	case errors.As(err, &name):
		c.Detail = "the certificate is for another name"
	case errors.As(err, &unknown):
		c.Detail = "the certificate is not signed by an authority that browsers trust"
	case certRefused(err):
		c.Detail = "browsers do not accept the certificate: " + err.Error()
	default:
		c.Detail, c.state = "could not read the TLS certificate: "+err.Error(), ""
	}
	return c
}

func certRefused(err error) bool {
	var v *tls.CertificateVerificationError
	return errors.As(err, &v)
}

// answer is what one request to a site gave.
type answer struct {
	code int
	err  error
	// reached says that something at the address answered, if only to refuse.
	reached bool
}

func ask(ctx context.Context, d *assets.Decision, u *url.URL, o Options) answer {
	get := o.HTTPGet
	if get == nil {
		get = defaultHTTPGet(d, o.timeout())
	}
	code, err := get(ctx, u.String())
	return answer{code: code, err: err, reached: err == nil || certRefused(err) || refused(err)}
}

// refused reports that the address answered that nothing listens there.
func refused(err error) bool {
	const windowsRefused = syscall.Errno(10061)
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, windowsRefused)
}

// why is the reason of a failed request in plain words.
func (r answer) why() string {
	var ne net.Error
	switch {
	case r.err == nil:
		return fmt.Sprintf("the site answered %d", r.code)
	case refused(r.err):
		return "the site did not answer: the connection was refused"
	case errors.Is(r.err, context.DeadlineExceeded), errors.As(r.err, &ne) && ne.Timeout():
		return "the site did not answer in time"
	}
	err := r.err
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the address is said elsewhere
	}
	return "the site did not answer: " + err.Error()
}

func checkUptime(ctx context.Context, d *assets.Decision, a assets.Asset, o Options) Check {
	u := address(a)
	if u == nil {
		return Check{Name: "uptime", Skipped: true, Detail: "this is not a web address"}
	}
	r := ask(ctx, d, u, o)
	return Check{Name: "uptime", OK: r.err == nil && r.code < 500, Detail: r.why()}
}

func checkSPF(ctx context.Context, host string, o Options) Check {
	txt, err := lookupTXT(ctx, host, o)
	if err != nil && !noRecord(err) {
		return Check{Name: "spf", Detail: "could not read SPF: " + err.Error()}
	}
	for _, r := range txt {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), "v=spf1") {
			return Check{Name: "spf", OK: true, Detail: "an SPF record is published", state: stateOK}
		}
	}
	return Check{Name: "spf", Detail: "no SPF record is published", state: stateMissing}
}

func checkDMARC(ctx context.Context, host string, o Options) Check {
	txt, err := lookupTXT(ctx, "_dmarc."+host, o)
	if err != nil && !noRecord(err) {
		return Check{Name: "dmarc", Detail: "could not read DMARC: " + err.Error()}
	}
	for _, r := range txt {
		low := strings.ToLower(strings.TrimSpace(r))
		if strings.HasPrefix(low, "v=dmarc1") {
			if strings.Contains(low, "p=none") {
				return Check{Name: "dmarc", Detail: "DMARC is published but the policy is none", state: stateWeak}
			}
			return Check{Name: "dmarc", OK: true, Detail: "a DMARC policy is published", state: stateOK}
		}
	}
	return Check{Name: "dmarc", Detail: "no DMARC record is published", state: stateMissing}
}

// noRecord reports that the lookup worked and there is no such record.
func noRecord(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

func lookupTXT(ctx context.Context, name string, o Options) ([]string, error) {
	if o.LookupTXT != nil {
		return o.LookupTXT(ctx, name)
	}
	r := net.DefaultResolver
	return r.LookupTXT(ctx, name)
}

// dialScoped connects to the addresses the scope check allowed and to nothing
// else. A host with several addresses is reached when one of them answers.
func dialScoped(d *assets.Decision) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if len(d.IPs) < 2 {
			return d.DialContext(ctx, network, addr)
		}
		var errs []error
		for _, ip := range d.IPs {
			one := *d
			one.PinnedIP = ip
			tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			c, err := one.DialContext(tctx, network, addr)
			cancel()
			if err == nil {
				return c, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		return nil, errors.Join(errs...)
	}
}

func defaultDialTLS(d *assets.Decision, u *url.URL, timeout time.Duration) func(context.Context, string) (*tls.ConnectionState, error) {
	return func(ctx context.Context, host string) (*tls.ConnectionState, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		port := u.Port()
		if port == "" || u.Scheme == "http" {
			port = "443"
		}
		raw, err := dialScoped(d)(ctx, "tcp", net.JoinHostPort(host, port))
		if err != nil {
			return nil, err
		}
		defer raw.Close()
		conn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := conn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		st := conn.ConnectionState()
		return &st, nil
	}
}

func defaultHTTPGet(d *assets.Decision, timeout time.Duration) func(context.Context, string) (int, error) {
	return func(ctx context.Context, url string) (int, error) {
		c := &http.Client{
			Timeout:   timeout,
			Transport: &http.Transport{DialContext: dialScoped(d), DisableKeepAlives: true},
			// A redirect is an answer. Where it leads may be a host that
			// nobody registered, so it is not followed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return 0, err
		}
		res, err := c.Do(req)
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		return res.StatusCode, nil
	}
}
