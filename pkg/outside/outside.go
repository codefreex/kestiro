// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package outside checks registered, verified assets from the outside:
// certificates, email authentication, uptime and a simple grade (MON-011,
// MON-015, CMP-026). It never contacts a host that is not registered and
// verified.
package outside

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/assets"
)

// Check is one observation about an asset.
type Check struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Detail  string `json:"detail"`
	Skipped bool   `json:"skipped,omitempty"`
}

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
	Timeout   time.Duration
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
	opts := []assets.Option{}
	if a.Env == assets.EnvProduction {
		// Outside checks are read-only (DNS, TLS, one GET). Ownership was
		// already proven when the asset was verified.
		opts = append(opts, assets.WithProductionConfirmed())
	}
	if _, err := reg.ScopeCheck(ctx, a.Host, opts...); err != nil {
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

	add(checkCert(ctx, a.Host, o, now), 25)
	add(checkUptime(ctx, a, o), 20)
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

func checkCert(ctx context.Context, host string, o Options, now time.Time) Check {
	dial := o.DialTLS
	if dial == nil {
		dial = defaultDialTLS(o.timeout())
	}
	st, err := dial(ctx, host)
	if err != nil {
		return Check{Name: "certificate", Detail: "could not read the TLS certificate: " + err.Error()}
	}
	if st == nil || len(st.PeerCertificates) == 0 {
		return Check{Name: "certificate", Detail: "the server sent no certificate"}
	}
	cert := st.PeerCertificates[0]
	left := cert.NotAfter.Sub(now)
	switch {
	case now.After(cert.NotAfter):
		return Check{Name: "certificate", Detail: "the certificate expired on " + cert.NotAfter.UTC().Format("2 Jan 2006")}
	case left < 14*24*time.Hour:
		return Check{Name: "certificate", Detail: fmt.Sprintf("the certificate expires in %d days", int(left.Hours()/24))}
	}
	return Check{Name: "certificate", OK: true, Detail: "the certificate is valid until " + cert.NotAfter.UTC().Format("2 Jan 2006")}
}

func checkUptime(ctx context.Context, a assets.Asset, o Options) Check {
	get := o.HTTPGet
	if get == nil {
		get = defaultHTTPGet(o.timeout())
	}
	scheme := a.Scheme
	if scheme == "" {
		scheme = "https"
	}
	url := scheme + "://" + a.Host
	if a.Port != 0 && a.Port != 80 && a.Port != 443 {
		url = fmt.Sprintf("%s://%s:%d", scheme, a.Host, a.Port)
	}
	code, err := get(ctx, url)
	if err != nil {
		return Check{Name: "uptime", Detail: "the site did not answer: " + err.Error()}
	}
	if code >= 500 {
		return Check{Name: "uptime", Detail: fmt.Sprintf("the site answered %d", code)}
	}
	return Check{Name: "uptime", OK: true, Detail: fmt.Sprintf("the site answered %d", code)}
}

func checkSPF(ctx context.Context, host string, o Options) Check {
	txt, err := lookupTXT(ctx, host, o)
	if err != nil {
		return Check{Name: "spf", Detail: "could not read SPF: " + err.Error()}
	}
	for _, r := range txt {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), "v=spf1") {
			return Check{Name: "spf", OK: true, Detail: "an SPF record is published"}
		}
	}
	return Check{Name: "spf", Detail: "no SPF record is published"}
}

func checkDMARC(ctx context.Context, host string, o Options) Check {
	txt, err := lookupTXT(ctx, "_dmarc."+host, o)
	if err != nil {
		return Check{Name: "dmarc", Detail: "could not read DMARC: " + err.Error()}
	}
	for _, r := range txt {
		low := strings.ToLower(strings.TrimSpace(r))
		if strings.HasPrefix(low, "v=dmarc1") {
			if strings.Contains(low, "p=none") {
				return Check{Name: "dmarc", Detail: "DMARC is published but the policy is none"}
			}
			return Check{Name: "dmarc", OK: true, Detail: "a DMARC policy is published"}
		}
	}
	return Check{Name: "dmarc", Detail: "no DMARC record is published"}
}

func lookupTXT(ctx context.Context, name string, o Options) ([]string, error) {
	if o.LookupTXT != nil {
		return o.LookupTXT(ctx, name)
	}
	r := net.DefaultResolver
	return r.LookupTXT(ctx, name)
}

func defaultDialTLS(timeout time.Duration) func(context.Context, string) (*tls.ConnectionState, error) {
	return func(ctx context.Context, host string) (*tls.ConnectionState, error) {
		d := net.Dialer{Timeout: timeout}
		conn, err := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(host, "443"), &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		st := conn.ConnectionState()
		return &st, nil
	}
}

func defaultHTTPGet(timeout time.Duration) func(context.Context, string) (int, error) {
	return func(ctx context.Context, url string) (int, error) {
		c := &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		}}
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
