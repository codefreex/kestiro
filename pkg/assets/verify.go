// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package assets

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Fetcher downloads a proof file, connecting only to the given address.
type Fetcher interface {
	Fetch(ctx context.Context, u *url.URL, ip net.IP) ([]byte, error)
}

// Verifier proves ownership of kinds that DNS and website files cannot
// cover (cloud accounts, stores, databases owned through a connected app).
// Engines register one with RegisterVerifier.
type Verifier interface {
	Verify(ctx context.Context, a Asset) (ProofMethod, error)
}

// HostVerifier is a cloud account Verifier that also knows the servers inside
// the accounts. It proves a host without a DNS record or a file.
type HostVerifier interface {
	VerifyHost(ctx context.Context, a Asset, ips []net.IP) error
}

var (
	verifierMu sync.RWMutex
	verifiers  = map[Kind]Verifier{}
)

// RegisterVerifier installs an ownership verifier for a kind. Call from init().
func RegisterVerifier(k Kind, v Verifier) {
	verifierMu.Lock()
	defer verifierMu.Unlock()
	verifiers[k] = v
}

func verifierFor(k Kind) Verifier {
	verifierMu.RLock()
	defer verifierMu.RUnlock()
	return verifiers[k]
}

// Method selects which proof to try.
type Method string

const (
	MethodAuto  Method = "auto"
	MethodDNS   Method = "dns"
	MethodFile  Method = "file"
	MethodCloud Method = "cloud"
)

// ParseMethod accepts auto, dns, file or cloud.
func ParseMethod(s string) (Method, error) {
	switch m := Method(strings.ToLower(strings.TrimSpace(s))); m {
	case "", MethodAuto:
		return MethodAuto, nil
	case MethodDNS, "txt", "dns_txt":
		return MethodDNS, nil
	case MethodFile, "https", "https_file", "http":
		return MethodFile, nil
	case MethodCloud, "cloud_role", "role":
		return MethodCloud, nil
	}
	return "", fmt.Errorf("unknown proof method %q (use auto, dns, file or cloud)", s)
}

// sharedHostingApexes are provider domains whose root is not controlled by any
// one customer; a website-file proof on them proves nothing (SEC-002).
var sharedHostingApexes = map[string]bool{
	"github.io": true, "gitlab.io": true, "netlify.app": true, "vercel.app": true,
	"pages.dev": true, "workers.dev": true, "herokuapp.com": true, "azurewebsites.net": true,
	"web.app": true, "firebaseapp.com": true, "blogspot.com": true, "wordpress.com": true,
	"s3.amazonaws.com": true, "cloudfront.net": true, "onrender.com": true, "fly.dev": true,
	"glitch.me": true, "repl.co": true, "appspot.com": true, "storage.googleapis.com": true,
	"blob.core.windows.net": true, "ngrok.io": true, "ngrok-free.app": true, "trycloudflare.com": true,
}

// isSharedHostingRoot reports whether host is a shared-hosting provider root,
// or a path-style storage endpoint where anyone can upload files.
func isSharedHostingRoot(host string) bool {
	if sharedHostingApexes[host] {
		return true
	}
	if strings.HasPrefix(host, "s3.") && strings.HasSuffix(host, ".amazonaws.com") {
		return true
	}
	if strings.HasPrefix(host, "s3-") && strings.HasSuffix(host, ".amazonaws.com") {
		return true
	}
	return false
}

// VerifyResult explains what verification tried.
type VerifyResult struct {
	Asset    Asset    `json:"asset"`
	Verified bool     `json:"verified"`
	Method   string   `json:"method,omitempty"`
	Tried    []string `json:"tried"`
	Problems []string `json:"problems,omitempty"`
	// Revoked is true when a previously valid proof is gone (tests now blocked).
	Revoked bool `json:"revoked,omitempty"`
}

// Verify checks the ownership proof of an asset now. On success the proof is
// valid for 30 days. On failure any earlier proof is withdrawn, because a
// removed proof must block tests (ENT-011).
func (r *Registry) Verify(ctx context.Context, ref string, m Method) (VerifyResult, error) {
	a, err := r.Get(ctx, ref)
	if err != nil {
		return VerifyResult{}, err
	}
	return r.verifyAsset(ctx, a, m)
}

func (r *Registry) verifyAsset(ctx context.Context, a Asset, m Method) (VerifyResult, error) {
	res := VerifyResult{Asset: a}
	if a.Env == EnvLab && r.CloudWorker {
		return res, core.Refused("Local labs can only be verified from your own machine, not from Kestiro Cloud.")
	}
	if a.Env == EnvLab && (a.MachineID == "" || a.MachineID != r.MachineID) {
		return res, core.Refused("%s is a local lab registered on another machine. Register it again on this machine.", a.Value)
	}
	method, perr := r.prove(ctx, a, m, &res)
	now := r.now()
	a.LastCheckedAt = now
	if perr == nil {
		a.ProofMethod = method
		a.VerifiedAt = now
		a.LastError = ""
		res.Verified = true
		res.Method = method.Label()
		r.event(ctx, a.ID, "verified", a.Value, string(method))
	} else {
		if a.ProofMethod != ProofNone || !a.VerifiedAt.IsZero() {
			res.Revoked = true
		}
		a.ProofMethod = ProofNone
		a.VerifiedAt = time.Time{}
		a.LastError = perr.Error()
		r.event(ctx, a.ID, "verify_failed", a.Value, perr.Error())
	}
	if err := r.saveProof(ctx, a); err != nil {
		return res, err
	}
	res.Asset = a
	if perr != nil {
		return res, &core.ExitError{Code: core.ExitRefused, Err: perr}
	}
	return res, nil
}

// prove runs the selected proof methods and returns the one that worked.
func (r *Registry) prove(ctx context.Context, a Asset, m Method, res *VerifyResult) (ProofMethod, error) {
	if v := verifierFor(a.Kind); v != nil && (a.Kind == KindCloudAccount || !a.HasNetworkLocation()) {
		res.Tried = append(res.Tried, "connected app")
		pm, err := v.Verify(ctx, a)
		if err != nil {
			res.Problems = append(res.Problems, err.Error())
			return ProofNone, fmt.Errorf("could not prove ownership of %s: %v", a.Value, err)
		}
		return pm, nil
	}
	if a.Kind == KindCloudAccount {
		return ProofNone, fmt.Errorf("cloud accounts are proven with a read-only role that you create; connect the account with kestiro accounts connect, then verify again")
	}
	if !a.HasNetworkLocation() {
		return ProofNone, fmt.Errorf("%s has no host name or address to prove", a.Value)
	}
	tryDNS := m == MethodAuto || m == MethodDNS
	tryFile := m == MethodAuto || m == MethodFile
	if a.Kind == KindDomain && m == MethodAuto {
		// A domain covers its sub-domains, which only a DNS record proves.
		tryFile = false
	}
	if a.Kind == KindDomain && m == MethodFile {
		res.Problems = append(res.Problems, "a website file proves one host only; it will not cover sub-domains")
	}
	var problems []string
	if tryDNS {
		if net.ParseIP(a.Host) != nil {
			if m == MethodDNS {
				problems = append(problems, "an IP address has no DNS record to check; use the website file")
			}
		} else {
			res.Tried = append(res.Tried, "DNS record")
			ok, err := r.checkDNS(ctx, a)
			if ok {
				res.Problems = append(res.Problems, problems...)
				return ProofDNS, nil
			}
			problems = append(problems, err.Error())
		}
	}
	if tryFile {
		res.Tried = append(res.Tried, "website file")
		ok, err := r.checkFile(ctx, a)
		if ok {
			return ProofFile, nil
		}
		problems = append(problems, err.Error())
	}
	// A server in a cloud account that is already proven needs no record of
	// its own. A domain covers names that are not in the account, so it does.
	if m == MethodCloud || m == MethodAuto && a.Env != EnvLab && a.Kind != KindDomain {
		hv, _ := verifierFor(KindCloudAccount).(HostVerifier)
		switch {
		case a.Kind == KindDomain:
			problems = append(problems, "a domain with its sub-domains needs a DNS record; register the server itself to prove it through your cloud account")
		case hv != nil:
			res.Tried = append(res.Tried, "cloud account")
			ips, err := r.resolveForAsset(ctx, a)
			if err == nil {
				err = hv.VerifyHost(ctx, a, ips)
			}
			if err == nil {
				return ProofCloudRole, nil
			}
			problems = append(problems, err.Error())
		case m == MethodCloud:
			problems = append(problems, "no cloud account is connected; connect one with kestiro accounts connect")
		}
	}
	res.Problems = append(res.Problems, problems...)
	if len(problems) == 0 {
		return ProofNone, errors.New("no proof method applies to this asset")
	}
	return ProofNone, fmt.Errorf("ownership of %s is not proven: %s", a.Value, strings.Join(problems, "; "))
}

// checkDNS looks for TXT "kestiro-verify=<token>" on the host, or on
// _kestiro-verify.<host> for names that cannot carry TXT records (CNAMEs).
func (r *Registry) checkDNS(ctx context.Context, a Asset) (bool, error) {
	want := a.ProofRecord()
	names := []string{a.Host, "_kestiro-verify." + a.Host}
	sawRecords := false
	for _, n := range names {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		recs, err := r.Resolver.LookupTXT(cctx, n)
		cancel()
		if err != nil {
			continue // not found or unreachable: try the next name
		}
		for _, rec := range recs {
			v := strings.TrimSpace(strings.Trim(rec, `"`))
			if strings.HasPrefix(strings.ToLower(v), TXTPrefix) {
				sawRecords = true
				if strings.EqualFold(v, want) {
					return true, nil
				}
			}
		}
	}
	if sawRecords {
		return false, fmt.Errorf("the DNS record on %s has a different token (expected %s)", a.Host, want)
	}
	return false, fmt.Errorf("no DNS record %s found on %s", want, a.Host)
}

// FileProofURLs lists where the website-file proof may live for an asset.
func FileProofURLs(a Asset) []*url.URL { return fileURLs(a) }

// fileURLs lists where the proof file may live for this asset.
func fileURLs(a Asset) []*url.URL {
	host := a.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	withPort := func(scheme string) string {
		if a.Port != 0 && (a.Scheme == "" || a.Scheme == scheme || a.Kind == KindHost) {
			return host + ":" + strconv.Itoa(a.Port)
		}
		return host
	}
	var schemes []string
	switch a.Scheme {
	case "http", "ws":
		if a.Env == EnvLab {
			schemes = []string{"http"}
		} else {
			// Plain http can be intercepted; outside a lab the proof must come over https.
			schemes = []string{"https"}
		}
	default:
		schemes = []string{"https"}
		if a.Env == EnvLab {
			schemes = append(schemes, "http")
		}
	}
	out := make([]*url.URL, 0, len(schemes))
	for _, s := range schemes {
		out = append(out, &url.URL{Scheme: s, Host: withPort(s), Path: VerifyFilePath})
	}
	return out
}

func (r *Registry) checkFile(ctx context.Context, a Asset) (bool, error) {
	if isSharedHostingRoot(a.Host) {
		return false, fmt.Errorf("%s is a shared hosting address that many customers use; prove ownership of your own domain instead", a.Host)
	}
	ips, err := r.resolveForAsset(ctx, a)
	if err != nil {
		return false, err
	}
	want := a.ProofRecord()
	var problems []string
	for _, u := range fileURLs(a) {
		body, err := r.Fetcher.Fetch(ctx, u, ips[0])
		if err != nil {
			problems = append(problems, fmt.Sprintf("could not read %s: %v", u, err))
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.EqualFold(line, want) || strings.EqualFold(line, a.Token) {
				return true, nil
			}
		}
		problems = append(problems, fmt.Sprintf("%s does not contain %s", u, want))
	}
	return false, errors.New(strings.Join(problems, "; "))
}

// resolveForAsset resolves the asset's host once and applies the same
// address rules as the scope check, so verification itself cannot be used to
// reach metadata or internal services.
func (r *Registry) resolveForAsset(ctx context.Context, a Asset) ([]net.IP, error) {
	ips, err := r.resolve(ctx, a.Host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		c := ClassifyIP(ip)
		if c.Never() {
			return nil, fmt.Errorf("%s points to %s (%s); Kestiro never connects there", a.Host, ip, c.Label())
		}
		if c.LabOnly() && !r.labAllowed(a) {
			return nil, fmt.Errorf("%s points to %s (%s); only a local lab registered on this machine may use such addresses", a.Host, ip, c.Label())
		}
	}
	return ips, nil
}

func (r *Registry) labAllowed(a Asset) bool {
	return a.Env == EnvLab && !r.CloudWorker && r.MachineID != "" && a.MachineID == r.MachineID
}

// resolve returns the addresses for a host exactly once (IP literals as-is).
func (r *Registry) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if IsMetadataHost(host) {
		return nil, fmt.Errorf("%s is a cloud metadata service; Kestiro never connects there", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := r.Resolver.LookupIPAddr(cctx, host)
	if err != nil {
		return nil, fmt.Errorf("could not look up %s: %v", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no addresses", host)
	}
	out := make([]net.IP, 0, len(addrs))
	for _, ad := range addrs {
		if ad.Zone != "" {
			return nil, fmt.Errorf("%s resolves to a zoned address, which is not supported", host)
		}
		out = append(out, ad.IP)
	}
	return out, nil
}

// PinnedFetcher downloads a proof file over a connection to one fixed
// address. It does not follow redirects, ignores proxy settings and reads at
// most 4 KiB.
type PinnedFetcher struct {
	Timeout time.Duration
	// Transport is optional; its DialContext is replaced to pin the address.
	Transport *http.Transport
}

// MaxProofBytes is the largest proof file read.
const MaxProofBytes = 4 << 10

// Fetch implements Fetcher.
func (f *PinnedFetcher) Fetch(ctx context.Context, u *url.URL, ip net.IP) ([]byte, error) {
	client := pinnedClient(ip, u.Hostname(), f.Transport, f.Timeout)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Kestiro-Verify/"+core.Version+" (+https://kestiro.io/verify)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New(cleanNetErr(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("the server redirected (status %d); serve the file directly", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered with status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxProofBytes))
}

func cleanNetErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}

// pinnedClient returns an http.Client whose every connection goes to ip,
// whatever the request's host name says. TLS still checks the certificate
// against the host name.
func pinnedClient(ip net.IP, host string, base *http.Transport, timeout time.Duration) *http.Client {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
		}
	}
	tr.Proxy = nil // a proxy would re-resolve the name and defeat pinning
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(strings.TrimSuffix(h, "."), host) && net.ParseIP(h) == nil {
			return nil, fmt.Errorf("connection to %s refused: only %s is in scope", h, host)
		}
		if pip := net.ParseIP(h); pip != nil && !pip.Equal(ip) {
			return nil, fmt.Errorf("connection to %s refused: only %s is in scope", h, ip)
		}
		return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}
