// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCert(t *testing.T, dir string, serial int64) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "lab"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"lab.svc"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	for name, b := range map[string]*pem.Block{"tls.crt": {Type: "CERTIFICATE", Bytes: der}, "tls.key": {Type: "PRIVATE KEY", Bytes: kd}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, _ := x509.ParseCertificate(der)
	return out
}

// The policy and the certificate change while the controller runs.
func TestServerReadsFilesAgain(t *testing.T) {
	dir := t.TempDir()
	first := writeCert(t, dir, 1)
	file := filepath.Join(dir, "policy.yaml")
	put := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("mode: watch\n")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	m, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metrics := m.Addr().String()
	m.Close()
	defer func(d time.Duration) { drain = d }(drain)
	drain = 50 * time.Millisecond
	c := &Controller{}
	s := &Server{Controller: c, PolicyFile: file, CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx, addr, metrics) }()
	get := func(root *x509.Certificate) error {
		pool := x509.NewCertPool()
		pool.AddCert(root)
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "lab.svc"}, DisableKeepAlives: true}, Timeout: 5 * time.Second}
		res, err := cl.Get("https://" + addr + "/healthz")
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	for range 100 {
		if err = get(first); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // another time on the files
	second := writeCert(t, dir, 2)
	if err := get(second); err != nil {
		t.Errorf("the new certificate is not used: %v", err)
	}
	put("mode: enforce\nrules: {known_exploited: off}\n")
	if err := s.LoadPolicy(); err != nil || c.policy.Load().Mode != ModeEnforce {
		t.Errorf("the new policy is not in force: %v", err)
	}
	put("mode: enforc\n")
	if err := s.LoadPolicy(); err == nil || c.policy.Load().Mode != ModeEnforce {
		t.Errorf("a policy with a mistake: %v, mode %s", err, c.policy.Load().Mode)
	}
	if err := s.LoadPolicy(); err != nil {
		t.Errorf("the same mistake is told twice: %v", err)
	}
	read := func() string {
		res, err := http.Get("http://" + metrics + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if got := read(); !strings.Contains(got, "kestiro_admission_policy_ok 0") {
		t.Errorf("metrics: %s", got)
	}
	s.validate(ctx, &Request{Operation: "CREATE", Namespace: "shop", Object: []byte(`{"spec":{"hostNetwork":true,"containers":[]}}`), Kind: struct {
		Kind string `json:"kind"`
	}{"Pod"}}, false)
	if got := read(); !strings.Contains(got, `kestiro_admission_requests_total{result="blocked"} 1`) || !strings.Contains(got, `kestiro_admission_problems_total{rule="host_access"} 1`) {
		t.Errorf("metrics: %s", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the controller does not stop")
	}
}

func TestServerRefusesOtherQuestions(t *testing.T) {
	h := (&Server{Controller: controller(t, "")}).Handler()
	for body, want := range map[string]int{
		"": 400, "{}": 400, `{"apiVersion":"admission.k8s.io/v1beta1","request":{"uid":"1"}}`: 400, `{"apiVersion":"admission.k8s.io/v1","request":{}}`: 400,
		strings.Repeat("x", maxReview+1): 413, `{"apiVersion":"admission.k8s.io/v1","request":{"uid":"1","kind":{"kind":"Pod"},"object":{"spec":{}}}}`: 200,
	} {
		r, _ := http.NewRequest(http.MethodPost, "/validate/open", bytes.NewReader([]byte(body)))
		w := &answer{head: http.Header{}}
		h.ServeHTTP(w, r)
		if w.code != want && !(w.code == 0 && want == 200) {
			t.Errorf("%.40q: %d", body, w.code)
		}
	}
}

type answer struct {
	head http.Header
	code int
}

func (a *answer) Header() http.Header         { return a.head }
func (a *answer) Write(b []byte) (int, error) { return len(b), nil }
func (a *answer) WriteHeader(c int)           { a.code = c }
