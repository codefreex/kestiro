// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"net/http"
	"testing"
	"time"
)

// A certificate counts only when the public list of certificates has signed
// a receipt for exactly this one.
func TestREQ_EID006_CertificatesStandInThePublicList(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	must := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	now := time.Now().Truncate(time.Second)
	caKey, leafKey, listKey, otherKey := newKey(), newKey(), newKey(), newKey()
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca, err := x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)))
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(must(x509.MarshalPKIXPublicKey(&listKey.PublicKey)))
	issuer := sha256.Sum256(ca.RawSubjectPublicKeyInfo)
	issue := func(serial int64, more ...pkix.Extension) *x509.Certificate {
		c, err := x509.ParseCertificate(must(x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(9 * time.Minute),
			EmailAddresses: []string{"jo@example.com"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, ExtraExtensions: more}, ca, &leafKey.PublicKey, caKey)))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	receipt := func(k *ecdsa.PrivateKey, body []byte, at time.Time) []byte {
		ms := uint64(at.UnixMilli())
		m := binary.BigEndian.AppendUint64([]byte{0, 0}, ms)
		m = append(append(m, 0, 1), issuer[:]...)
		m = append(m, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
		m = append(append(m, body...), 0, 0)
		h := sha256.Sum256(m)
		sig := must(ecdsa.SignASN1(rand.Reader, k, h[:]))
		r := binary.BigEndian.AppendUint64(append([]byte{0}, id[:]...), ms)
		r = append(r, 0, 0, 4, 3)
		return append(binary.BigEndian.AppendUint16(r, uint16(len(sig))), sig...)
	}
	in := func(rs ...[]byte) pkix.Extension {
		var l []byte
		for _, r := range rs {
			l = append(binary.BigEndian.AppendUint16(l, uint16(len(r))), r...)
		}
		l = append(binary.BigEndian.AppendUint16(nil, uint16(len(l))), l...)
		return pkix.Extension{Id: oidReceipts, Value: must(asn1.Marshal(l))}
	}
	end := now.Add(time.Minute)
	root := &TrustRoot{authorities: []authority{{period{Start: now.Add(-time.Hour)}, []*x509.Certificate{ca}}}, certLogs: []signatureLog{{period{now.Add(-time.Hour), &end}, id[:], &listKey.PublicKey}}}
	bare := issue(7).RawTBSCertificate
	good := receipt(listKey, bare, now)
	broken := in(good)
	broken.Value = broken.Value[:len(broken.Value)-3]
	for name, x := range map[string]struct {
		cert *x509.Certificate
		want bool
	}{
		"a good receipt":                 {issue(7, in(good)), true},
		"a good one after a wrong one":   {issue(7, in(receipt(otherKey, bare, now), good)), true},
		"no receipt":                     {issue(7), false},
		"signed by somebody else":        {issue(7, in(receipt(otherKey, bare, now))), false},
		"the receipt of another":         {issue(8, in(good)), false},
		"after the end of the list":      {issue(7, in(receipt(listKey, bare, end.Add(time.Second)))), false},
		"an empty list":                  {issue(7, in()), false},
		"a receipt that is cut off":      {issue(7, in(good[:len(good)-2])), false},
		"a list of receipts that is cut": {issue(7, broken), false},
	} {
		if got := root.listed(x.cert, ca); got != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// A private service without such a list names none in its trust file.
	if !(&TrustRoot{}).listed(issue(7), ca) {
		t.Error("a private service without a list")
	}

	// The same on public images, with real receipts of the real list.
	public, err := LoadTrustRoot("")
	if err != nil || len(public.certLogs) == 0 {
		t.Fatal("the public trust file names no list of certificates", err)
	}
	swapped := *public
	swapped.certLogs = []signatureLog{{public.certLogs[len(public.certLogs)-1].period, public.certLogs[len(public.certLogs)-1].id, &otherKey.PublicKey}}
	for _, image := range []string{"ghcr.io/sigstore/cosign/cosign:v2.6.1", "gcr.io/distroless/static-debian12:latest", "ghcr.io/fluxcd/source-controller:v1.6.2", "cgr.dev/chainguard/static:latest"} {
		g := &Registry{Client: &http.Client{Transport: recording(t)}}
		r, _ := ParseRef(image)
		d, err := g.Resolve(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		ss, err := g.signatures(context.Background(), r, d)
		if err != nil || len(ss) == 0 {
			t.Fatal(image, err)
		}
		n := 0
		for i := range ss {
			if ss[i].cert != nil && public.trusts(&ss[i]) {
				n++
				if swapped.trusts(&ss[i]) {
					t.Errorf("%s: a list with another key counts too", image)
				}
			}
		}
		if n == 0 {
			t.Errorf("%s: no certificate stands in the public list", image)
		}
	}
}
