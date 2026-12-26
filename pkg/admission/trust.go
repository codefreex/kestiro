// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// TrustRoot holds the authorities, logs and time services that prove who
// signed without a key, and when.
type TrustRoot struct {
	authorities, stamps []authority
	logs                []signatureLog // of signatures
	certLogs            []signatureLog // of certificates
}

type period struct {
	Start time.Time  `json:"start"`
	End   *time.Time `json:"end"`
}

func (p period) covers(t time.Time) bool {
	return !t.Before(p.Start) && (p.End == nil || !t.After(*p.End))
}

type authority struct {
	period
	chain []*x509.Certificate // the last one is the root
}

type signatureLog struct {
	period
	id  []byte
	key crypto.PublicKey
}

// The trust file of the public Sigstore service, as it publishes it in
// github.com/sigstore/root-signing (targets/trusted_root.json, Apache-2.0).
//
//go:embed trusted_root.json
var publicRoot []byte

// LoadTrustRoot reads a Sigstore trust file. An empty name stands for the
// public service.
func LoadTrustRoot(file string) (*TrustRoot, error) {
	b := publicRoot
	if file != "" {
		var err error
		if b, err = os.ReadFile(file); err != nil {
			return nil, err
		}
	}
	return parseTrustRoot(b)
}

func parseTrustRoot(b []byte) (*TrustRoot, error) {
	type ca struct {
		Chain struct {
			Certificates []rawCert `json:"certificates"`
		} `json:"certChain"`
		For period `json:"validFor"`
	}
	type list struct {
		Key struct {
			Raw []byte `json:"rawBytes"`
			For period `json:"validFor"`
		} `json:"publicKey"`
		ID struct {
			Key []byte `json:"keyId"`
		} `json:"logId"`
	}
	var d struct {
		Logs        []list `json:"tlogs"`
		CertLogs    []list `json:"ctlogs"`
		Authorities []ca   `json:"certificateAuthorities"`
		Stamps      []ca   `json:"timestampAuthorities"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("the trust file cannot be read: %w", err)
	}
	t := &TrustRoot{}
	read := func(from []ca) ([]authority, error) {
		var out []authority
		for _, c := range from {
			a := authority{period: c.For}
			for _, r := range c.Chain.Certificates {
				x, err := x509.ParseCertificate(r.Raw)
				if err != nil {
					return nil, fmt.Errorf("a certificate in the trust file cannot be read: %w", err)
				}
				a.chain = append(a.chain, x)
			}
			if len(a.chain) > 0 {
				out = append(out, a)
			}
		}
		return out, nil
	}
	var err error
	if t.authorities, err = read(d.Authorities); err != nil {
		return nil, err
	}
	if t.stamps, err = read(d.Stamps); err != nil {
		return nil, err
	}
	for into, from := range map[*[]signatureLog][]list{&t.logs: d.Logs, &t.certLogs: d.CertLogs} {
		for _, l := range from {
			k, err := x509.ParsePKIXPublicKey(l.Key.Raw)
			if err != nil {
				return nil, fmt.Errorf("the key of a log in the trust file cannot be read: %w", err)
			}
			*into = append(*into, signatureLog{l.Key.For, l.ID.Key, k})
		}
	}
	if len(t.authorities) == 0 {
		return nil, errors.New("the trust file names no authority")
	}
	return t, nil
}

// The time service answers in the form of RFC 3161, which is a signed
// message (CMS) around the time.

type cmsContent struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type cmsSigner struct {
	Version   int
	Who       asn1.RawValue
	Digest    pkix.AlgorithmIdentifier
	Attrs     asn1.RawValue `asn1:"optional,tag:0"`
	Algorithm pkix.AlgorithmIdentifier
	Signature []byte
}

type stampInfo struct {
	Version int
	Policy  asn1.ObjectIdentifier
	Imprint struct {
		Hash   pkix.AlgorithmIdentifier
		Hashed []byte
	}
	Serial asn1.RawValue
	Time   time.Time `asn1:"generalized"`
}

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidStampInfo     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	hashOIDs         = map[string]crypto.Hash{"2.16.840.1.101.3.4.2.1": crypto.SHA256, "2.16.840.1.101.3.4.2.2": crypto.SHA384, "2.16.840.1.101.3.4.2.3": crypto.SHA512}
)

// stamped checks the answer of a time service about data.
func (t *TrustRoot) stamped(der, data []byte) (time.Time, bool) {
	no := time.Time{}
	var resp struct {
		Status asn1.RawValue
		Token  cmsContent
	}
	if _, err := asn1.Unmarshal(der, &resp); err != nil || !resp.Token.Type.Equal(oidSignedData) {
		return no, false
	}
	var sd struct {
		Version int
		Digests asn1.RawValue
		Content cmsContent
		Certs   asn1.RawValue `asn1:"optional,tag:0"`
		CRLs    asn1.RawValue `asn1:"optional,tag:1"`
		Signers []cmsSigner   `asn1:"set"`
	}
	if _, err := asn1.Unmarshal(resp.Token.Content.Bytes, &sd); err != nil || !sd.Content.Type.Equal(oidStampInfo) || len(sd.Signers) != 1 {
		return no, false
	}
	var body []byte
	if _, err := asn1.Unmarshal(sd.Content.Content.Bytes, &body); err != nil {
		return no, false
	}
	var info stampInfo
	if _, err := asn1.Unmarshal(body, &info); err != nil {
		return no, false
	}
	if h, ok := hashOIDs[info.Imprint.Hash.Algorithm.String()]; !ok || !bytes.Equal(info.Imprint.Hashed, hash(h, data)) {
		return no, false
	}
	s := &sd.Signers[0]
	h, ok := hashOIDs[s.Digest.Algorithm.String()]
	if !ok || len(s.Attrs.FullBytes) == 0 {
		return no, false
	}
	// The signature covers the attributes, and those hold the hash of the body.
	var kind, sum bool
	for rest := s.Attrs.Bytes; len(rest) > 0; {
		var a cmsAttribute
		var err error
		if rest, err = asn1.Unmarshal(rest, &a); err != nil {
			return no, false
		}
		switch {
		case a.Type.Equal(oidContentType):
			var o asn1.ObjectIdentifier
			_, err = asn1.Unmarshal(a.Values.Bytes, &o)
			kind = err == nil && o.Equal(oidStampInfo)
		case a.Type.Equal(oidMessageDigest):
			var d []byte
			_, err = asn1.Unmarshal(a.Values.Bytes, &d)
			sum = err == nil && bytes.Equal(d, hash(h, body))
		}
	}
	if !kind || !sum {
		return no, false
	}
	signed := bytes.Clone(s.Attrs.FullBytes)
	signed[0] = 0x31 // the attributes are signed as a set
	inside, _ := x509.ParseCertificates(sd.Certs.Bytes)
	for _, a := range t.stamps {
		if !a.covers(info.Time) {
			continue
		}
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(a.chain[len(a.chain)-1])
		all := append(a.chain[:len(a.chain):len(a.chain)], inside...)
		for _, c := range all {
			inter.AddCert(c)
		}
		for _, c := range all {
			if !goodStamp(c, h, signed, s.Signature) {
				continue
			}
			if _, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: info.Time, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}); err == nil {
				return info.Time, true
			}
		}
	}
	return no, false
}

func goodStamp(c *x509.Certificate, h crypto.Hash, msg, sig []byte) bool {
	algs := map[crypto.Hash][]x509.SignatureAlgorithm{
		crypto.SHA256: {x509.ECDSAWithSHA256, x509.SHA256WithRSA, x509.PureEd25519},
		crypto.SHA384: {x509.ECDSAWithSHA384, x509.SHA384WithRSA, x509.PureEd25519},
		crypto.SHA512: {x509.ECDSAWithSHA512, x509.SHA512WithRSA, x509.PureEd25519},
	}
	for _, a := range algs[h] {
		if c.CheckSignature(a, msg, sig) == nil {
			return true
		}
	}
	return false
}
