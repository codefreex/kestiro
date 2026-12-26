// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Images are signed with cosign. There are two forms: the older one keeps
// signatures under a tag next to the image, the newer one attaches a Sigstore
// bundle to the image. Both can be made with a key, or without one by a
// person or build pipeline that signs in; then a short-lived certificate
// names who it was, and a public log or time service proves when it was.

// errUnsigned means that no good signature was found.
var errUnsigned = errors.New("nobody on the list has signed it")

const (
	legacySig   = "dev.cosignproject.cosign/signature"
	legacyCert  = "dev.sigstore.cosign/certificate"
	legacyChain = "dev.sigstore.cosign/chain"
	legacyLog   = "dev.sigstore.cosign/bundle"
	legacyType  = "application/vnd.dev.cosign.simplesigning.v1+json"
	bundleType  = "application/vnd.dev.sigstore.bundle"
	signType    = "https://sigstore.dev/cosign/sign/v1"
	maxSigs     = 50
)

func parseKey(s string) (crypto.PublicKey, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, errors.New("this is not a public key in PEM form")
	}
	if strings.Contains(b.Type, "PRIVATE") {
		return nil, errors.New("this is a private key; the policy needs the public one")
	}
	k, err := x509.ParsePKIXPublicKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("this public key cannot be read: %w", err)
	}
	switch k.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
		return k, nil
	}
	return nil, errors.New("Kestiro does not know this kind of key") //nolint:staticcheck // a name
}

func hash(h crypto.Hash, b []byte) []byte {
	x := h.New()
	x.Write(b)
	return x.Sum(nil)
}

// goodSignature checks a signature in the ways that cosign makes them.
func goodSignature(k crypto.PublicKey, msg, sig []byte) bool {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		hs := []crypto.Hash{crypto.SHA256}
		if n := k.Curve.Params().BitSize; n == 384 {
			hs = append(hs, crypto.SHA384)
		} else if n > 384 {
			hs = append(hs, crypto.SHA512)
		}
		return slices.ContainsFunc(hs, func(h crypto.Hash) bool { return ecdsa.VerifyASN1(k, hash(h, msg), sig) })
	case *rsa.PublicKey:
		d := sha256.Sum256(msg)
		return k.N.BitLen() >= 2048 && (rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], sig) == nil || rsa.VerifyPSS(k, crypto.SHA256, d[:], sig, nil) == nil)
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig) ||
			ed25519.VerifyWithOptions(k, hash(crypto.SHA512, msg), sig, &ed25519.Options{Hash: crypto.SHA512}) == nil
	}
	return false
}

// signature is one signature on an image, with what is needed to check it.
type signature struct {
	message []byte // what was signed
	payload []byte // what the log has a hash of
	sig     []byte
	cert    *x509.Certificate
	chain   []*x509.Certificate
	entries []logEntry
	stamps  [][]byte
}

// logEntry is an entry of the public log of signatures.
type logEntry struct {
	body  []byte
	logID []byte
	index int64
	time  int64
	set   []byte // the log signs that it has the entry, and since when
}

// signatures collects the signatures on an image. The error says that some
// could not be read; the others are still in the list.
func (g *Registry) signatures(ctx context.Context, r Ref, digest string) ([]signature, error) {
	var out []signature
	var errs []error
	// Only a registry that does not answer leaves the question open. What
	// cannot be read is no signature.
	fail := func(err error) {
		if away(err) {
			errs = append(errs, err)
		}
	}
	m, _, err := g.manifest(ctx, r, strings.Replace(digest, ":", "-", 1)+".sig")
	fail(err)
	if err == nil {
		for _, l := range m.Layers[:min(len(m.Layers), maxSigs)] {
			if l.MediaType != legacyType {
				continue
			}
			b, err := g.blob(ctx, r, l.Digest, 1<<20)
			if err != nil {
				fail(err)
				continue
			}
			if s, ok := legacy(b, l.Annotations, digest); ok {
				out = append(out, s)
			}
		}
	}
	ds, err := g.attached(ctx, r, digest)
	fail(err)
	n := 0
	for _, d := range ds {
		// cosign itself writes a type that says nothing in some registries.
		if t := d.ArtifactType; t != "" && t != "application/vnd.oci.empty.v1+json" && !strings.HasPrefix(t, bundleType) || n >= maxSigs {
			continue
		}
		n++
		m, _, err := g.manifest(ctx, r, d.Digest)
		if err != nil {
			fail(err)
			continue
		}
		for _, l := range m.Layers[:min(len(m.Layers), 1)] {
			if !strings.HasPrefix(l.MediaType, bundleType) {
				continue
			}
			b, err := g.blob(ctx, r, l.Digest, 4<<20)
			if err != nil {
				fail(err)
				continue
			}
			if s, ok := bundled(b, digest); ok {
				out = append(out, s)
			}
		}
	}
	return out, errors.Join(errs...)
}

// legacy reads a signature of the older form.
func legacy(payload []byte, notes map[string]string, digest string) (signature, bool) {
	var p struct {
		Critical struct {
			Type  string `json:"type"`
			Image struct {
				Digest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
	}
	s := signature{message: payload, payload: payload}
	if json.Unmarshal(payload, &p) != nil || p.Critical.Image.Digest != digest || p.Critical.Type != "cosign container image signature" {
		return s, false
	}
	var err error
	if s.sig, err = base64.StdEncoding.DecodeString(notes[legacySig]); err != nil || len(s.sig) == 0 {
		return s, false
	}
	if c := certs([]byte(notes[legacyCert])); len(c) > 0 {
		s.cert, s.chain = c[0], append(c[1:], certs([]byte(notes[legacyChain]))...)
	}
	var l struct {
		SET     []byte `json:"SignedEntryTimestamp"`
		Payload struct {
			Body  []byte `json:"body"`
			Time  int64  `json:"integratedTime"`
			Index int64  `json:"logIndex"`
			ID    string `json:"logID"`
		} `json:"Payload"`
	}
	if json.Unmarshal([]byte(notes[legacyLog]), &l) == nil && len(l.SET) > 0 {
		s.entries = []logEntry{{body: l.Payload.Body, logID: unhex(l.Payload.ID), index: l.Payload.Index, time: l.Payload.Time, set: l.SET}}
	}
	return s, true
}

func unhex(s string) []byte {
	b := make([]byte, len(s)/2)
	if _, err := fmt.Sscanf(s, "%x", &b); err != nil {
		return nil
	}
	return b
}

func certs(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var p *pem.Block
		if p, b = pem.Decode(b); p == nil {
			return out
		}
		if c, err := x509.ParseCertificate(p.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

type rawCert struct {
	Raw []byte `json:"rawBytes"`
}

// bundled reads a signature of the newer form.
func bundled(b []byte, digest string) (signature, bool) {
	var d struct {
		Material struct {
			Certificate *rawCert `json:"certificate"`
			Chain       *struct {
				Certificates []rawCert `json:"certificates"`
			} `json:"x509CertificateChain"`
			Entries []struct {
				Index int64 `json:"logIndex,string"`
				ID    struct {
					Key []byte `json:"keyId"`
				} `json:"logId"`
				Time    int64 `json:"integratedTime,string"`
				Promise struct {
					SET []byte `json:"signedEntryTimestamp"`
				} `json:"inclusionPromise"`
				Body []byte `json:"canonicalizedBody"`
			} `json:"tlogEntries"`
			Times struct {
				Stamps []struct {
					Signed []byte `json:"signedTimestamp"`
				} `json:"rfc3161Timestamps"`
			} `json:"timestampVerificationData"`
		} `json:"verificationMaterial"`
		Envelope *struct {
			Type       string `json:"payloadType"`
			Payload    []byte `json:"payload"`
			Signatures []struct {
				Sig []byte `json:"sig"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if json.Unmarshal(b, &d) != nil || d.Envelope == nil || len(d.Envelope.Signatures) != 1 || d.Envelope.Type != "application/vnd.in-toto+json" {
		return signature{}, false
	}
	var st struct {
		Type      string `json:"_type"`
		Predicate string `json:"predicateType"`
		Subject   []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	// Other signed notes, such as a list of the parts of the image, do not
	// say that somebody approved the image.
	if json.Unmarshal(d.Envelope.Payload, &st) != nil || !strings.HasPrefix(st.Type, "https://in-toto.io/Statement/") || st.Predicate != signType {
		return signature{}, false
	}
	of := false
	for _, x := range st.Subject {
		of = of || "sha256:"+x.Digest["sha256"] == digest
	}
	if !of {
		return signature{}, false
	}
	e := d.Envelope
	s := signature{sig: e.Signatures[0].Sig, payload: e.Payload}
	s.message = append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(e.Type), e.Type, len(e.Payload)), e.Payload...)
	cs := []rawCert{}
	if d.Material.Certificate != nil {
		cs = append(cs, *d.Material.Certificate)
	} else if d.Material.Chain != nil {
		cs = d.Material.Chain.Certificates
	}
	for i, c := range cs {
		x, err := x509.ParseCertificate(c.Raw)
		if err != nil {
			continue
		}
		if i == 0 {
			s.cert = x
		} else {
			s.chain = append(s.chain, x)
		}
	}
	for _, t := range d.Material.Entries {
		s.entries = append(s.entries, logEntry{body: t.Body, logID: t.ID.Key, index: t.Index, time: t.Time, set: t.Promise.SET})
	}
	for _, t := range d.Material.Times.Stamps {
		s.stamps = append(s.stamps, t.Signed)
	}
	return s, true
}

// signedBy says who of the rule has signed, or gives an empty text.
func (s *signature) signedBy(rule *Signed, t *TrustRoot) string {
	for i, k := range rule.Keys {
		if pub, err := parseKey(k); err == nil && goodSignature(pub, s.message, s.sig) {
			return fmt.Sprintf("key %d of the policy", i+1)
		}
	}
	if len(rule.Identities) == 0 || s.cert == nil || t == nil || !goodSignature(s.cert.PublicKey, s.message, s.sig) {
		return ""
	}
	issuer, names := identity(s.cert)
	for _, id := range rule.Identities {
		if id.Issuer != issuer {
			continue
		}
		for _, n := range names {
			if fits(id.Subject, n) && t.trusts(s) {
				return n
			}
		}
	}
	return ""
}

var (
	oidIssuer   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidOther    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 7}
	oidSAN      = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// identity reads who signed, and where that person or pipeline signed in.
func identity(c *x509.Certificate) (issuer string, names []string) {
	for _, u := range c.URIs {
		names = append(names, u.String())
	}
	names = append(names, c.EmailAddresses...)
	old := ""
	for _, e := range c.Extensions {
		switch {
		case e.Id.Equal(oidIssuer):
			_, _ = asn1.Unmarshal(e.Value, &issuer)
		case e.Id.Equal(oidIssuerV1):
			old = string(e.Value)
		case e.Id.Equal(oidSAN):
			// A plain user name stands in a field that Go does not read.
			var seq []asn1.RawValue
			if _, err := asn1.Unmarshal(e.Value, &seq); err != nil {
				continue
			}
			for _, v := range seq {
				var o struct {
					ID    asn1.ObjectIdentifier
					Value string `asn1:"utf8,explicit,tag:0"`
				}
				if v.Class == asn1.ClassContextSpecific && v.Tag == 0 {
					if _, err := asn1.UnmarshalWithParams(v.FullBytes, &o, "tag:0"); err == nil && o.ID.Equal(oidOther) {
						names = append(names, o.Value)
					}
				}
			}
		}
	}
	if issuer == "" {
		issuer = old
	}
	return issuer, names
}

// trusts says whether the certificate comes from a trusted authority, stands
// in the public list of certificates, and was good when the signature was made.
func (t *TrustRoot) trusts(s *signature) bool {
	when, ok := t.when(s)
	if !ok || when.Before(s.cert.NotBefore) || when.After(s.cert.NotAfter) {
		return false
	}
	for _, a := range t.authorities {
		if !a.covers(when) {
			continue
		}
		roots, inter := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(a.chain[len(a.chain)-1])
		for _, c := range slices.Concat(a.chain[:len(a.chain)-1], s.chain) {
			inter.AddCert(c)
		}
		ways, err := s.cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: when, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
		if err == nil && slices.ContainsFunc(ways, func(w []*x509.Certificate) bool { return len(w) > 1 && t.listed(s.cert, w[1]) }) {
			return true
		}
	}
	return false
}

// when gives the proven time of a signature.
func (t *TrustRoot) when(s *signature) (time.Time, bool) {
	for i := range s.entries {
		if e := &s.entries[i]; t.logged(e) && e.about(s) {
			return time.Unix(e.time, 0), true
		}
	}
	for _, b := range s.stamps {
		if at, ok := t.stamped(b, s.sig); ok {
			return at, true
		}
	}
	return time.Time{}, false
}

// logged checks the promise of the log that it holds the entry since a time.
func (t *TrustRoot) logged(e *logEntry) bool {
	if len(e.set) == 0 || e.time <= 0 {
		return false
	}
	msg, err := json.Marshal(struct {
		Body  string `json:"body"`
		Time  int64  `json:"integratedTime"`
		ID    string `json:"logID"`
		Index int64  `json:"logIndex"`
	}{base64.StdEncoding.EncodeToString(e.body), e.time, fmt.Sprintf("%x", e.logID), e.index})
	if err != nil {
		return false
	}
	for _, l := range t.logs {
		if slices.Equal(l.id, e.logID) && l.covers(time.Unix(e.time, 0)) && goodSignature(l.key, msg, e.set) {
			return true
		}
	}
	return false
}

// about says whether the entry belongs to this signature. Without this check
// the time of one signature could be used for another.
func (e *logEntry) about(s *signature) bool {
	var b struct {
		Kind string `json:"kind"`
		Spec struct {
			// hashedrekord 0.0.1
			Data struct {
				Hash struct {
					Value string `json:"value"`
				} `json:"hash"`
			} `json:"data"`
			Signature struct {
				Content []byte `json:"content"`
				Key     struct {
					Content []byte `json:"content"`
				} `json:"publicKey"`
			} `json:"signature"`
			// dsse 0.0.1
			PayloadHash struct {
				Value string `json:"value"`
			} `json:"payloadHash"`
			Signatures []struct {
				Signature []byte `json:"signature"`
				Verifier  []byte `json:"verifier"`
			} `json:"signatures"`
		} `json:"spec"`
	}
	if json.Unmarshal(e.body, &b) != nil {
		return false
	}
	want := fmt.Sprintf("%x", sha256.Sum256(s.payload))
	same := func(sig, cert []byte) bool {
		cs := certs(cert)
		return slices.Equal(sig, s.sig) && len(cs) > 0 && s.cert != nil && cs[0].Equal(s.cert)
	}
	switch b.Kind {
	case "hashedrekord":
		return b.Spec.Data.Hash.Value == want && same(b.Spec.Signature.Content, b.Spec.Signature.Key.Content)
	case "dsse":
		return b.Spec.PayloadHash.Value == want && len(b.Spec.Signatures) == 1 && same(b.Spec.Signatures[0].Signature, b.Spec.Signatures[0].Verifier)
	}
	return false
}
