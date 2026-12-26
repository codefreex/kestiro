// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"slices"
	"time"
)

// Sigstore writes every certificate that it hands out into a public list, so
// that a certificate that somebody got by a trick can be found. The list
// signs a receipt before the certificate is made, and the receipt stands in
// the certificate itself (RFC 6962). A certificate without a good receipt was
// made behind the back of the list, so it does not count.

var oidReceipts = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// listed checks that one of the lists of certificates has signed a receipt
// for c. A trust file that names no list belongs to a private service without
// one; then there is nothing to check.
func (t *TrustRoot) listed(c, issuer *x509.Certificate) bool {
	if len(t.certLogs) == 0 {
		return true
	}
	body, receipts, ok := withoutReceipts(c.RawTBSCertificate)
	if !ok {
		return false
	}
	by := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	for _, r := range receipts {
		// version, id of the list, time, extensions, algorithm, signature
		if len(r) < 43 || r[0] != 0 {
			continue
		}
		id, at := r[1:33], binary.BigEndian.Uint64(r[33:41])
		extra, rest, ok := prefixed(r[41:])
		if !ok || len(rest) < 2 || at > 1<<52 {
			continue
		}
		sig, rest, ok := prefixed(rest[2:])
		if !ok || len(rest) != 0 {
			continue
		}
		msg := []byte{0, 0} // version 1, a receipt for a certificate
		msg = binary.BigEndian.AppendUint64(msg, at)
		msg = append(msg, 0, 1) // for a certificate that is about to be made
		msg = append(msg, by[:]...)
		msg = append(msg, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
		msg = append(msg, body...)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(extra))) //nolint:gosec // prefixed reads at most 65535 bytes
		msg = append(msg, extra...)
		for _, l := range t.certLogs {
			if slices.Equal(l.id, id) && l.covers(time.UnixMilli(int64(at))) && goodSignature(l.key, msg, sig) { //nolint:gosec // checked above
				return true
			}
		}
	}
	return false
}

// prefixed reads a text that has its length in the two bytes before it.
func prefixed(b []byte) (text, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+n {
		return nil, nil, false
	}
	return b[2 : 2+n], b[2+n:], true
}

// withoutReceipts gives the body of a certificate as the list saw it, before
// the receipts were put in, and the receipts. All other bytes stay the same.
func withoutReceipts(tbs []byte) (body []byte, receipts [][]byte, ok bool) {
	var fields []asn1.RawValue
	if rest, err := asn1.Unmarshal(tbs, &fields); err != nil || len(rest) != 0 || len(tbs) >= 1<<24 {
		return nil, nil, false
	}
	var out []byte
	for _, f := range fields {
		if f.Class != asn1.ClassContextSpecific || f.Tag != 3 {
			out = append(out, f.FullBytes...)
			continue
		}
		var all []asn1.RawValue
		if rest, err := asn1.Unmarshal(f.Bytes, &all); err != nil || len(rest) != 0 {
			return nil, nil, false
		}
		var kept []byte
		for _, x := range all {
			var id asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(x.Bytes, &id)
			if err != nil {
				return nil, nil, false
			}
			if !id.Equal(oidReceipts) {
				kept = append(kept, x.FullBytes...)
				continue
			}
			var value, list []byte
			if _, err := asn1.Unmarshal(rest, &value); err != nil {
				return nil, nil, false
			}
			if _, err := asn1.Unmarshal(value, &list); err != nil {
				return nil, nil, false
			}
			if list, rest, ok = prefixed(list); !ok || len(rest) != 0 {
				return nil, nil, false
			}
			for len(list) > 0 {
				var r []byte
				if r, list, ok = prefixed(list); !ok {
					return nil, nil, false
				}
				receipts = append(receipts, r)
			}
		}
		in, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: kept})
		if err != nil {
			return nil, nil, false
		}
		outer, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: in})
		if err != nil {
			return nil, nil, false
		}
		out = append(out, outer...)
	}
	body, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: out})
	return body, receipts, err == nil && len(receipts) > 0
}
