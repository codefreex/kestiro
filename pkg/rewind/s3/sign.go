// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Signature Version 4, as S3 and the services that speak its language check
// it. The key travels nowhere: only a signature made with it does.

const (
	algorithm = "AWS4-HMAC-SHA256"
	amzTime   = "20060102T150405Z"
	// Unsigned says that the body is not part of the signature.
	Unsigned = "UNSIGNED-PAYLOAD"
	// EmptyHash is the SHA-256 of nothing.
	EmptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

func signingKey(secret, day, region, service string) []byte {
	return mac(mac(mac(mac([]byte("AWS4"+secret), day), region), service), "aws4_request")
}

// escape percent-encodes as AWS does: everything but letters, digits and
// "-._~", and keeps "/" in paths.
func escape(s string, slash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~', c == '/' && slash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func canonicalQuery(q url.Values, skip string) string {
	var parts []string
	for k, vs := range q {
		if k == skip {
			continue
		}
		for _, v := range vs {
			parts = append(parts, escape(k, false)+"="+escape(v, false))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}

func canonicalRequest(r *http.Request, signed []string, payload, skip string) string {
	var b strings.Builder
	b.WriteString(r.Method + "\n")
	p := escape(r.URL.Path, true)
	if p == "" {
		p = "/"
	}
	b.WriteString(p + "\n" + canonicalQuery(r.URL.Query(), skip) + "\n")
	for _, h := range signed {
		v := ""
		switch h {
		case "host":
			if v = r.Host; v == "" {
				v = r.URL.Host
			}
		case "content-length":
			v = r.Header.Get("Content-Length")
			if v == "" {
				v = fmt.Sprint(r.ContentLength)
			}
		default:
			vs := make([]string, 0, 1)
			for _, x := range r.Header.Values(h) {
				vs = append(vs, strings.Join(strings.Fields(x), " "))
			}
			v = strings.Join(vs, ",")
		}
		b.WriteString(h + ":" + v + "\n")
	}
	b.WriteString("\n" + strings.Join(signed, ";") + "\n" + payload)
	return b.String()
}

func stringToSign(canonical, at, scope string) string {
	h := sha256.Sum256([]byte(canonical))
	return algorithm + "\n" + at + "\n" + scope + "\n" + hex.EncodeToString(h[:])
}

// Sign adds the date, the body's hash and the signature to r.
func Sign(r *http.Request, key, secret, token, region, payload string, now time.Time) {
	at := now.UTC().Format(amzTime)
	r.Header.Set("X-Amz-Date", at)
	r.Header.Set("X-Amz-Content-Sha256", payload)
	if token != "" {
		r.Header.Set("X-Amz-Security-Token", token)
	}
	signed := []string{"host"}
	for h := range r.Header {
		if l := strings.ToLower(h); strings.HasPrefix(l, "x-amz-") || l == "content-type" || l == "content-md5" {
			signed = append(signed, l)
		}
	}
	sort.Strings(signed)
	scope := at[:8] + "/" + region + "/s3/aws4_request"
	sig := hex.EncodeToString(mac(signingKey(secret, at[:8], region, "s3"), stringToSign(canonicalRequest(r, signed, payload, ""), at, scope)))
	r.Header.Set("Authorization", algorithm+" Credential="+key+"/"+scope+", SignedHeaders="+strings.Join(signed, ";")+", Signature="+sig)
}

// Signature is what a request says about who signed it.
type Signature struct {
	Key       string
	Day       string
	Region    string
	Signed    []string
	Signature string
	At        time.Time
	Payload   string
	presigned bool
}

// ErrSignature means a request is not signed with the expected key.
var ErrSignature = errors.New("the request is not signed with a key that Kestiro gave out")

// ReadSignature reads the signature of a request, from its header or, for a
// signed link, from its address.
func ReadSignature(r *http.Request) (*Signature, error) {
	s := &Signature{}
	var cred, signed, at string
	if q := r.URL.Query(); q.Get("X-Amz-Signature") != "" {
		s.presigned = true
		if q.Get("X-Amz-Algorithm") != algorithm {
			return nil, ErrSignature
		}
		cred, signed, s.Signature, at = q.Get("X-Amz-Credential"), q.Get("X-Amz-SignedHeaders"), q.Get("X-Amz-Signature"), q.Get("X-Amz-Date")
		s.Payload = Unsigned
	} else {
		rest, ok := strings.CutPrefix(r.Header.Get("Authorization"), algorithm)
		if !ok {
			return nil, ErrSignature
		}
		for _, p := range strings.Split(rest, ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
			switch k {
			case "Credential":
				cred = v
			case "SignedHeaders":
				signed = v
			case "Signature":
				s.Signature = v
			}
		}
		if at = r.Header.Get("X-Amz-Date"); at == "" {
			at = r.Header.Get("Date")
		}
		if s.Payload = r.Header.Get("X-Amz-Content-Sha256"); s.Payload == "" {
			return nil, ErrSignature
		}
	}
	parts := strings.Split(cred, "/")
	if len(parts) < 5 || parts[len(parts)-1] != "aws4_request" || parts[len(parts)-2] != "s3" {
		return nil, ErrSignature
	}
	n := len(parts)
	s.Key, s.Day, s.Region = strings.Join(parts[:n-4], "/"), parts[n-4], parts[n-3]
	t, err := time.Parse(amzTime, at)
	if err != nil || !strings.HasPrefix(at, s.Day) {
		return nil, ErrSignature
	}
	s.At, s.Signed = t, strings.Split(signed, ";")
	if !contains(s.Signed, "host") {
		return nil, ErrSignature
	}
	return s, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// maxSkew is how far the clock of a client may be off.
const maxSkew = 15 * time.Minute

// Check verifies the signature with the secret of its key.
func (s *Signature) Check(r *http.Request, secret string, now time.Time) error {
	if s.presigned {
		var secs int
		if _, err := fmt.Sscanf(r.URL.Query().Get("X-Amz-Expires"), "%d", &secs); err != nil || secs <= 0 || secs > 7*24*3600 {
			return ErrSignature
		}
		if now.After(s.At.Add(time.Duration(secs)*time.Second)) || now.Before(s.At.Add(-maxSkew)) {
			return errors.New("the signed link has expired")
		}
	} else if d := now.Sub(s.At); d > maxSkew || d < -maxSkew {
		return errors.New("the request was signed too long ago; check the clock of the computer that sent it")
	}
	// What S3 acts on has to be covered by the signature.
	for h := range r.Header {
		if l := strings.ToLower(h); strings.HasPrefix(l, "x-amz-") && !contains(s.Signed, l) && !s.presigned {
			return ErrSignature
		}
	}
	at := s.At.UTC().Format(amzTime)
	scope := s.Day + "/" + s.Region + "/s3/aws4_request"
	want := mac(signingKey(secret, s.Day, s.Region, "s3"), stringToSign(canonicalRequest(r, s.Signed, s.Payload, "X-Amz-Signature"), at, scope))
	got, err := hex.DecodeString(s.Signature)
	if err != nil || subtle.ConstantTimeCompare(want, got) != 1 {
		return ErrSignature
	}
	return nil
}
