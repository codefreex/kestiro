// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package storeproxy

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"hash"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/gateway"
	"github.com/codefreex/kestiro/pkg/rewind"
)

// creds are what a request signs in with.
type creds struct {
	token  string // Kestiro access token
	key    string // WooCommerce consumer key
	secret string // its secret, or a Shopify access token
	sign   url.Values
}

// signIn decides whose request this is and how it signs in to the store.
func (p *Proxy) signIn(r *http.Request) (gateway.Identity, func(*http.Request), error) {
	id := p.o.Identity
	c := p.creds(r)
	named := false
	if p.o.Auth != nil {
		for _, s := range []string{c.token, c.secret, c.key} {
			if !strings.HasPrefix(s, gateway.TokenPrefix) {
				continue
			}
			who, ok := p.o.Auth.Authenticate(r.Context(), s)
			if !ok {
				return id, nil, refuse(http.StatusUnauthorized, "bad_token", "This access token is not valid", "The Kestiro access token is unknown, expired or withdrawn.")
			}
			id, named = who, true
			if s != c.token { // it stood in for the store's key
				c.key, c.secret = "", ""
			}
			break
		}
	}
	if !named && id.Agent == "" {
		return id, nil, refuse(http.StatusUnauthorized, "no_token", "Sign in with an access token", "Use a Kestiro access token as the store's key (kestiro guard tokens create --agent <name>).")
	}
	own := p.storeKey()
	if p.o.Hold {
		switch {
		case named:
			return id, own, nil
		case c.sign != nil && p.o.Pass.Secret != "" && same(c.key, p.o.Pass.Key) && signedWith(r, c.sign, p.o.Pass.Secret):
			return id, own, nil
		case p.o.Pass.Secret != "" && same(c.secret, p.o.Pass.Secret):
			return id, own, nil
		case c.sign != nil:
			return id, nil, refuse(http.StatusUnauthorized, "signed", "Kestiro cannot check this kind of sign-in", "This library signs requests to http addresses instead of sending its key. Give Kestiro a certificate (--tls-cert) and use the https address.")
		}
		return id, nil, refuse(http.StatusUnauthorized, "no_token", "Sign in with an access token", "Kestiro keeps this store's key. Use a Kestiro access token as the key (kestiro guard tokens create --agent <name>).")
	}
	switch {
	case c.sign != nil:
		// The signature covers the address, so it is worth nothing at the
		// store: check it here, then use the same key.
		if p.src.Kind != rewind.StoreWooCommerce || !same(c.key, p.src.Key) {
			return id, nil, refuse(http.StatusUnauthorized, "signed", "Kestiro cannot check this kind of sign-in", "This library signs requests to http addresses instead of sending its key. Use the same consumer key as Kestiro, or give Kestiro a certificate (--tls-cert) and use the https address.")
		}
		if !signedWith(r, c.sign, p.src.Secret) {
			return id, nil, refuse(http.StatusUnauthorized, "bad_signature", "The sign-in is not valid", "The request's signature does not match the consumer secret.")
		}
		return id, own, nil
	case c.secret == "":
		if named {
			return id, own, nil // the token is enough
		}
		return id, nil, refuse(http.StatusUnauthorized, "no_key", "Sign in to the store", "Send the store's API key as you would to the store itself; Kestiro passes it on.")
	case p.src.Kind == rewind.StoreShopify && c.key == "":
		return id, func(r *http.Request) { r.Header.Set("X-Shopify-Access-Token", c.secret) }, nil
	}
	return id, func(r *http.Request) { r.SetBasicAuth(c.key, c.secret) }, nil
}

func same(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// storeKey signs in with the key Kestiro keeps.
func (p *Proxy) storeKey() func(*http.Request) {
	if p.src.Kind == rewind.StoreShopify {
		return func(r *http.Request) { r.Header.Set("X-Shopify-Access-Token", p.src.Token) }
	}
	return func(r *http.Request) { r.SetBasicAuth(p.src.Key, p.src.Secret) }
}

func (p *Proxy) creds(r *http.Request) creds {
	c := creds{token: strings.TrimSpace(r.Header.Get(gateway.HeaderAgentToken))}
	auth := r.Header.Get("Authorization")
	scheme, rest, _ := strings.Cut(auth, " ")
	switch strings.ToLower(scheme) {
	case "basic":
		c.key, c.secret, _ = r.BasicAuth()
	case "bearer":
		if tok := strings.TrimSpace(rest); strings.HasPrefix(tok, gateway.TokenPrefix) && c.token == "" {
			c.token = tok
		}
	case "oauth":
		c.sign = url.Values{}
		for _, part := range strings.Split(rest, ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
			v, err := url.PathUnescape(strings.Trim(v, `"`))
			if err == nil && k != "realm" {
				c.sign.Set(k, v)
			}
		}
	}
	if p.src.Kind == rewind.StoreShopify {
		if t := strings.TrimSpace(r.Header.Get("X-Shopify-Access-Token")); t != "" {
			c.key, c.secret = "", t
		}
		c.sign = nil
		return c
	}
	q := r.URL.Query()
	if s := q.Get("consumer_secret"); s != "" {
		c.key, c.secret = q.Get("consumer_key"), s
	}
	if q.Get("oauth_signature") != "" {
		c.sign = url.Values{}
		for k, v := range q {
			if strings.HasPrefix(k, "oauth_") {
				c.sign[k] = v
			}
		}
	}
	if c.sign != nil {
		c.key, c.secret = c.sign.Get("oauth_consumer_key"), ""
	}
	return c
}

// signedWith checks an OAuth 1.0a signature, which WooCommerce libraries use
// for addresses without encryption.
func signedWith(r *http.Request, sign url.Values, secret string) bool {
	var h func() hash.Hash
	switch strings.ToUpper(sign.Get("oauth_signature_method")) {
	case "HMAC-SHA256":
		h = sha256.New
	case "HMAC-SHA1":
		h = sha1.New
	default:
		return false
	}
	at, err := strconv.ParseInt(sign.Get("oauth_timestamp"), 10, 64)
	if err != nil || time.Since(time.Unix(at, 0)).Abs() > 15*time.Minute {
		return false
	}
	var pairs []string
	add := func(vals url.Values) {
		for k, vs := range vals {
			if k == "oauth_signature" {
				continue
			}
			for _, v := range vs {
				pairs = append(pairs, oauthEscape(k)+"="+oauthEscape(v))
			}
		}
	}
	rest := r.URL.Query()
	for k := range sign {
		rest.Del(k)
	}
	add(rest)
	add(sign)
	sort.Strings(pairs)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := strings.ToLower(r.Host)
	for _, port := range []string{":80", ":443"} {
		if (port == ":80") == (scheme == "http") {
			host = strings.TrimSuffix(host, port)
		}
	}
	got, err := base64.StdEncoding.DecodeString(sign.Get("oauth_signature"))
	if err != nil {
		return false
	}
	for _, path := range []string{r.URL.EscapedPath(), strings.TrimRight(r.URL.EscapedPath(), "/")} {
		base := r.Method + "&" + oauthEscape(scheme+"://"+host+path) + "&" + oauthEscape(strings.Join(pairs, "&"))
		m := hmac.New(h, []byte(secret+"&"))
		m.Write([]byte(base))
		if hmac.Equal(m.Sum(nil), got) {
			return true
		}
	}
	return false
}

// oauthEscape encodes as RFC 5849 section 3.6 asks.
func oauthEscape(s string) string {
	return strings.NewReplacer("+", "%20", "*", "%2A", "%7E", "~").Replace(url.QueryEscape(s))
}
