// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"net"
	"path"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

var (
	pemMark  = regexp.MustCompile(`-----(?:BEGIN|END)[^-\n]*-----`)
	pemField = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// pemBody is the text of a key without the marks around it, the comment
// marks before it and the quotes of the code it stands in. Program code that
// only builds such a block has none.
func pemBody(v string) string {
	v = pemMark.ReplaceAllString(strings.ReplaceAll(strings.ReplaceAll(v, `\r`, ""), `\n`, "\n"), "\n")
	var body strings.Builder
	long := false
	for _, l := range strings.Split(v, "\n") {
		if strings.Contains(l, ":") { // a header such as Proc-Type
			continue
		}
		// The key of an example often stands behind comment marks.
		for _, w := range strings.Fields(strings.TrimLeft(strings.TrimSpace(l), "#*;/ \t")) {
			w = strings.Trim(w, "\"'`,;\\")
			if pemField.MatchString(w) {
				long = long || len(w) >= 30
				body.WriteString(w)
			}
		}
	}
	if !long {
		return ""
	}
	return body.String()
}

// localCertificate names the certificate that belongs to a private key and
// stands in the same file or folder, when it is only good for names that
// mean "this computer" or are reserved for examples.
func localCertificate(rc *runCtx, rel, key string) (file, name string) {
	want := publicPart(key)
	if want == nil {
		return "", ""
	}
	at := []string{rel}
	for _, f := range rc.files {
		if len(at) < 40 && f.Rel != rel && path.Dir(f.Rel) == path.Dir(rel) && f.Size < 64<<10 {
			switch strings.ToLower(path.Ext(f.Rel)) {
			case ".pem", ".crt", ".cer", ".cert":
				at = append(at, f.Rel)
			}
		}
	}
	for _, p := range at {
		b, err := rc.src.text(p)
		if err != nil {
			continue
		}
		for block, rest := pem.Decode(b); block != nil; block, rest = pem.Decode(rest) {
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			if pub, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(want) {
				continue
			}
			names := c.DNSNames
			for _, ip := range c.IPAddresses {
				names = append(names, ip.String())
			}
			if len(names) == 0 {
				names = []string{c.Subject.CommonName}
			}
			for _, n := range names {
				if !localName(n) {
					return "", ""
				}
			}
			return p, names[0]
		}
	}
	return "", ""
}

func publicPart(key string) crypto.PublicKey {
	block, _ := pem.Decode([]byte(key + "\n"))
	if block == nil {
		return nil
	}
	var k any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if s, ok := k.(crypto.Signer); err == nil && ok {
		return s.Public()
	}
	return nil
}

func localName(n string) bool {
	n = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(n, "*."), "."))
	if ip := net.ParseIP(n); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	for _, s := range []string{"localhost", "test", "example", "invalid", "example.com", "example.org", "example.net", "localdomain"} {
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	return false
}

// localKey weighs a private key whose certificate is only for this computer.
func (m *secretMatch) localKey(rc *runCtx, rel, v string) {
	if m.rule.ID != "secrets.private-key" || m.severity == core.SevLow {
		return
	}
	if file, name := localCertificate(rc, rel, v); file != "" {
		m.label, m.severity = core.LabelLead, core.SevLow
		m.note = strings.TrimSpace(m.note + " Its certificate (" + file + ") is only for " + name + ", so it looks like a key for tests on one computer. Do not use it anywhere else, and do not tell a computer to trust that certificate.")
	}
}
