// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package crypto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func cryptoProject(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"auth/token.go": `package auth
import ("crypto/md5"; "crypto/rsa"; "crypto/rand"; "crypto/ecdsa"; "crypto/elliptic"; "crypto/aes"; "crypto/cipher")
func a() { h := md5.New(); _ = h }
func b() { k, _ := rsa.GenerateKey(rand.Reader, 1024); _ = k }
func c() { k, _ := rsa.GenerateKey(rand.Reader, 3072); _ = k }
func d() { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); _ = k }
func e(key []byte) { b, _ := aes.NewCipher(key); g, _ := cipher.NewGCM(b); _ = g }
`,
		"tools/sign.py":           "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nimport hashlib\nhashlib.sha256(b'x')\n",
		"web/crypt.js":            "const c = crypto.createCipheriv('aes-256-ecb', key, null)\nconst h = crypto.createHash('sha1')\n",
		"pq/kem.go":               "package pq\nimport \"crypto/mlkem\"\nfunc f() { k, _ := mlkem.GenerateKey768(); _ = k }\n",
		"node_modules/x/index.js": "crypto.createHash('md5')\n",
	}
	for p, c := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o700)
		os.WriteFile(full, []byte(c), 0o600)
	}
	return root
}

func TestCrypto_InventoryAndClasses(t *testing.T) {
	inv, err := Scan(cryptoProject(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Class{}
	for _, a := range inv.Assets {
		got[a.Name] = a.Class
	}
	want := map[string]Class{
		"MD5": ClassWeak, "RSA-1024": ClassWeak, "RSA-3072": ClassQuantum, "RSA-2048": ClassQuantum, "ECDSA-P-256": ClassQuantum,
		"AES-GCM": ClassOK, "AES-256-ECB": ClassWeak, "SHA-1": ClassWeak, "SHA-256": ClassOK, "ML-KEM-768": ClassOK,
	}
	for name, c := range want {
		if got[name] != c {
			t.Errorf("%s: class %q, want %q (all: %v)", name, got[name], c, got)
		}
	}
	for _, a := range inv.Assets {
		for _, u := range a.Uses {
			if strings.HasPrefix(u.File, "node_modules") {
				t.Error("node_modules was read")
			}
		}
	}
	if inv.Weak != 4 || inv.Assets[0].Class != ClassWeak {
		t.Errorf("weak %d, first %+v", inv.Weak, inv.Assets[0])
	}
}

// CycloneDX 1.6 enumerations for the fields Kestiro writes, from the
// bom-1.6 JSON schema (cryptoProperties and evidence.occurrences).
var (
	assetTypes  = set("algorithm", "certificate", "protocol", "related-crypto-material")
	primitives  = set("drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown")
	modes       = set("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown")
	functions   = set("generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify", "encapsulate", "decapsulate", "other", "unknown")
	environment = set("software-plain-ram", "software-encrypted-ram", "software-tee", "hardware", "other", "unknown")
	platforms   = set("generic", "x86_32", "x86_64", "armv7-a", "armv7-m", "armv8-a", "armv8-m", "armv9-a", "armv9-m", "s390x", "ppc64", "ppc64le", "other", "unknown")
	compTypes   = set("application", "framework", "library", "container", "platform", "operating-system", "device", "device-driver", "firmware", "file",
		"machine-learning-model", "data", "cryptographic-asset")
	serialRe = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	oidRe    = regexp.MustCompile(`^([0-2])((\.0)|(\.[1-9][0-9]*))*$`)
)

func set(v ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range v {
		m[x] = true
	}
	return m
}

// validateCycloneDX16 checks a CBOM against the CycloneDX 1.6 schema rules
// for every field Kestiro writes: required fields, types, enumerations,
// formats and unique bom-refs. Unknown top-level fields are rejected, as
// the schema does (additionalProperties: false).
func validateCycloneDX16(doc map[string]any) []string {
	var errs []string
	fail := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	allowedTop := set("$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "services",
		"externalReferences", "dependencies", "compositions", "properties", "vulnerabilities", "annotations", "formulation", "declarations", "definitions", "signature")
	for k := range doc {
		if !allowedTop[k] {
			fail("unknown top-level field %q", k)
		}
	}
	if doc["bomFormat"] != "CycloneDX" {
		fail("bomFormat must be CycloneDX")
	}
	if doc["specVersion"] != "1.6" {
		fail("specVersion must be 1.6")
	}
	if s, _ := doc["serialNumber"].(string); !serialRe.MatchString(s) {
		fail("serialNumber %q is not a urn:uuid", s)
	}
	if v, ok := doc["version"].(float64); !ok || v < 1 || v != float64(int(v)) {
		fail("version must be an integer >= 1")
	}
	meta, _ := doc["metadata"].(map[string]any)
	if ts, _ := meta["timestamp"].(string); ts == "" {
		fail("metadata.timestamp is missing")
	} else if _, err := time.Parse(time.RFC3339, ts); err != nil {
		fail("metadata.timestamp is not date-time: %v", err)
	}
	refs := map[string]bool{}
	checkComp := func(c map[string]any, at string) {
		typ, _ := c["type"].(string)
		name, _ := c["name"].(string)
		if !compTypes[typ] || name == "" {
			fail("%s: type %q and a name are required", at, typ)
		}
		if r, ok := c["bom-ref"].(string); ok {
			if refs[r] {
				fail("%s: bom-ref %q is not unique", at, r)
			}
			refs[r] = true
		}
	}
	if mc, ok := meta["component"].(map[string]any); ok {
		checkComp(mc, "metadata.component")
	}
	comps, _ := doc["components"].([]any)
	for i, cv := range comps {
		at := fmt.Sprintf("components[%d]", i)
		c, _ := cv.(map[string]any)
		checkComp(c, at)
		cp, ok := c["cryptoProperties"].(map[string]any)
		if !ok {
			fail("%s: cryptographic assets carry cryptoProperties", at)
			continue
		}
		if !assetTypes[fmt.Sprint(cp["assetType"])] {
			fail("%s: assetType %v", at, cp["assetType"])
		}
		if oid, ok := cp["oid"].(string); ok && !oidRe.MatchString(oid) {
			fail("%s: oid %q", at, oid)
		}
		ap, _ := cp["algorithmProperties"].(map[string]any)
		if !primitives[fmt.Sprint(ap["primitive"])] {
			fail("%s: primitive %v", at, ap["primitive"])
		}
		if m, ok := ap["mode"]; ok && !modes[fmt.Sprint(m)] {
			fail("%s: mode %v", at, m)
		}
		if !environment[fmt.Sprint(ap["executionEnvironment"])] || !platforms[fmt.Sprint(ap["implementationPlatform"])] {
			fail("%s: environment or platform not in the enumeration", at)
		}
		fns, _ := ap["cryptoFunctions"].([]any)
		for _, f := range fns {
			if !functions[fmt.Sprint(f)] {
				fail("%s: cryptoFunction %v", at, f)
			}
		}
		if v, ok := ap["classicalSecurityLevel"].(float64); !ok || v < 0 || v != float64(int(v)) {
			fail("%s: classicalSecurityLevel must be an integer >= 0", at)
		}
		if v, ok := ap["nistQuantumSecurityLevel"].(float64); !ok || v < 0 || v > 6 || v != float64(int(v)) {
			fail("%s: nistQuantumSecurityLevel must be an integer 0..6", at)
		}
		ev, _ := c["evidence"].(map[string]any)
		occ, _ := ev["occurrences"].([]any)
		for j, ov := range occ {
			o, _ := ov.(map[string]any)
			if loc, _ := o["location"].(string); loc == "" {
				fail("%s.evidence.occurrences[%d]: location is required", at, j)
			}
			if l, ok := o["line"]; ok {
				if v, ok := l.(float64); !ok || v < 0 {
					fail("%s.evidence.occurrences[%d]: line must be an integer >= 0", at, j)
				}
			}
			for k := range o {
				if !set("bom-ref", "location", "line", "offset", "symbol", "additionalContext")[k] {
					fail("%s.evidence.occurrences[%d]: unknown field %q", at, j, k)
				}
			}
		}
		for _, pv := range c["properties"].([]any) {
			p, _ := pv.(map[string]any)
			if _, ok := p["name"].(string); !ok {
				fail("%s: property without a name", at)
			}
		}
	}
	return errs
}

func TestREQ_WP3_CBOMValidatesAgainstCycloneDX16(t *testing.T) {
	inv, err := Scan(cryptoProject(t))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, CBOM(inv, "demo", "0.1.0", time.Now())); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, e := range validateCycloneDX16(doc) {
		t.Error(e)
	}
	if n := len(doc["components"].([]any)); n != len(inv.Assets) || n < 8 {
		t.Fatalf("%d components for %d assets", n, len(inv.Assets))
	}
	// The validator itself rejects a bad document.
	doc["specVersion"] = "1.5"
	doc["components"].([]any)[0].(map[string]any)["cryptoProperties"].(map[string]any)["assetType"] = "cipher"
	if errs := validateCycloneDX16(doc); len(errs) != 2 {
		t.Fatalf("a broken document gave %v", errs)
	}
}
