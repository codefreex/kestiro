// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package crypto lists the cryptography a project uses (algorithm, key
// size or mode, call site), sorts each use into "broken today", "breakable
// by a future quantum computer" or "fine", and writes the list as a
// CycloneDX 1.6 cryptography bill of materials (CBOM).
//
// Detection reads source lines with patterns for Go, Python, JavaScript and
// TypeScript, Java and Kotlin, C# and C/C++ (OpenSSL). It never runs code.
package crypto

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Class is how risky an algorithm is.
type Class string

const (
	// ClassWeak is broken or too weak against today's computers.
	ClassWeak Class = "weak"
	// ClassQuantum is fine today but breakable by a large quantum computer.
	ClassQuantum Class = "quantum_vulnerable"
	// ClassOK is fine, including against known quantum attacks.
	ClassOK Class = "ok"
)

// Use is one place an algorithm is used.
type Use struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
}

// Asset is one algorithm (with its parameter) and every place it is used.
type Asset struct {
	Name      string   `json:"name"` // RSA-2048, AES-128-GCM, SHA-1
	Family    string   `json:"family"`
	Primitive string   `json:"primitive"`
	Parameter string   `json:"parameter,omitempty"`
	Mode      string   `json:"mode,omitempty"`
	Functions []string `json:"functions"`
	Classical int      `json:"classical_security_bits"`
	Quantum   int      `json:"nist_quantum_level"`
	Class     Class    `json:"class"`
	Why       string   `json:"why"`
	OID       string   `json:"oid,omitempty"`
	Uses      []Use    `json:"uses"`
}

// Inventory is every crypto asset in a project.
type Inventory struct {
	Root    string  `json:"root"`
	Files   int     `json:"files_read"`
	Assets  []Asset `json:"assets"`
	Weak    int     `json:"weak"`
	Quantum int     `json:"quantum_vulnerable"`
}

type rule struct {
	re     *regexp.Regexp
	family string
	// size returns the parameter from the match (key bits, curve).
	size func(m []string) string
	mode func(line string) string
}

func group(i int) func(m []string) string {
	return func(m []string) string {
		if i < len(m) {
			return m[i]
		}
		return ""
	}
}

func modeOf(line string) string {
	l := strings.ToLower(line)
	for _, m := range []string{"gcm", "ecb", "cbc", "ctr", "cfb", "ofb", "ccm"} {
		if strings.Contains(l, "mode_"+m) || strings.Contains(l, "/"+m) || strings.Contains(l, "-"+m) || strings.Contains(l, "new"+m) || strings.Contains(l, "."+m) {
			return m
		}
	}
	return ""
}

var rules = []rule{
	{re: regexp.MustCompile(`\bmd5\.(?:New|Sum)\b|hashlib\.md5\b|createHash\(\s*['"]md5['"]|getInstance\(\s*"MD5"|\bMD5\.Create\b|\bMD5_Init\b|EVP_md5\b`), family: "MD5"},
	{re: regexp.MustCompile(`\bsha1\.(?:New|Sum)\b|hashlib\.sha1\b|createHash\(\s*['"]sha1['"]|getInstance\(\s*"SHA-?1"|\bSHA1\.Create\b|\bSHA1_Init\b|EVP_sha1\b`), family: "SHA-1"},
	{re: regexp.MustCompile(`\bsha256\.(?:New|Sum256)\b|hashlib\.sha256\b|createHash\(\s*['"]sha256['"]|getInstance\(\s*"SHA-256"|\bSHA256\.Create\b|EVP_sha256\b`), family: "SHA-256"},
	{re: regexp.MustCompile(`\bsha512\.(?:New|Sum512)\b|hashlib\.sha512\b|createHash\(\s*['"]sha512['"]|getInstance\(\s*"SHA-512"|EVP_sha512\b`), family: "SHA-512"},
	{re: regexp.MustCompile(`\bdes\.NewTripleDESCipher\b|DES3\.new\b|"DESede|des-ede3|TripleDES`), family: "3DES"},
	{re: regexp.MustCompile(`\bdes\.NewCipher\b|\bDES\.new\b|getInstance\(\s*"DES[/"]|createCipheriv\(\s*['"]des-(?:cbc|ecb)`), family: "DES", mode: modeOf},
	{re: regexp.MustCompile(`\brc4\.NewCipher\b|\bARC4\.new\b|"RC4"|createCipheriv\(\s*['"]rc4`), family: "RC4"},
	{re: regexp.MustCompile(`\baes\.NewCipher\b|\bAES\.new\b|getInstance\(\s*"AES|createCipheriv\(\s*['"]aes-(\d+)|\bAes\.Create\b|EVP_aes_(\d+)_|algorithms\.AES\b`), family: "AES",
		size: func(m []string) string {
			for _, g := range m[1:] {
				if g != "" {
					return g
				}
			}
			return ""
		}, mode: modeOf},
	{re: regexp.MustCompile(`\brsa\.GenerateKey\([^,]+,\s*(\d+)|RSA\.generate\(\s*(\d+)|modulusLength:\s*(\d+)|generate_private_key\(\s*public_exponent=\d+,\s*key_size=(\d+)|KeyPairGenerator\.getInstance\(\s*"RSA"|\bRSA_generate_key(?:_ex)?\b|RSA\.Create\(\s*(\d+)?`), family: "RSA",
		size: func(m []string) string {
			for _, g := range m[1:] {
				if g != "" {
					return g
				}
			}
			return ""
		}},
	{re: regexp.MustCompile(`\becdsa\.GenerateKey\(\s*elliptic\.(P\d+)|ec\.generate_private_key\(\s*ec\.(SECP\d+R1)|namedCurve:\s*['"](P-\d+)|KeyPairGenerator\.getInstance\(\s*"EC"|ECDsa\.Create`), family: "ECDSA", size: func(m []string) string {
		for _, g := range m[1:] {
			if g != "" {
				return normCurve(g)
			}
		}
		return ""
	}},
	{re: regexp.MustCompile(`\becdh\.(P\d+|X25519)\(\)|X25519PrivateKey|ECDH\.Create|createECDH\(`), family: "ECDH", size: func(m []string) string {
		if len(m) > 1 && m[1] != "" {
			return normCurve(m[1])
		}
		return ""
	}},
	{re: regexp.MustCompile(`\bed25519\.GenerateKey\b|Ed25519PrivateKey|generateKeyPairSync\(\s*['"]ed25519`), family: "Ed25519"},
	{re: regexp.MustCompile(`\bdsa\.GenerateKey\b|dsa\.generate_private_key\b|getInstance\(\s*"DSA"`), family: "DSA"},
	{re: regexp.MustCompile(`\bdh\.generate_parameters\b|createDiffieHellman\(|DH_generate_parameters`), family: "DH"},
	{re: regexp.MustCompile(`\bmlkem\.GenerateKey(512|768|1024)\b|ML-KEM-(512|768|1024)|Kyber(512|768|1024)`), family: "ML-KEM", size: func(m []string) string {
		for _, g := range m[1:] {
			if g != "" {
				return g
			}
		}
		return "768"
	}},
}

func normCurve(c string) string {
	c = strings.ToUpper(strings.ReplaceAll(c, "-", ""))
	switch c {
	case "SECP256R1", "P256":
		return "P-256"
	case "SECP384R1", "P384":
		return "P-384"
	case "SECP521R1", "P521":
		return "P-521"
	case "X25519":
		return "X25519"
	}
	return c
}

var srcExts = map[string]bool{".go": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
	".java": true, ".kt": true, ".cs": true, ".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true, ".rb": true, ".php": true, ".rs": true}

// Scan builds the inventory of root.
func Scan(root string) (*Inventory, error) {
	inv := &Inventory{Root: root}
	byKey := map[string]*Asset{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			n := d.Name()
			if p != root && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "vendor" || n == "dist" || n == "build" || n == "target" || n == "testdata") {
				return fs.SkipDir
			}
			return nil
		}
		if !srcExts[strings.ToLower(filepath.Ext(p))] || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 2<<20 {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		inv.Files++
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		n := 0
		for sc.Scan() {
			n++
			line := sc.Text()
			if len(line) > 2000 {
				continue
			}
			for _, r := range rules {
				m := r.re.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				a := describe(r, m, line)
				key := a.Name
				if prev, ok := byKey[key]; ok {
					if len(prev.Uses) < 100 {
						prev.Uses = append(prev.Uses, Use{File: rel, Line: n, Snippet: clip(strings.TrimSpace(line), 160)})
					}
					continue
				}
				a.Uses = []Use{{File: rel, Line: n, Snippet: clip(strings.TrimSpace(line), 160)}}
				byKey[key] = &a
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, a := range byKey {
		inv.Assets = append(inv.Assets, *a)
		switch a.Class {
		case ClassWeak:
			inv.Weak++
		case ClassQuantum:
			inv.Quantum++
		}
	}
	rank := map[Class]int{ClassWeak: 0, ClassQuantum: 1, ClassOK: 2}
	sort.Slice(inv.Assets, func(i, j int) bool {
		a, b := inv.Assets[i], inv.Assets[j]
		if rank[a.Class] != rank[b.Class] {
			return rank[a.Class] < rank[b.Class]
		}
		return a.Name < b.Name
	})
	return inv, nil
}

// describe fills an asset's properties from a match.
func describe(r rule, m []string, line string) Asset {
	a := Asset{Family: r.family}
	if r.size != nil {
		a.Parameter = r.size(m)
	}
	if r.mode != nil {
		a.Mode = r.mode(line)
	}
	switch r.family {
	case "MD5":
		a.Primitive, a.Functions, a.Classical, a.Class, a.OID = "hash", []string{"digest"}, 0, ClassWeak, "1.2.840.113549.2.5"
		a.Why = "MD5 collisions can be made in seconds."
	case "SHA-1":
		a.Primitive, a.Functions, a.Classical, a.Class, a.OID = "hash", []string{"digest"}, 63, ClassWeak, "1.3.14.3.2.26"
		a.Why = "SHA-1 collisions have been made in practice."
	case "SHA-256":
		a.Primitive, a.Functions, a.Classical, a.Quantum, a.Class, a.OID = "hash", []string{"digest"}, 128, 2, ClassOK, "2.16.840.1.101.3.4.2.1"
		a.Why = "Fine, including against known quantum attacks."
	case "SHA-512":
		a.Primitive, a.Functions, a.Classical, a.Quantum, a.Class, a.OID = "hash", []string{"digest"}, 256, 5, ClassOK, "2.16.840.1.101.3.4.2.3"
		a.Why = "Fine, including against known quantum attacks."
	case "DES":
		a.Primitive, a.Functions, a.Classical, a.Class = "block-cipher", []string{"encrypt", "decrypt"}, 56, ClassWeak
		a.Why = "A 56-bit key can be found by brute force."
	case "3DES":
		a.Primitive, a.Functions, a.Classical, a.Class = "block-cipher", []string{"encrypt", "decrypt"}, 112, ClassWeak
		a.Why = "Its 64-bit blocks leak data after a few gigabytes (Sweet32) and it is withdrawn."
	case "RC4":
		a.Primitive, a.Functions, a.Classical, a.Class = "stream-cipher", []string{"encrypt", "decrypt"}, 0, ClassWeak
		a.Why = "RC4 output is biased and its encryption can be recovered."
	case "AES":
		a.Primitive, a.Functions = "block-cipher", []string{"encrypt", "decrypt"}
		if a.Mode == "gcm" || a.Mode == "ccm" {
			a.Primitive = "ae"
		}
		bits, _ := strconv.Atoi(a.Parameter)
		switch bits {
		case 256:
			a.Classical, a.Quantum = 256, 5
		case 192:
			a.Classical, a.Quantum = 192, 3
		default:
			a.Classical, a.Quantum = 128, 1
		}
		a.Class, a.Why = ClassOK, "Fine; a quantum computer only halves its strength."
		if a.Mode == "ecb" {
			a.Class, a.Why = ClassWeak, "ECB mode encrypts equal blocks to equal output, so patterns in the data show through."
		}
	case "RSA":
		a.Primitive, a.Functions, a.OID = "pke", []string{"keygen", "encrypt", "decrypt", "sign", "verify"}, "1.2.840.113549.1.1.1"
		bits, _ := strconv.Atoi(a.Parameter)
		a.Classical = rsaBits(bits)
		a.Class, a.Why = ClassQuantum, "RSA can be broken by a large quantum computer; plan a move to ML-KEM or ML-DSA."
		if bits > 0 && bits < 2048 {
			a.Class, a.Why = ClassWeak, fmt.Sprintf("A %d-bit RSA key is too short today; use at least 3072 bits, and plan a move to post-quantum algorithms.", bits)
		}
	case "ECDSA":
		a.Primitive, a.Functions, a.Classical, a.Class, a.OID = "signature", []string{"keygen", "sign", "verify"}, curveBits(a.Parameter), ClassQuantum, "1.2.840.10045.2.1"
		a.Why = "Elliptic-curve signatures can be broken by a large quantum computer; plan a move to ML-DSA."
	case "ECDH":
		a.Primitive, a.Functions, a.Classical, a.Class = "key-agree", []string{"keygen", "keyderive"}, curveBits(a.Parameter), ClassQuantum
		a.Why = "Elliptic-curve key agreement can be broken by a large quantum computer; plan a move to ML-KEM (or a hybrid)."
	case "Ed25519":
		a.Primitive, a.Functions, a.Classical, a.Class, a.OID = "signature", []string{"keygen", "sign", "verify"}, 128, ClassQuantum, "1.3.101.112"
		a.Why = "Ed25519 can be broken by a large quantum computer; plan a move to ML-DSA."
	case "DSA":
		a.Primitive, a.Functions, a.Classical, a.Class = "signature", []string{"keygen", "sign", "verify"}, 112, ClassWeak
		a.Why = "DSA is withdrawn from current standards and breakable by a quantum computer."
	case "DH":
		a.Primitive, a.Functions, a.Classical, a.Class = "key-agree", []string{"keygen", "keyderive"}, 112, ClassQuantum
		a.Why = "Finite-field Diffie-Hellman can be broken by a large quantum computer."
	case "ML-KEM":
		a.Primitive, a.Functions, a.Class = "kem", []string{"keygen", "encapsulate", "decapsulate"}, ClassOK
		switch a.Parameter {
		case "512":
			a.Classical, a.Quantum = 128, 1
		case "1024":
			a.Classical, a.Quantum = 256, 5
		default:
			a.Classical, a.Quantum = 192, 3
		}
		a.Why = "A post-quantum key exchange standard (FIPS 203)."
	}
	a.Name = a.Family
	if a.Parameter != "" {
		a.Name += "-" + a.Parameter
	}
	if a.Mode != "" {
		a.Name += "-" + strings.ToUpper(a.Mode)
	}
	return a
}

func rsaBits(n int) int {
	switch {
	case n >= 15360:
		return 256
	case n >= 7680:
		return 192
	case n >= 3072:
		return 128
	case n >= 2048:
		return 112
	case n > 0:
		return 80
	}
	return 0
}

func curveBits(c string) int {
	switch c {
	case "P-384":
		return 192
	case "P-521":
		return 256
	}
	return 128
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---------------------------------------------------------------- CBOM

// CBOM document types (CycloneDX 1.6, the fields Kestiro writes).
type (
	bomTool struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	bomComponent struct {
		Type   string `json:"type"`
		BOMRef string `json:"bom-ref"`
		Name   string `json:"name"`
	}
	occurrence struct {
		Location string `json:"location"`
		Line     int    `json:"line,omitempty"`
		Context  string `json:"additionalContext,omitempty"`
	}
	algorithmProps struct {
		Primitive              string   `json:"primitive"`
		ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
		Mode                   string   `json:"mode,omitempty"`
		ExecutionEnvironment   string   `json:"executionEnvironment"`
		ImplementationPlatform string   `json:"implementationPlatform"`
		CryptoFunctions        []string `json:"cryptoFunctions"`
		ClassicalSecurityLevel int      `json:"classicalSecurityLevel"`
		NISTQuantumLevel       int      `json:"nistQuantumSecurityLevel"`
	}
	cryptoProps struct {
		AssetType           string         `json:"assetType"`
		AlgorithmProperties algorithmProps `json:"algorithmProperties"`
		OID                 string         `json:"oid,omitempty"`
	}
	property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	cryptoComponent struct {
		Type             string      `json:"type"`
		BOMRef           string      `json:"bom-ref"`
		Name             string      `json:"name"`
		CryptoProperties cryptoProps `json:"cryptoProperties"`
		Evidence         struct {
			Occurrences []occurrence `json:"occurrences"`
		} `json:"evidence"`
		Properties []property `json:"properties"`
	}
	// BOM is the CBOM document.
	BOM struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Version      int    `json:"version"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
			Tools     struct {
				Components []bomTool `json:"components"`
			} `json:"tools"`
			Component bomComponent `json:"component"`
		} `json:"metadata"`
		Components []cryptoComponent `json:"components"`
	}
)

func uuid4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// CBOM builds the CycloneDX 1.6 document for an inventory.
func CBOM(inv *Inventory, project, toolVersion string, now time.Time) *BOM {
	b := &BOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + uuid4(), Version: 1, Components: []cryptoComponent{}}
	b.Metadata.Timestamp = now.UTC().Format(time.RFC3339)
	b.Metadata.Tools.Components = []bomTool{{Type: "application", Name: "kestiro", Version: toolVersion}}
	if project == "" {
		project = filepath.Base(inv.Root)
	}
	b.Metadata.Component = bomComponent{Type: "application", BOMRef: "project", Name: project}
	for _, a := range inv.Assets {
		c := cryptoComponent{Type: "cryptographic-asset", BOMRef: "crypto/algorithm/" + strings.ToLower(a.Name), Name: a.Name}
		c.CryptoProperties = cryptoProps{AssetType: "algorithm", OID: a.OID, AlgorithmProperties: algorithmProps{
			Primitive: a.Primitive, ParameterSetIdentifier: a.Parameter, Mode: a.Mode, ExecutionEnvironment: "software-plain-ram",
			ImplementationPlatform: "generic", CryptoFunctions: a.Functions, ClassicalSecurityLevel: a.Classical, NISTQuantumLevel: a.Quantum}}
		for _, u := range a.Uses {
			c.Evidence.Occurrences = append(c.Evidence.Occurrences, occurrence{Location: u.File, Line: u.Line, Context: u.Snippet})
		}
		c.Properties = []property{{Name: "kestiro:class", Value: string(a.Class)}, {Name: "kestiro:why", Value: a.Why}}
		b.Components = append(b.Components, c)
	}
	return b
}

// WriteCBOM writes the document as indented JSON.
func WriteCBOM(w io.Writer, b *BOM) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}
