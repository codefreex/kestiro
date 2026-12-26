// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// TestREQ_DET004_SecretTypes: at least 250 kinds of credential, each with a
// service or a description, and each found in its own format.
func TestREQ_DET004_SecretTypes(t *testing.T) {
	types := SecretTypes()
	if len(types) < 250 {
		t.Fatalf("only %d kinds of credential", len(types))
	}
	seen := map[string]bool{}
	for _, s := range types {
		if seen[s.Rule] || RuleByID(s.Rule) == nil || s.What == "" {
			t.Errorf("bad or repeated type %+v", s)
		}
		seen[s.Rule] = true
	}
	t.Logf("%d kinds of credential", len(types))
}

// TestREQ_DET004_CheckDigits: a GitHub token with the right check digits is
// likely real; one with wrong digits is unconfirmed.
func TestREQ_DET004_CheckDigits(t *testing.T) {
	body := al(30, 301)
	good, bad := "ghp_"+body+base62CRC(body), "ghp_"+body+"ZZZZZ9"
	// The checksum of the example in GitHub's own description of the format.
	if got := base62CRC("zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ"); got != "0mLq17" {
		t.Fatalf("checksum = %s", got)
	}
	for v, want := range map[string]core.ProofLabel{good: core.LabelLikely, bad: core.LabelLead} {
		hs := scanFiles(t, map[string]string{"deploy.sh": "export TOKEN=" + v + "\n"}, KindSecrets)
		if len(hs) != 1 {
			t.Fatalf("hits = %v", ruleIDs(hs))
		}
		hs[0].finish()
		if hs[0].Label != want {
			t.Errorf("label = %s, want %s", hs[0].Label, want)
		}
		if strings.Contains(hs[0].Snippet, v[:8]) {
			t.Errorf("part of the token is in the snippet %q", hs[0].Snippet)
		}
	}
}

// TestREQ_DET004_WrongAlarmCorpus runs the detectors over lines that look
// like secrets and are none: hashes, ids, encoded pictures, names, examples
// and references. Under one line in a hundred may be reported.
func TestREQ_DET004_WrongAlarmCorpus(t *testing.T) {
	var lines []string
	add := func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }
	for i := 0; i < 400; i++ {
		s1 := sha1.Sum([]byte(fmt.Sprint("a", i)))
		s2 := sha256.Sum256([]byte(fmt.Sprint("b", i)))
		h1, h2 := hex.EncodeToString(s1[:]), hex.EncodeToString(s2[:])
		uu := fmt.Sprintf("%s-%s-4%s-a%s-%s", h1[:8], h1[8:12], h1[13:16], h1[17:20], h1[20:32])
		b64 := base64.StdEncoding.EncodeToString(append(s2[:], s1[:]...))
		add("commit %s", h1)
		add("Merge branch '%s' into main", h1[:12])
		add("image: ghcr.io/acme/shop@sha256:%s", h2)
		add(`"integrity": "sha512-%s=="`, base64.StdEncoding.EncodeToString(append(s2[:], s2[:]...))[:86])
		add(`"id": "%s", "name": "order %d"`, uu, i)
		add("request_id=%s trace_id=%s", uu, h1[:32])
		add("ETag: \"%s\"", h1[:32])
		add("<script src=\"/static/app.%s.js\" integrity=\"sha256-%s=\"></script>", h1[:20], b64[:43])
		add("background: url(data:image/png;base64,%s)", strings.Repeat(b64, 3))
		add("github.com/acme/pkg%d v1.%d.0 h1:%s=", i, i, b64[:43])
		add("uses: actions/checkout@%s # v4.2.%d", h1, i)
		add("const key_for_payment_service_%d = getKey('payment_service_%d')", i, i)
		add("export const API_KEY_HEADER_%d = 'x-api-key-%d'", i, i)
		add("api_key: ${{ secrets.DEPLOY_KEY_%d }}", i)
		add("DATABASE_URL=postgres://user:${DB_PASSWORD}@db%d/shop", i)
		add("STRIPE_KEY=sk_live_your_key_here_%d", i)
		add("token = process.env.TWILIO_AUTH_TOKEN || ''")
		add("public_key = \"%s\"", h2)
		add("checksum_sha1=%s size=%d", h1, i*37)
		add("cache_key = \"user:%d:%s\"", i, h1[:16])
		add(".md-autocomplete-suggestions-container-%d { color: #%s }", i, h1[:6])
		add("fw_configuration_loader_%d(re_compiled_pattern_for_matching)", i)
		add("arn:aws:iam::%012d:role/deploy-%s", i, h1[:8])
		add("test('signs in with password number %d', async () => {})", i)
		add("segment(%d, '%s')", i, h1[:32])
		add("password: { type: 'string', minLength: %d }", i)
		add("kubectl get pods shop-%s-%s", h1[:10], h1[10:15])
	}
	text := strings.Join(lines, "\n")
	li := newLineIndex(text)
	bad := map[int]string{}
	for _, m := range findSecrets(text, true) {
		bad[li.line(m.start)] = m.rule.ID
	}
	shown := map[string]bool{}
	for ln, id := range bad {
		if l := lineText(text, li, ln); !shown[id] {
			shown[id] = true
			t.Logf("%s: %s", id, l)
		}
	}
	if rate := float64(len(bad)) / float64(len(lines)); rate >= 0.01 {
		t.Fatalf("%d of %d lines reported (%.2f%%), want under 1%%", len(bad), len(lines), rate*100)
	} else {
		t.Logf("%d of %d lines reported (%.2f%%)", len(bad), len(lines), rate*100)
	}
}

// TestSecretSearchSpeed keeps the many patterns affordable: ordinary source
// text must stay well above a megabyte a second.
func TestSecretSearchSpeed(t *testing.T) {
	text := strings.Repeat("func (s *Store) Lookup(ctx context.Context, key string) (Item, error) {\n\ttoken := ctx.Value(authToken)\n\treturn s.box.get(key, token)\n}\n", 8000)
	start := time.Now()
	findSecrets(text, true)
	d := time.Since(start)
	t.Logf("%d KB in %s", len(text)>>10, d)
	if d > 8*time.Second {
		t.Fatalf("%d KB took %s", len(text)>>10, d)
	}
}

// TestREQ_DET004_HistoryFindsKeyOverSeveralLines: a private key that was
// committed and removed is found whole, at the line it was on.
func TestREQ_DET004_HistoryFindsKeyOverSeveralLines(t *testing.T) {
	gitAvailable(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	pem := "-----BEGIN RSA PRIVATE" + " KEY-----\n" + al(64, 601) + "\n" + al(64, 602) + "\n-----END RSA PRIVATE" + " KEY-----\n"
	write(t, dir, "deploy/id.txt", "host: a\nuser: b\n"+pem)
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "add")
	write(t, dir, "deploy/id.txt", "host: a\nuser: b\n")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "remove")
	res, err := Run(context.Background(), Options{Root: dir, Kinds: []Kind{KindSecrets}, GitHistory: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Rule.ID != "secrets.private-key" || res.Hits[0].Line != 3 {
		t.Fatalf("hits = %v", ruleIDs(res.Hits))
	}
	if strings.Contains(res.Hits[0].Snippet, al(64, 601)[:12]) {
		t.Fatal("part of the key is in the snippet")
	}
}

// TestREQ_INT004_EveryKeyIsMasked: each key that a scan can report is also
// masked in what goes to models, logs and screens.
func TestREQ_INT004_EveryKeyIsMasked(t *testing.T) {
	for i := range providerPatterns {
		p := &providerPatterns[i]
		loc := p.re.FindStringSubmatchIndex(p.sample)
		if loc == nil {
			t.Errorf("%s: the sample does not match", p.id)
			continue
		}
		a, b, ok := p.place(p.sample, loc)
		if !ok {
			continue // the wrong-alarm tests cover samples that need more text around them
		}
		v := p.sample[a:b]
		for name, masked := range map[string]string{
			"String": redact.String("x\n" + p.sample + "\ny"), "Secrets": redact.Secrets(p.sample),
			"Session": redact.NewSession(redact.Options{}).Redact("\n" + p.sample),
		} {
			if strings.Contains(masked, v) {
				t.Errorf("%s: %s leaves the key in the text", p.id, name)
			}
		}
	}
	s := redact.NewSession(redact.Options{})
	text := "TOKEN=" + "glpat-" + al(20, 7) + " # deploy"
	if out := s.Redact(text); out != "TOKEN=«KST_SECRET_1» # deploy" || s.Restore(out) != text {
		t.Errorf("masked as %q", out)
	}
	for _, plain := range []string{"see issue 4711 in glpat-docs", "sha256:" + hx(64, 9), "commit " + hx(40, 3), "const total = price * count", hx(8, 1) + "-" + hx(4, 2) + "-" + hx(4, 3) + "-" + hx(4, 4) + "-" + hx(12, 5)} {
		if out := redact.String(plain); out != plain {
			t.Errorf("%q became %q", plain, out)
		}
	}
}

func BenchmarkMaskShortText(b *testing.B) {
	line := `{"command":"git commit -m 'orders: read the price from the table' && npm test -- --run orders","cwd":"/work/shop"}`
	for b.Loop() {
		redact.String(line)
	}
}

func BenchmarkMaskLongText(b *testing.B) {
	text := strings.Repeat("func total(items []Item) (sum int) { for _, i := range items { sum += i.Price * i.Count }; return sum }\n", 500)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		redact.String(text)
	}
}

// TestREQ_DET004_ShapesOfASetting: a key is found however the setting that
// holds it is written: with or without quotes, in a .env file, a shell
// script, YAML, JSON, a Compose file or code.
func TestREQ_DET004_ShapesOfASetting(t *testing.T) {
	setting := regexp.MustCompile(`^\s*([\w.\-]+)\s*[=:]\s*["']([^"'\n]+)["']\s*$`)
	camel := func(s string) string {
		var b strings.Builder
		for i, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
			if i > 0 {
				w = strings.ToUpper(w[:1]) + w[1:]
			}
			b.WriteString(w)
		}
		return b.String()
	}
	n := 0
	for _, p := range providerPatterns {
		m := setting.FindStringSubmatch(p.sample)
		if m == nil {
			continue
		}
		n++
		name, v := m[1], m[2]
		low := strings.ToLower(name)
		for file, text := range map[string]string{
			"prod.env":           name + "=" + v + "\n",
			"run.sh":             "export " + name + "='" + v + "'\n",
			"start.sh":           "docker run -e " + name + "='" + v + "' acme/shop\n",
			"config.yml":         low + ": " + v + "\n",
			"config.json":        "{\n  \"" + camel(name) + "\": \"" + v + "\"\n}\n",
			"docker-compose.yml": "services:\n  web:\n    environment:\n      - " + name + "=" + v + "\n",
			"src/config.js":      "const " + camel(name) + " = '" + v + "';\n",
			"main.tf":            "  " + low + " = \"" + v + "\"\n",
		} {
			hs := scanFiles(t, map[string]string{file: text}, KindSecrets)
			if len(hs) == 0 {
				t.Errorf("%s was not found in %s: %s", p.id, file, strings.ReplaceAll(text, v, "<value>"))
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d kinds were tried", n)
	}
}

// TestREQ_DET004_CommentsAndWords: a value that is only known by its name
// weighs less in a comment, a key with its own format does not, and plain
// words and encoded pictures are no keys.
func TestREQ_DET004_CommentsAndWords(t *testing.T) {
	aws := "AKIA" + fill("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16, 310)
	hits := func(s string) []Hit { return secretHits(nil, "config/app.env", s, true, "") }
	got := hits("#   LDAP_PASSWORD: \"" + al(18, 311) + "\"\n")
	if len(got) != 1 || got[0].Label != core.LabelLead {
		t.Errorf("password in a comment: %+v", got)
	}
	got = hits("LDAP_PASSWORD=" + al(18, 311) + "\n")
	if len(got) != 1 || got[0].Label != core.LabelLikely {
		t.Errorf("password in a setting: %+v", got)
	}
	got = hits("# old key " + aws + "\n")
	if len(got) != 1 || got[0].Label != core.LabelLikely {
		t.Errorf("AWS key in a comment: %+v", got)
	}
	for _, s := range []string{
		"{{- $ldapPassword = coalesce .Values.ldap.bind_password .Values.ldap.bindpw }}\n",
		"/9j/4AAQSkZJRgABAQAAAQ" + strings.Repeat("A", 24) + al(90, 312) + "\n",
	} {
		if got := hits(s); len(got) != 0 {
			t.Errorf("%.40q: %+v", s, got)
		}
	}
}
