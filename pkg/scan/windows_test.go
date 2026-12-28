// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestREQ_DET004_WindowsFindTheSame compares the search around the needles
// with the search of the whole text, for every pattern.
func TestREQ_DET004_WindowsFindTheSame(t *testing.T) {
	filler := strings.Repeat("const total = items.reduce((sum, item) => sum + item.price, 0) // the usual\n", 60)
	windows := 0
	for _, p := range providerPatterns {
		pf := p.pf
		if pf != nil && pf.near != nil {
			pf = pf.near
		}
		if pf != nil && len(pf.needles) > 0 && !pf.before.any && !pf.after.any {
			windows++
		}
		for i, text := range []string{
			filler + p.sample + "\n" + filler,
			filler + "x = '" + p.sample + "' " + p.sample + "\n\n" + p.sample + filler,
			p.sample + "\n" + filler,
			filler + p.sample,
			filler + strings.Repeat("token secret api key password = ", 200) + p.sample + " " + filler,
		} {
			want := p.re.FindAllStringSubmatchIndex(text, -1)
			if got := newTextIndex(text).find(p.re, p.pf); !reflect.DeepEqual(got, want) {
				t.Errorf("%s, text %d: %v, want %v", p.id, i, got, want)
			}
		}
	}
	t.Logf("%d of %d patterns look only around their needles", windows, len(providerPatterns))
	if windows < len(providerPatterns)*3/4 {
		t.Errorf("only %d of %d patterns look around their needles", windows, len(providerPatterns))
	}
}

// TestREQ_DET004_LongLinesFindTheSame does the same for texts with few or no
// line breaks, such as a packed script or a picture written as text.
func TestREQ_DET004_LongLinesFindTheSame(t *testing.T) {
	packed := strings.Repeat("const total=items.reduce((sum,item)=>sum+item.price,0);", 80)
	picture := al(6000, 7)
	for _, p := range providerPatterns {
		for i, text := range []string{
			packed + p.sample + packed,
			packed + " " + p.sample + " " + packed + "\n" + p.sample,
			picture + "\"" + p.sample + "\"" + picture,
			picture + p.sample + "\u212a " + p.sample + "\u00e9" + picture + "\r\n",
			strings.Repeat(p.sample+",", 40),
			packed + strings.Repeat("token:secret:key:password:=", 300) + p.sample,
		} {
			want := p.re.FindAllStringSubmatchIndex(text, -1)
			if got := newTextIndex(text).find(p.re, p.pf); !reflect.DeepEqual(got, want) {
				t.Errorf("%s, text %d: %v, want %v", p.id, i, got, want)
			}
		}
	}
}

func TestREQ_DET004_WindowEdges(t *testing.T) {
	pad := strings.Repeat("0123456789abcdef\n", 300)
	for _, c := range []struct{ re, text string }{
		{`(?i)secret\s*=\s*"([^"\n]+)"`, "Secret   =\n   \"" + strings.Repeat("v", 5000) + "\""},
		{`\w+:\w+@needle\.com`, strings.Repeat("a", 3000) + ":pw@needle.com"},
		{`(?m)^needle: (\w+)$`, "a needle: x\nneedle: y\nneedle: z z"},
		{`needle[A-Z]{4}\b`, "needleABCDE needleABCD xneedleABCD"},
		{`(?s)needle.*end`, "needle" + pad + "end"},
		{`(?:one|three)x{2,9}`, "onexxxxxxxxxxxx threexx"},
	} {
		re := regexp.MustCompile(c.re)
		text := pad + c.text + "\n" + pad
		if got, want := newTextIndex(text).find(re, newPrefilter(re)), re.FindAllStringSubmatchIndex(text, -1); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", c.re, got, want)
		}
	}
}

func TestPerFileKeepsOrder(t *testing.T) {
	var in []int
	for i := range 500 {
		in = append(in, i)
	}
	hs := perFile(in, func(i int) []Hit { return []Hit{{Title: fmt.Sprint(i)}} })
	for i, h := range hs {
		if h.Title != fmt.Sprint(i) {
			t.Fatalf("%d: %s", i, h.Title)
		}
	}
	if len(hs) != 500 || len(perFile(nil, func(int) []Hit { return nil })) != 0 {
		t.Errorf("%d results", len(hs))
	}
}

// TestREQ_DET004_ExamplesAreNotLeaks holds texts from well-known projects
// that look like credentials and are not.
func TestREQ_DET004_ExamplesAreNotLeaks(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat(al(64, 91)+"\n", 8) + "-----END RSA PRIVATE KEY-----\n"
	pw := al(18, 77)
	quiet := map[string]string{
		"charts/values.yaml":     "  ## secrets:\n  ##   - name: shop.local-tls\n  ##     key: |-\n  ##       -----BEGIN RSA PRIVATE KEY-----\n  ##       ...\n  ##       -----END RSA PRIVATE KEY-----\n",
		"templates/secrets.yaml": `uri: {{ printf "mongodb://%s:%s@%s/admin" .Values.auth.rootUser $rootPassword $hostForURI | b64enc | quote }}`,
		"data/pulls.json":        `[{"id":4955,"url":"https://git.example.com/shop/pulls/13","number":13,"user":{"login":"a","email":"a@example.com"}}]`,
		"src/url.kt":             " * | `http://a%20b:c%20d@host/`       | `\"c d\"`      |\n",
		"src/client.py":          "# https::https://user:pass@host/... is a form of git\nurl = 'ftp://name:pass7@ftp.server.example/full/path'\n",
		"admin/settings.php":     "$fields = array(\n\t'mailserver_login',\n\t'mailserver_pass',\n\t'ping_sites',\n\t'permalink_structure',\n);",
		"locale/ga.json":         `{"install.mailer_password": "Pasfhocal9x SMTP", "install.mailer_user": "x"}`,
		"tests/data/test1672":    "machine foo.host login user1 password passwd1\n",
	}
	for p, text := range quiet {
		for _, h := range scanFiles(t, map[string]string{p: text}, KindSecrets) {
			t.Errorf("%s: %s: %s", p, h.RuleID, h.Snippet)
		}
	}
	for _, c := range []struct{ path, text, rule, label string }{
		{"deploy/server.pem", key, "secrets.private-key", "likely"},
		{"config/old.conf", "# " + strings.ReplaceAll(key, "\n", "\n# "), "secrets.private-key", "likely"},
		{"config/key.json", `{"key": "` + strings.ReplaceAll(key, "\n", `\n`) + `"}`, "secrets.private-key", "likely"},
		{"README.md", "```\n" + key + "```\n", "secrets.private-key", "lead"},
		{"app/db.py", "URL = 'postgres://shop:" + pw + "@db.shop.internal/shop'\n", "secrets.connection-url-password", "likely"},
		{"app/db2.py", "URL = 'postgres://postgres:Winter2024@db.shop.internal/shop'\n", "secrets.connection-url-password", "likely"},
		{"README.md", "postgres://shop:" + pw + "@db.shop.internal/shop\n", "secrets.connection-url-password", "lead"},
		{"app/mail.php", "'smtp_password' => '" + pw + "',", "secrets.smtp-password", "likely"},
	} {
		hs := scanFiles(t, map[string]string{c.path: c.text}, KindSecrets)
		found := false
		for _, h := range hs {
			found = found || h.RuleID == c.rule && string(h.Label) == c.label
		}
		if !found {
			t.Errorf("%s: no %s (%s) in %d findings %+v", c.path, c.rule, c.label, len(hs), hs)
		}
	}
}

// TestREQ_DET009_OwnActionsAreTrusted: a project may use the actions of its
// own account without pinning them.
func TestREQ_DET009_OwnActionsAreTrusted(t *testing.T) {
	wf := "on: push\npermissions: read-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: shop-inc/deploy@main\n      - uses: other-inc/deploy@main\n"
	for origin, want := range map[string]int{
		"git@github.com:Shop-Inc/web.git":     1,
		"https://github.com/shop-inc/web.git": 1,
		"https://github.com/someone/web.git":  2,
		"https://git.example.org/shop-inc/x":  2,
	} {
		n := 0
		for _, h := range scanFiles(t, map[string]string{".github/workflows/a.yml": wf, ".git/config": "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = " + origin + "\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n"}, KindCI) {
			if h.RuleID == rGHAUnpinned.ID {
				n++
			}
		}
		if n != want {
			t.Errorf("%s: %d findings, want %d", origin, n, want)
		}
	}
}

func TestREQ_DET009_PasswordOfATestDatabase(t *testing.T) {
	wf := "on: push\npermissions: read-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    services:\n      db:\n        image: postgres:17\n        env:\n          POSTGRES_PASSWORD: Forge12345\n    steps:\n      - run: make test\n        env:\n          DB_PASSWORD: Forge12345\n          DEPLOY_PASSWORD: Kx7Pq2mN9vTb4\n"
	got := map[string]string{}
	for _, h := range scanFiles(t, map[string]string{".github/workflows/a.yml": wf}, KindCI) {
		if h.RuleID == "ci.github-secret-in-file" {
			got[strings.TrimSpace(strings.SplitN(h.Snippet, ":", 2)[0])] = string(h.Severity) + " " + string(h.Label)
		}
	}
	if got["DB_PASSWORD"] != "low lead" || got["DEPLOY_PASSWORD"] != "high likely" {
		t.Errorf("%v", got)
	}
}

func TestREQ_DET007_CommandsWithValuesAndOwnRepositories(t *testing.T) {
	hs := scanFiles(t, map[string]string{".github/workflows/a.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: |\n          npm install --no-save pino@${{ matrix.kestiro-fixture-invented }} ${{ matrix.kestiro-fixture-invented-b }}\n" +
		"          pip install --group kestiro-fixture-invented-c --editable .[all]\n" +
		"          composer config repositories.tools vcs git@github.com:acme/kestiro-fixture-invented-d.git\n          composer require --dev acme/kestiro-fixture-invented-d:dev-main\n"}, KindDeps)
	for _, h := range hs {
		t.Errorf("%s: %s", h.RuleID, h.Title)
	}
}

func TestREQ_DET012_ChecksOfTheArgument(t *testing.T) {
	code := func(check string) string {
		return "from pathlib import Path\nfrom mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP(\"files\")\n\n\n@mcp.tool()\ndef read(path: str) -> str:\n" + check + "    return Path(path).read_text()\n"
	}
	for check, want := range map[string]string{"": "medium likely", "    validate_repo_path(path, ROOT)\n": "low lead"} {
		hs := scanFiles(t, map[string]string{"server.py": code(check)}, KindMCP)
		if len(hs) != 1 || string(hs[0].Severity)+" "+string(hs[0].Label) != want {
			t.Errorf("%q: %+v", check, hs)
		}
	}
}

// TestREQ_DET004_OneLeakIsOneFinding: the same value several times in a file
// is one finding that names every place, two values are two.
func TestREQ_DET004_OneLeakIsOneFinding(t *testing.T) {
	a, b := "glpat-"+"R7tq2LmZ9xVb4NcY8wKd", "glpat-"+"K3nw8PfX2vRj6MzL9bQy"
	line := func(v string) string { return "token: " + v + "\n" }
	hs := scanFiles(t, map[string]string{"a.yml": line(a) + line(b) + line(a) + "\n" + line(a), "b.yml": line(a)}, KindSecrets)
	if len(hs) != 3 {
		t.Fatalf("%d findings", len(hs))
	}
	n := 0
	for _, h := range hs {
		if strings.Contains(h.Description, "also at line 3 and line 5.") {
			n++
		}
		if strings.Contains(h.Description, "glpat-") || strings.Contains(h.Snippet, "glpat-") {
			t.Error("the value is in the finding")
		}
	}
	if n != 1 {
		t.Errorf("%d findings name the other places", n)
	}
}

func TestREQ_DET004_ExampleFieldsAndRustTests(t *testing.T) {
	key := "glpat-" + "R7tq2LmZ9xVb4NcY8wKd"
	for file, c := range map[string]struct{ text, want string }{
		"openapi.json": {"{\n  \"token\": {\n    \"example\": \"" + key + "\"\n  }\n}\n", "lead"},
		"config.json":  {"{\n  \"token\": \"" + key + "\"\n}\n", "likely"},
		"src/a.rs":     {"pub fn f() {}\n\n#[cfg(test)]\nmod tests {\n    const T: &str = \"" + key + "\";\n}\n", "lead"},
		"src/b.rs":     {"const T: &str = \"" + key + "\";\n\n#[cfg(test)]\nmod tests {\n}\n", "likely"},
	} {
		hs := scanFiles(t, map[string]string{file: c.text}, KindSecrets)
		if len(hs) != 1 || string(hs[0].Label) != c.want {
			t.Errorf("%s: %+v, want one %s finding", file, hs, c.want)
		}
	}
	for text, want := range map[string]string{"postgres_version=17\n": "low lead", "DB_PASSWORD=Kx7Pq2mN9vTb4\n": "high likely"} {
		hs := scanFiles(t, map[string]string{"dev/.env": text}, KindConfig)
		if len(hs) != 1 || string(hs[0].Severity)+" "+string(hs[0].Label) != want {
			t.Errorf("%s: %+v, want %s", text, hs, want)
		}
	}
}

func TestREQ_DET012_OneToolIsOneFinding(t *testing.T) {
	hs := scanFiles(t, map[string]string{"server.py": "import os\nfrom pathlib import Path\nfrom mcp.server.fastmcp import FastMCP\n\nmcp = FastMCP(\"files\")\n\n\n@mcp.tool()\ndef read(path: str) -> str:\n    if not os.path.isfile(path):\n        return \"\"\n    size = os.stat(path).st_size\n    return open(path).read()[:size]\n\n\n@mcp.tool()\ndef there(name: str) -> bool:\n    return Path(name).exists()\n"}, KindMCP)
	got := map[int]string{}
	for _, h := range hs {
		got[h.Line] = string(h.Severity) + " " + string(h.Label)
		if h.Line == 13 && !strings.Contains(h.Description, "also hands it on at server.py:") {
			t.Errorf("the other places are not named: %s", h.Description)
		}
	}
	if len(got) != 2 || got[13] != "medium likely" || got[18] != "low lead" {
		t.Errorf("findings %v", got)
	}
}

// TestREQ_DET004_WhatRanOut: a link or token whose own text says that it ran
// out, or that it opens one file only, is not a serious leak.
func TestREQ_DET004_WhatRanOut(t *testing.T) {
	sig := "R7tq2LmZ9xVb4NcY8wKd3HsF6gJp1QaEuT5oW0iXzBv" + "%3D"
	sas := func(more string) string {
		return "link: https://shop.blob.core.windows.net/a/b.png?sv=2024-11-04&" + more + "&sig=" + sig + "\n"
	}
	jwt := func(exp string) string {
		b := base64.RawURLEncoding
		return "t: " + b.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + b.EncodeToString([]byte(`{"sub":"4411","exp":`+exp+`}`)) + ".R7tq2LmZ9xVb4NcY8wKd3HsF6gJp1QaEuT5oW0iXzBv\n"
	}
	for text, want := range map[string]string{
		sas("ss=b&srt=sco&sp=rwdl&se=2099-01-01T00:00:00Z"): "high likely",
		sas("ss=b&srt=sco&sp=rwdl&se=2021-01-01T00:00:00Z"): "low lead",
		sas("sr=b&sp=r&se=2099-01-01T00:00:00Z"):            "low likely",
		jwt("4102444800"):                                   "medium lead",
		jwt("1516239022"):                                   "low lead",
	} {
		hs := scanFiles(t, map[string]string{"a.yml": text}, KindSecrets)
		if len(hs) != 1 || string(hs[0].Severity)+" "+string(hs[0].Label) != want {
			t.Errorf("%.90s: %+v, want %s", text, hs, want)
		}
	}
}

// TestREQ_DET004_KeysForThisComputer: a private key whose certificate is for
// localhost is a key for tests; code that only builds a key block has no key.
func TestREQ_DET004_KeysForThisComputer(t *testing.T) {
	pair := func(cn string, names ...string) (string, string) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, DNSNames: names, NotAfter: time.Now().Add(time.Hour)}
		cert, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	localCert, localKey := pair("localhost")
	shopCert, shopKey := pair("shop", "shop.acme-store.io", "localhost")
	_, alone := pair("x")
	begin, end := "-----BEGIN PRIVATE"+" KEY-----", "-----END PRIVATE"+" KEY-----"
	hs := scanFiles(t, map[string]string{
		"local/cert.pem": localCert, "local/key.pem": localKey,
		"shop/cert.pem": shopCert, "shop/key.pem": shopKey,
		"alone/key.pem": alone,
		"one.env":       "TLS_KEY=\"" + strings.TrimSpace(strings.ReplaceAll(alone, "\n", " ")) + "\"\n",
		"Pem.kt": "fun pem(certificateAndPrivateKeyBytes: ByteString) = buildString {\n  append(\"" + begin + "\\n\")\n  encodeBase64Lines(keyPair.private.encoded.toByteString())\n" +
			"  append(certificateAndPrivateKeyBytes)\n  append(\"" + end + "\\n\")\n}\n",
	}, KindSecrets)
	got := map[string]string{}
	for _, h := range hs {
		got[h.File] = string(h.Severity) + " " + string(h.Label)
	}
	want := map[string]string{"local/key.pem": "low lead", "shop/key.pem": "critical likely", "alone/key.pem": "critical likely", "one.env": "critical likely"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
}

func TestREQ_DET008_ComposeKeepsTheLimits(t *testing.T) {
	hs := scanFiles(t, map[string]string{
		"compose.yaml": "services:\n  vpn:\n    image: a/vpn:1\n    cap_add: [NET_ADMIN, cap_sys_module]\n    pid: host\n  dbg:\n    image: a/dbg:1\n    security_opt: [\"seccomp=unconfined\", \"apparmor:unconfined\", \"no-new-privileges:true\"]\n    volumes:\n" +
			"      - /:/host:ro\n      - /etc/:/x\n      - type: bind\n        source: /root\n        target: /r\n      - {type: bind, source: /usr, target: /u, read_only: true}\n      - /home\n      - /srv/data:/data\n",
		"Dockerfile": "FROM a/b:1\nRUN mkdir /x && chmod 0777 /x\nRUN chmod a+rwx,o-w /y; chmod 777 /tmp/z\nRUN chmod u+rwx /q && chmod 700 /w\nUSER app\n",
	}, KindConfig)
	got := map[string]int{}
	for _, h := range hs {
		if strings.HasPrefix(h.Rule.ID, "config.compose-") || h.Rule.ID == "config.docker-writable-by-everyone" {
			got[fmt.Sprintf("%s:%d %s", h.File, h.Line, h.Severity)]++
		}
	}
	want := map[string]int{"compose.yaml:4 medium": 1, "compose.yaml:4 high": 1, "compose.yaml:5 medium": 1, "compose.yaml:8 medium": 2, "compose.yaml:11 medium": 1, "compose.yaml:12 medium": 1, "Dockerfile:2 low": 1}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings %v, want %v", got, want)
	}
}
