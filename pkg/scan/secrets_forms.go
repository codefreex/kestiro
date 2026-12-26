// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"hash/crc32"
	"math/big"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Credentials that are recognised by the setting or file format around them,
// or by check digits, rather than by a mark of their own (DET-004).
var formSecrets = []secretPattern{
	{id: "gcp-service-account", service: "Google Cloud", what: "service account key", sev: critical,
		// The private key inside is found by the key block; this rule only
		// names it better (see serviceAccountKey).
		re: regexp.MustCompile(`"type"\s*:\s*"service_account"\s*,\s*"project_id"\s*:\s*"[^"]*"\s*,\s*"private_key_id"\s*:\s*"[0-9a-f]{40}"\s*,\s*"private_key"\s*:\s*"(-----BEGIN PRIVATE KEY-----\\n[A-Za-z0-9+/=\\n]{64,}-----END PRIVATE KEY-----)`), group: 1,
		sample: `{"type": "service_account", "project_id": "shop-prod", "private_key_id": "` + hx(40, 201) + `", "private_key": "-----BEGIN PRIVATE` + ` KEY-----\n` + al(64, 202) + `\n-----END PRIVATE` + ` KEY-----\n"}`, value: al(64, 202), check: keyBody},
	{id: "pgp-private-key", service: "OpenPGP", what: "private key", sev: critical,
		re:     regexp.MustCompile(`-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]{64,}?-----END PGP PRIVATE KEY BLOCK-----`),
		sample: "-----BEGIN PGP PRIVATE" + " KEY BLOCK-----\n\n" + al(64, 203) + "\n" + al(64, 204) + "\n-----END PGP PRIVATE" + " KEY BLOCK-----", value: "PRIVATE KEY BLOCK-----\n\n" + al(64, 203)},
	{id: "encoded-private-key", service: "", what: "Private key in base64", sev: critical,
		re:     regexp.MustCompile(`\bLS0tLS1CRUdJTi[A-Za-z0-9+/]{100,}={0,2}`),
		sample: base64.StdEncoding.EncodeToString([]byte("-----BEGIN PRIVATE" + " KEY-----\n" + al(64, 205) + "\n" + al(64, 206) + "\n-----END PRIVATE" + " KEY-----\n")),
		check: func(v string) bool {
			b, _ := base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "="))
			return strings.Contains(string(b[:min(len(b), 80)]), "PRIVATE KEY") && !isPlaceholder(string(b))
		}},
	{id: "stripe-live-key", service: "Stripe", what: "live secret key", sev: critical,
		re:     regexp.MustCompile(`\b[rs]k_live_(?:51[A-Za-z0-9]{80,110}|[A-Za-z0-9]{24}|[A-Za-z0-9]{34})\b`),
		sample: "sk_" + "live_51" + al(97, 240), check: random},
	{id: "paystack-live-key", service: "Paystack", what: "live secret key", sev: critical,
		re:     regexp.MustCompile(`\bsk_live_[a-f0-9]{40}\b`),
		sample: "sk_" + "live_" + hx(40, 241), check: random},
	{id: "jwk-private-key", service: "", what: "Private key in a JSON Web Key", sev: critical,
		re: regexp.MustCompile(`"kty"\s*:\s*"(?:RSA|EC|OKP)"[^{}]*?"d"\s*:\s*"([A-Za-z0-9_\-]{40,})"`), group: 1,
		sample: `{"kty": "EC", "crv": "P-256", "x": "` + al(43, 207) + `", "d": "` + al(43, 208) + `"}`, value: al(43, 208)},
	{id: "wireguard-key", service: "WireGuard", what: "private key", sev: critical,
		re: regexp.MustCompile(`(?m)^\s*PrivateKey\s*=\s*([A-Za-z0-9+/]{43}=)`), group: 1,
		sample: "[Interface]\nPrivateKey = " + al(42, 209) + "E=\nAddress = 10.0.0.2/32", value: al(42, 209) + "E="},
	{id: "docker-registry-login", service: "Docker", what: "registry login", sev: critical,
		re: regexp.MustCompile(`"auths?"\s*:\s*\{?[^{}]{0,200}\{?\s*(?:"[^"]+"\s*:\s*"[^"]*"\s*,\s*)*"auth"\s*:\s*"([A-Za-z0-9+/]{16,}={0,2})"`), group: 1,
		sample: `{"auths": {"registry.example.org": {"auth": "` + base64.StdEncoding.EncodeToString([]byte("deploy:"+al(24, 210))) + `"}}}`, value: base64.StdEncoding.EncodeToString([]byte("deploy:" + al(24, 210))), check: userAndPassword},
	{id: "basic-auth-header", service: "", what: "User name and password in an Authorization header", sev: high,
		re: regexp.MustCompile(`(?i:authorization["']?\s*[:=,]\s*["'\x60]?basic)\s+([A-Za-z0-9+/]{12,}={0,2})`), group: 1,
		sample: `curl -H "Authorization: Basic ` + base64.StdEncoding.EncodeToString([]byte("deploy:"+al(20, 211))) + `" https://api.example.org/v1`, value: base64.StdEncoding.EncodeToString([]byte("deploy:" + al(20, 211))), check: userAndPassword},
	{id: "npmrc-auth", service: "npm registry", what: "sign-in in an .npmrc file", sev: critical,
		re: regexp.MustCompile(`:_(?:authToken|password|auth)\s*=\s*"?([A-Za-z0-9+/=_.\-]{20,})`), group: 1,
		sample: "//registry.example.org/:_authToken=" + al(36, 212), value: al(36, 212), check: random},
	{id: "netrc-password", service: "", what: "Password in a .netrc file", sev: high,
		re: regexp.MustCompile(`(?m)^\s*machine\s+\S+\s+login\s+\S+\s+password\s+(\S{6,})`), group: 1,
		sample: "machine git.example.org login deploy password " + al(24, 213), value: al(24, 213), check: func(v string) bool { return !strings.ContainsAny(v, "$%{<") }},
	{id: "database-connection-string", service: "", what: "Password in a database connection string", sev: high,
		re: regexp.MustCompile(`(?i:\b(?:server|data source|host|addr(?:ess)?|network address)\s*=\s*[^;"'\n]{2,120};[^"'\n]{0,300}?\b(?:password|pwd)\s*=\s*)([^;"'\s]{6,128})`), group: 1,
		sample: `"Server=tcp:shop.database.example.org,1433;Database=shop;User ID=app;Password=` + al(20, 214) + `;Encrypt=true"`, value: al(20, 214), check: realPassword},
	{id: "jdbc-password", service: "", what: "Password in a JDBC address", sev: high,
		re: regexp.MustCompile(`jdbc:[a-z0-9:]+(?:@|//)[^\s"'<>]{3,200}?[?&;](?i:password|pwd)=([^&;"'\s<]{6,128})`), group: 1,
		sample: "jdbc:postgresql://shop.example.org:5432/shop?user=app&password=" + al(20, 215), value: al(20, 215), check: realPassword},
	{id: "wordpress-database-password", service: "WordPress", what: "database password in wp-config.php", sev: critical,
		re: regexp.MustCompile(`define\(\s*['"]DB_PASSWORD['"]\s*,\s*['"]([^'"\s]{6,128})['"]`), group: 1,
		sample: "define( 'DB_PASSWORD', '" + al(20, 216) + "' );", value: al(20, 216), check: realPassword},
	{id: "wordpress-salts", service: "WordPress", what: "secret keys in wp-config.php", sev: high,
		re: regexp.MustCompile(`define\(\s*['"](?:SECURE_)?AUTH_KEY['"]\s*,\s*'([^'\n]{60,70})'`), group: 1,
		sample: "define( 'AUTH_KEY', '" + al(64, 217) + "' );", value: al(64, 217), check: func(v string) bool { return !strings.Contains(v, "unique phrase") && entropy(v) >= 4 }},
	{id: "drupal-hash-salt", service: "Drupal", what: "hash salt", sev: high,
		re: regexp.MustCompile(`\$settings\[['"]hash_salt['"]\]\s*=\s*['"]([^'"\s]{30,100})['"]`), group: 1,
		sample: "$settings['hash_salt'] = '" + al(74, 218) + "';", value: al(74, 218)},
	{id: "joomla-secret", service: "Joomla", what: "secret or database password in configuration.php", sev: critical,
		re: regexp.MustCompile(`(?m)^\s*(?:public|var)\s+\$(?:secret|password|smtppass|ftp_pass)\s*=\s*['"]([^'"\s]{8,128})['"]\s*;`), group: 1,
		sample: "class JConfig {\n\tpublic $secret = '" + al(16, 219) + "';\n}", value: al(16, 219), check: realPassword},
	{id: "laravel-app-key", service: "Laravel", what: "application key", sev: critical,
		re: regexp.MustCompile(`(?m)\bAPP_KEY["']?\s*[:=]\s*["']?(base64:[A-Za-z0-9+/]{43}=)`), group: 1,
		sample: "APP_KEY=base64:" + al(42, 220) + "E=", value: "base64:" + al(42, 220) + "E="},
	{id: "rails-secret-key-base", service: "Ruby on Rails", what: "secret key base", sev: critical,
		re: regexp.MustCompile(`(?i:\bsecret_key_base)["']?\s*[:=]\s*["']?([a-f0-9]{64,128})\b`), group: 1,
		sample: "secret_key_base: " + hx(128, 221), value: hx(128, 221), minEntropy: 3},
	{id: "symfony-app-secret", service: "Symfony", what: "application secret", sev: high,
		re: regexp.MustCompile(`(?m)\bAPP_SECRET["']?\s*[:=]\s*["']?([a-f0-9]{32,64})\b`), group: 1,
		sample: "APP_SECRET=" + hx(32, 222), value: hx(32, 222), minEntropy: 3},
	{id: "aspnet-machine-key", service: "ASP.NET", what: "machine key", sev: critical,
		re: regexp.MustCompile(`(?:validationKey|decryptionKey)\s*=\s*"([A-Fa-f0-9]{40,256})"`), group: 1,
		sample: `<machineKey validationKey="` + strings.ToUpper(hx(64, 223)) + `" validation="HMACSHA256" />`, value: strings.ToUpper(hx(64, 223)), minEntropy: 3},
	{id: "fernet-key", service: "Fernet (Airflow, Superset)", what: "encryption key", sev: critical,
		re: regexp.MustCompile(`(?i:fernet_?key)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{43}=)`), group: 1,
		sample: "AIRFLOW__CORE__FERNET_KEY=" + al(42, 224) + "E=", value: al(42, 224) + "E="},
	{id: "kubernetes-client-key", service: "Kubernetes", what: "client key in a kubeconfig file", sev: critical,
		re: regexp.MustCompile(`client-key-data["']?\s*:\s*["']?([A-Za-z0-9+/]{100,}={0,2})`), group: 1,
		sample: "    client-key-data: " + al(120, 225), value: al(120, 225)},
	{id: "azure-sas-token", service: "Azure", what: "shared access signature", sev: high,
		re: regexp.MustCompile(`[?&]?\bsv=\d{4}-\d{2}-\d{2}&[^\s"'<>]{0,400}?\bsig=([A-Za-z0-9%+/]{40,}(?:%3D|=))`), group: 1,
		sample: "https://shop.blob.example.org/x?sv=2024-11-04&ss=b&srt=sco&sp=rwdl&se=2027-01-01T00:00:00Z&sig=" + al(43, 226) + "%3D", value: al(43, 226)},
	{id: "azure-shared-access-key", service: "Azure", what: "Service Bus or Event Hubs key", sev: critical,
		re: regexp.MustCompile(`Endpoint=sb://[^;\s"']+;SharedAccessKeyName=[^;\s"']+;SharedAccessKey=([A-Za-z0-9+/]{43}=)`), group: 1,
		sample: "Endpoint=sb://shop.servicebus.example.org/;SharedAccessKeyName=Root;SharedAccessKey=" + al(42, 227) + "E=", value: al(42, 227) + "E="},
	{id: "azure-cosmos-key", service: "Azure Cosmos DB", what: "account key", sev: critical,
		re: regexp.MustCompile(`AccountEndpoint=https://[^;\s"']+;AccountKey=([A-Za-z0-9+/]{86}==)`), group: 1,
		sample: "AccountEndpoint=https://shop.documents.example.org:443/;AccountKey=" + al(86, 228) + "==;", value: al(86, 228) + "=="},
	{id: "discord-bot-token", service: "Discord", what: "bot token", sev: critical,
		re: regexp.MustCompile(`\b[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}`), run: 59,
		sample: base64.RawStdEncoding.EncodeToString([]byte("918273645019283746")) + "." + al(6, 229) + "." + al(38, 230), edges: true,
		check: func(v string) bool {
			first, _, _ := strings.Cut(v, ".")
			b, err := base64.RawURLEncoding.DecodeString(first)
			return err == nil && len(b) >= 16 && strings.Trim(string(b), "0123456789") == ""
		}},
	{id: "bitcoin-private-key", service: "Bitcoin", what: "private key", sev: critical,
		re: regexp.MustCompile(`\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b`), run: 51,
		sample: base58Check(append([]byte{0x80}, []byte(al(32, 231))...)), edges: true, check: base58Valid},
	{id: "wallet-extended-key", service: "Crypto wallet", what: "extended private key", sev: critical,
		re:     regexp.MustCompile(`\b[xyz]prv[1-9A-HJ-NP-Za-km-z]{107}\b`),
		sample: base58Check(append([]byte{0x04, 0x88, 0xad, 0xe4}, []byte(al(74, 232))...)), edges: true, check: base58Valid},
	{id: "wallet-private-key", service: "Crypto wallet", what: "private key", sev: critical,
		re: regexp.MustCompile(`(?i:\b(?:[a-z]+_)?(?:wallet|deployer|signer|owner|eth|ethereum|account)_?(?:private_?key|pk|key)|\bprivate_?key)["']?\]?\s*(?::=|=>|=|:|,)\s*["']?((?:0x)?[a-fA-F0-9]{64})\b`), group: 1,
		sample: `DEPLOYER_PRIVATE_KEY="0x` + hx(64, 233) + `"`, value: "0x" + hx(64, 233), minEntropy: 3.2, check: notKnownWalletKey},
	{id: "wallet-recovery-phrase", service: "Crypto wallet", what: "recovery phrase", sev: critical,
		re: regexp.MustCompile(`(?i:\b(?:mnemonic|seed_?phrase|recovery_?phrase|secret_?recovery_?phrase)\w*)["']?\]?[ \t]*(?::=|=>|=|:)\s*["'\x60]?([a-z]{3,8}(?: [a-z]{3,8}){11,23})(?:["'\x60\r\n]|$)`), group: 1,
		sample: `MNEMONIC="orbit velvet canyon ripple harvest lemon anchor puzzle summit copper meadow lantern"`, value: "orbit velvet canyon ripple harvest lemon anchor puzzle summit copper meadow lantern", check: recoveryPhrase},
	{id: "ansible-become-password", service: "Ansible", what: "sudo or connection password in an inventory", sev: critical,
		re: regexp.MustCompile(`\bansible_(?:become_pass(?:word)?|ssh_pass|password|sudo_pass)\s*[:=]\s*["']?([^\s"'#]{6,128})`), group: 1,
		sample: "web1 ansible_host=10.0.0.4 ansible_become_pass=" + al(20, 234), value: al(20, 234), check: realPassword},
	{id: "smtp-password", service: "", what: "Password of a mail server", sev: high,
		re: regexp.MustCompile(`(?i:\b(?:smtp|mail|email|imap|mailer)_?(?:host_?|server_?)?(?:password|passwd|pwd|pass))["']?\]?[ \t]*(?::=|=>|=|:|,)[ \t]*["']?([^\s"',;]{8,128})`), group: 1,
		sample: `SMTP_PASSWORD="` + al(20, 235) + `"`, value: al(20, 235), check: func(v string) bool { return realPassword(v) && random(v) }},
	{id: "ldap-bind-password", service: "LDAP", what: "bind password", sev: critical,
		re: regexp.MustCompile(`(?i:\bldap_?(?:bind_?)?(?:dn_?)?(?:password|passwd|pwd|credential))["']?\]?[ \t]*(?::=|=>|=|:|,)[ \t]*["']?([^\s"',;]{8,128})`), group: 1,
		sample: `LDAP_BIND_PASSWORD="` + al(20, 236) + `"`, value: al(20, 236), check: func(v string) bool { return realPassword(v) && random(v) }},
	{id: "encoded-credentials-url", service: "", what: "User name and password in a web address", sev: high,
		re: regexp.MustCompile(`\bhttps?://[A-Za-z0-9._%\-]{2,64}:([^\s:/@"'<>$%{}]{8,128})@[a-z0-9.\-]+\.[a-z]{2,}`), group: 1,
		sample: "git clone https://deploy:" + al(24, 237) + "@git.example.org/shop.git", value: al(24, 237), check: func(v string) bool { return realPassword(v) && random(v) }},
}

// serviceAccountKey reports whether the private key at off belongs to a
// Google Cloud service account file.
func serviceAccountKey(text string, off int) bool {
	before := text[max(0, off-600):off]
	return strings.Contains(before, `"service_account"`) && strings.Contains(before, `"private_key"`)
}

// keyBody: the block holds a real key, not an example.
func keyBody(v string) bool { return realKeyBody(strings.ReplaceAll(v, `\n`, "\n")) }

// goesOn reports whether a value is only part of a longer word.
func goesOn(text string, a, b int) bool {
	return a > 0 && isIdentChar(text[a-1]) || b < len(text) && isIdentChar(text[b]) && isIdentChar(text[b-1])
}

// random reports whether a value looks like something a machine made: enough
// different characters, letters and digits mixed, no long words and no
// counting. A name such as key_for_the_payment_service is none.
func random(v string) bool {
	lower, upper, digit, run, longest, same, step := 0, 0, 0, 0, 0, 1, 1
	hexOnly := true
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z':
			lower++
			run++
			hexOnly = hexOnly && c <= 'f'
		case c >= 'A' && c <= 'Z':
			upper++
			run = 0
			hexOnly = hexOnly && c <= 'F'
		case c >= '0' && c <= '9':
			digit++
			run = 0
		default:
			run = 0
			hexOnly = hexOnly && c == '-'
		}
		longest = max(longest, run)
		if i > 0 {
			if v[i] == v[i-1] {
				same++
			} else {
				same = 1
			}
			if v[i] == v[i-1]+1 {
				step++
			} else {
				step = 1
			}
			if same >= 7 || step >= 7 {
				return false
			}
		}
	}
	n := len(v)
	if n < 12 {
		return entropy(v) >= 2.5 && (digit > 0 || lower < n && upper < n) // not a plain word such as coalesce
	}
	if digit == 0 && !(upper > 0 && lower > 0 && n >= 28 && longest < 10) || lower+upper == 0 {
		return false
	}
	if longest >= 12 && digit*12 <= n {
		return false // long words and hardly a digit
	}
	want := 3.2
	switch {
	case hexOnly:
		want = 2.8
	case n >= 28:
		want = 3.3
	case n < 20:
		want = 2.9
	}
	return entropy(v) >= want
}

// realPassword leaves out holes to fill in and expressions.
func realPassword(v string) bool {
	if strings.ContainsAny(v, "${}<>()[]%*") || isPlaceholder(v) || namesPassword.MatchString(v) {
		return false
	}
	switch strings.ToLower(v) {
	case "password", "passwd", "secret", "postgres", "mysecretpassword", "username_here", "password_here", "database_password", "string", "undefined", "required", "wordpress":
		return false
	}
	return !dottedIdent.MatchString(v) && !strings.HasPrefix(v, "@")
}

// userAndPassword: base64 of "user:password".
func userAndPassword(v string) bool {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(v); err != nil {
			return false
		}
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	user, pass, ok := strings.Cut(string(b), ":")
	return ok && user != "" && len(pass) >= 4 && !isPlaceholder(string(b)) && !strings.EqualFold(pass, "password") && !strings.EqualFold(pass, "pass") && user != pass
}

// notKnownWalletKey leaves out the keys every local test chain ships with:
// they hold no money by design.
func notKnownWalletKey(v string) bool {
	switch strings.TrimPrefix(strings.ToLower(v), "0x")[:16] {
	case "ac0974bec39a17e3", "59c6995e998f97a5", "5de4111afa1a4b94", "7c852118294e51e6", "47e179ec19748859", "8b3a350cf5c34c91", "92db14e403b83dfe", "4bbbf85ce3377467", "dbda1821b80551c9", "2a871d0798f97d79":
		return false
	}
	return true
}

// recoveryPhrase: 12, 15, 18, 21 or 24 different words, not the phrase that
// every local test chain ships with.
func recoveryPhrase(v string) bool {
	words := strings.Fields(v)
	if n := len(words); n < 12 || n > 24 || n%3 != 0 || strings.HasPrefix(v, "test test test") {
		return false
	}
	seen := map[string]bool{}
	for _, w := range words {
		seen[w] = true
	}
	return len(seen) >= len(words)-2
}

const (
	base62Digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	base58Digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

var crcTokenRe = regexp.MustCompile(`^(?:gh[pousr]|npm)_([A-Za-z0-9]{30})([A-Za-z0-9]{6})$`)

// checkDigits lowers the certainty of a GitHub or npm token whose last six
// characters are not the checksum of the rest: the provider would refuse it
// without looking it up, so it is most likely made up or cut off.
func (m *secretMatch) checkDigits(v string) {
	t := crcTokenRe.FindStringSubmatch(v)
	if t == nil || base62CRC(t[1]) == t[2] {
		return
	}
	m.label = core.LabelLead
	m.note = strings.TrimSpace(m.note + " Its check digits do not add up, so it may be made up or damaged.")
}

var (
	sasExpiry   = regexp.MustCompile(`[?&]se=(\d{4}-\d{2}-\d{2})`)
	sasOneFile  = regexp.MustCompile(`[?&]sr=b(?:&|$)`)
	sasOnlyRead = regexp.MustCompile(`[?&]sp=r(?:&|$)`)
)

// signedLink weighs a signed link to Azure storage, whose signature stands
// at [a,b): one that ran out opens nothing, one that only reads a single
// file gives that file away and no more.
func (m *secretMatch) signedLink(text string, a, b int, now time.Time) {
	from, to := a, b
	for from > 0 && a-from < 1000 && !strings.ContainsRune(" \t\r\n\"'<>", rune(text[from-1])) {
		from--
	}
	for to < len(text) && to-b < 1000 && !strings.ContainsRune(" \t\r\n\"'<>", rune(text[to])) {
		to++
	}
	link := text[from:to]
	if e := sasExpiry.FindStringSubmatch(link); e != nil {
		if t, err := time.Parse("2006-01-02", e[1]); err == nil && t.Add(24*time.Hour).Before(now) {
			m.label, m.severity = core.LabelLead, core.SevLow
			m.note = "The link ran out on " + t.Format("2 January 2006") + ", so it opens nothing any more."
			return
		}
	}
	if sasOneFile.MatchString(link) && sasOnlyRead.MatchString(link) {
		m.severity = core.SevLow
		m.note = "The link only lets somebody read one file."
	}
}

func base62CRC(body string) string {
	n := crc32.ChecksumIEEE([]byte(body))
	out := []byte("000000")
	for i := len(out) - 1; n > 0 && i >= 0; i-- {
		out[i] = base62Digits[n%62]
		n /= 62
	}
	return string(out)
}

func base58Valid(v string) bool {
	n := new(big.Int)
	for _, c := range v {
		i := strings.IndexRune(base58Digits, c)
		if i < 0 {
			return false
		}
		n.Add(n.Mul(n, big.NewInt(58)), big.NewInt(int64(i)))
	}
	b := n.Bytes()
	if len(b) < 5 {
		return false
	}
	one := sha256.Sum256(b[:len(b)-4])
	two := sha256.Sum256(one[:])
	return string(two[:4]) == string(b[len(b)-4:])
}

// base58Check encodes a payload with its checksum (samples only).
func base58Check(payload []byte) string {
	one := sha256.Sum256(payload)
	two := sha256.Sum256(one[:])
	n := new(big.Int).SetBytes(append(append([]byte{}, payload...), two[:4]...))
	var out []byte
	mod := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, big.NewInt(58), mod)
		out = append([]byte{base58Digits[mod.Int64()]}, out...)
	}
	return string(out)
}
