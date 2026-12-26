// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"path"
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Keys an application signs its sessions and tokens with, written into the
// code (DET-010). The entropy rules leave them out, because they are often
// ordinary words: SECRET_KEY = "supersecret". That makes them worse, not
// better: whoever guesses the word can sign in as anybody.

var hardcodedKeyRule = &Rule{
	ID: "code.hardcoded-key", Kind: KindCode, CWE: "CWE-798", Severity: core.SevHigh,
	Title:       "Secret key written into the code",
	Description: "A key the application signs or encrypts with is written into the source code. Everybody who can read the code can make sign-in tokens and sessions for any user, and the key cannot be changed without a new release.",
	Remediation: "Read the key from an environment variable or a secrets manager, stop at the start when it is missing, and make a new random key of at least 32 bytes, because the one in the code is known.",
	CVSS:        cvssSecret,
	Fixture: &Fixture{Path: "src/auth.js",
		Positive: "const JWT_SECRET = 'supersecret';\nmodule.exports.sign = (user) => jwt.sign({ id: user.id }, JWT_SECRET);\n",
		Negative: "const JWT_SECRET = process.env.JWT_SECRET;\nmodule.exports.sign = (user) => jwt.sign({ id: user.id }, JWT_SECRET);\n"},
}

func init() { register(hardcodedKeyRule) }

var (
	signingKeyRe = regexp.MustCompile(`(?i)\b(?:[\w$\-]*?[_\-]|[a-z]*)?(?:secret[_-]?key(?:[_-]?base)?|jwt[_-]?(?:secret|key)|session[_-]?(?:secret|key)|signing[_-]?(?:key|secret)|encryption[_-]?key|cookie[_-]?secret|hmac[_-]?(?:key|secret)|token[_-]?secret|auth[_-]?secret|app[_-]?secret)["']?\s*\]?\s*(?::\s*\w+\s*)?(?::=|=>|=|:)\s*b?["']([^"'\n]{4,256})["']`)
	accessKeyRe  = regexp.MustCompile(`(?i)\b[\w$\-]*(?:api[_-]?(?:key|secret|token)|access[_-]?(?:key|token)|private[_-]?key|master[_-]?key|client[_-]?secret|webhook[_-]?secret|auth[_-]?token|bot[_-]?token)["']?\s*\]?\s*(?::\s*\w+\s*)?(?::=|=>|=|:)\s*b?["']([^"'\s]{16,256})["']`)
	jwtLiteralRe = regexp.MustCompile(`(?i)\b(?:jwt|jsonwebtoken|jwtlib)\.(?:sign|verify|encode|decode)\(\s*[^,\n]{1,200},\s*["']([^"'\n]{3,256})["']`)
	// session({ secret: "..." }), also over several lines; cookieParser("...").
	optionSecretRe = regexp.MustCompile(`(?i)(?:^|[{,\s])(?:secret|secretOrKey)\s*:\s*["']([^"'\n]{4,256})["']`)
	optionCallRe   = regexp.MustCompile(`(?i)(?:session|jwt|strategy|cookie)\w*\(\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)*$`)
	cookieKeyRe    = regexp.MustCompile(`\bcookieParser\(\s*\[?["']([^"'\n]{4,256})["']|\bapp\.keys\s*=\s*\[\s*["']([^"'\n]{4,256})["']`)
	envNameRe      = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
)

// signingKeys finds them line by line. taken tells which parts of the text
// another rule reported already.
func signingKeys(text string, taken func(a, b int) bool) []secretMatch {
	var out []secretMatch
	for pos := 0; pos < len(text); {
		end := strings.IndexByte(text[pos:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += pos
		}
		line := text[pos:end]
		if len(line) < 2000 && mayHoldKey(line) && !commentLine(line) {
			for _, k := range []struct {
				re    *regexp.Regexp
				words bool // an ordinary word is a key too
			}{{signingKeyRe, true}, {jwtLiteralRe, true}, {accessKeyRe, false}, {optionSecretRe, true}, {cookieKeyRe, true}} {
				for _, loc := range k.re.FindAllStringSubmatchIndex(line, -1) {
					if loc[2] < 0 { // the second way to write it
						loc[2], loc[3] = loc[4], loc[5]
					}
					a, b := pos+loc[2], pos+loc[3]
					if k.re == optionSecretRe && !optionCallRe.MatchString(text[max(0, a-400):pos+loc[0]+1]) {
						continue
					}
					if v := text[a:b]; !taken(a, b) && keyValue(v, k.words) && !strings.EqualFold(squash(v), squash(line[loc[0]:loc[2]])) {
						out = append(out, secretMatch{rule: hardcodedKeyRule, start: a, end: b, label: core.LabelLead, severity: core.SevHigh})
					}
				}
			}
		}
		pos = end + 1
	}
	kept := out[:0]
	for i, m := range out {
		twice := false
		for _, o := range out[:i] {
			twice = twice || o.start == m.start
		}
		if !twice {
			kept = append(kept, m)
		}
	}
	return kept
}

func commentLine(line string) bool {
	t := strings.TrimSpace(line)
	return strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "<!--") || strings.HasPrefix(t, ";")
}

// aboutKeys: a text, an example or the settings of a build show what a key
// looks like; the application does not sign with it.
func aboutKeys(rel string) bool {
	low := strings.ToLower(rel)
	switch path.Ext(low) {
	case ".md", ".mdx", ".rst", ".txt", ".adoc", ".html", ".sample", ".example", ".dist", ".template", ".tmpl":
		return true
	}
	return strings.HasPrefix(low, ".github/") || strings.Contains(low, ".gitlab-ci") || strings.HasPrefix(low, ".circleci/") || strings.HasPrefix(low, "docs/") || strings.Contains(path.Base(low), "example")
}

// Texts of an interface in several languages: "password": "Mot de passe".
var translations = regexp.MustCompile(`(?i)(?:^|/)(?:i18n|l10n|locales?|langs?|languages?|translations?|intl)/(?:.*/)?[^/]+\.(?:json|php|ya?ml|properties|[jt]sx?|arb|strings|xml|toml)$|\.po$|(?:^|/)messages[._-][a-z]{2}\b`)

// onlyWords: in this file the rule finds words about secrets, not secrets.
func onlyWords(r *Rule, rel string) bool {
	return r == hardcodedKeyRule && aboutKeys(rel) || (r == hardcodedKeyRule || r == hardcodedPasswordRule) && translations.MatchString(rel)
}

// namesPassword: the text next to "password" says something about it, and is
// no password: the id of a label, a route, or the rules a new one must meet.
var namesPassword = regexp.MustCompile(`^(?:[a-z][\w-]*(?:[./#][\w-]*)*[./#][\w-]*(?i:password|passwd|pwd)[\w-]*|(?:required|nullable|sometimes|string|confirmed|bail|min:\d+|max:\d+|current_password)(?:\|[\w:,]+)*)$`)

func mayHoldKey(line string) bool {
	low := asciiLower(line)
	return (strings.Contains(low, "secret") || strings.Contains(low, "key") || strings.Contains(low, "token") || strings.Contains(low, "jwt") || strings.Contains(low, "cookieparser")) && strings.ContainsAny(line, `"'`)
}

// keyValue: the text can be a key, and is not the name of one, a file that
// holds one, or a hole for one.
func keyValue(v string, words bool) bool {
	low := strings.ToLower(v)
	switch {
	case strings.ContainsAny(v, "${}<>()"), envNameRe.MatchString(v), strings.HasPrefix(low, "x-"), strings.Contains(low, "://"),
		strings.HasPrefix(v, "/"), strings.HasPrefix(v, "./"), strings.HasPrefix(v, "../"), strings.HasPrefix(v, "@"), strings.HasPrefix(v, "%"),
		strings.Contains(low, "process.env"), strings.Contains(low, "os.environ"), strings.Contains(low, "redacted"):
		return false
	}
	switch path.Ext(low) {
	case ".pem", ".key", ".json", ".yaml", ".yml", ".txt", ".env", ".crt":
		return false
	}
	if words {
		switch low {
		case "none", "null", "true", "false", "string", "undefined", "required", "optional", "secret_key", "jwt_secret", "session_secret", "base64", "utf-8", "utf8", "hs256", "rs256", "text", "password", "env":
			return false
		}
		if strings.Count(v, " ") > 3 || strings.HasSuffix(v, ".") || strings.HasSuffix(v, ":") {
			return false // a sentence about the key
		}
		return true
	}
	return !isPlaceholder(v) && entropy(v) >= 3 && !looksLikeCode(v)
}

// squash keeps the letters and digits, so that a name can be compared with a
// value: secretKey: "secret-key".
func squash(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	return b.String()
}
