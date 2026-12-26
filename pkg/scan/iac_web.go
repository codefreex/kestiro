// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Web server settings: Apache, and the nginx checks that need its blocks.

const apacheFile = "apache/site.conf"

var (
	rApacheListing = cfgRule("config.apache-directory-listing", "CWE-548", core.SevMedium, true,
		"Apache lists directory contents",
		"Options Indexes shows every file of a folder without an index page, including backups and uploads.",
		"Remove Indexes, or write Options -Indexes.",
		cvssInfoLeak, apacheFile,
		"<Directory /var/www/html>\n  Options Indexes FollowSymLinks\n</Directory>\n",
		"<Directory /var/www/html>\n  Options -Indexes +FollowSymLinks\n</Directory>\n")
	rApacheTLS = cfgRule("config.apache-old-tls", "CWE-326", core.SevMedium, true,
		"Apache allows outdated TLS versions",
		"SSL 3, TLS 1.0 and TLS 1.1 have known weaknesses and are no longer accepted by browsers.",
		"Write SSLProtocol -all +TLSv1.2 +TLSv1.3.",
		cvssNetMedium, apacheFile,
		"<VirtualHost *:443>\n  SSLProtocol all -SSLv3\n</VirtualHost>\n",
		"<VirtualHost *:443>\n  SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n</VirtualHost>\n")
	rWebCiphers = cfgRule("config.web-weak-ciphers", "CWE-327", core.SevMedium, true,
		"Web server allows weak encryption",
		"The cipher list allows algorithms that can be broken, such as RC4, 3DES or ones without encryption.",
		"Use a current list, for example ECDHE with AES-GCM and CHACHA20 only.",
		cvssNetMedium, apacheFile,
		"<VirtualHost *:443>\n  SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:DES-CBC3-SHA\n</VirtualHost>\n",
		"<VirtualHost *:443>\n  SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!RC4\n</VirtualHost>\n")
	rApacheVersion = cfgRule("config.apache-version-disclosed", "CWE-200", core.SevLow, true,
		"Apache shows its version",
		"The server adds its version and modules to pages or headers, which helps attackers pick exploits.",
		"Write ServerTokens Prod and ServerSignature Off.",
		cvssInfoLeak, "apache/httpd.conf",
		"<VirtualHost *:80>\n</VirtualHost>\nServerTokens Full\n",
		"<VirtualHost *:80>\n</VirtualHost>\nServerTokens Prod\nServerSignature Off\n")
	rApacheTrace = cfgRule("config.apache-trace-enabled", "CWE-749", core.SevLow, true,
		"Apache answers TRACE requests",
		"TRACE sends the request back, headers included. It is not needed on a public server and has been used to read cookies.",
		"Write TraceEnable Off.",
		cvssInfoLeak, "apache/httpd.conf",
		"<VirtualHost *:80>\n</VirtualHost>\nTraceEnable On\n",
		"<VirtualHost *:80>\n</VirtualHost>\nTraceEnable Off\n")
	rApacheProxy = cfgRule("config.apache-open-proxy", "CWE-441", core.SevHigh, true,
		"Apache is an open proxy",
		"ProxyRequests On lets anyone send requests through this server, to the internet and to your internal network.",
		"Write ProxyRequests Off. A reverse proxy with ProxyPass does not need it.",
		cvssNetHigh, "apache/httpd.conf",
		"<VirtualHost *:80>\n  ProxyRequests On\n</VirtualHost>\n",
		"<VirtualHost *:80>\n  ProxyRequests Off\n  ProxyPass / http://127.0.0.1:3000/\n</VirtualHost>\n")
	rApacheWholeDisk = cfgRule("config.apache-whole-disk-served", "CWE-552", core.SevHigh, true,
		"Apache may serve any file of the machine",
		"Access is granted for the root folder of the disk. One wrong alias or link then exposes system files.",
		"Write Require all denied for <Directory />, and grant access only to the site's own folder.",
		cvssNetHigh, "apache/httpd.conf",
		"<Directory />\n  Require all granted\n</Directory>\n",
		"<Directory />\n  Require all denied\n</Directory>\n<Directory /var/www/html>\n  Require all granted\n</Directory>\n")
	rWebStatus = cfgRule("config.web-status-page-public", "CWE-200", core.SevMedium, false,
		"Server status page is open to everyone",
		"The status page shows current requests and visitor addresses, or load numbers, to anyone who opens it.",
		"Allow it only from this machine or your monitoring system.",
		cvssInfoLeak, apacheFile,
		"<Location /server-status>\n  SetHandler server-status\n</Location>\n",
		"<Location /server-status>\n  SetHandler server-status\n  Require local\n</Location>\n")
	rApacheCORS = cfgRule("config.apache-cors-any-origin", "CWE-942", core.SevMedium, true,
		"Apache allows cross-origin requests from any site",
		"The server repeats any Origin back together with allowed credentials, or allows every site. Other sites can then read answers meant for your users.",
		"List the sites that may read the answers.",
		cvssNetMedium, apacheFile,
		"<VirtualHost *:443>\n  Header set Access-Control-Allow-Origin \"*\"\n</VirtualHost>\n",
		"<VirtualHost *:443>\n  Header set Access-Control-Allow-Origin \"https://app.acme.io\"\n</VirtualHost>\n")
	rWebBackendTLS = cfgRule("config.web-backend-certificate-unchecked", "CWE-295", core.SevMedium, true,
		"Web server does not check the backend's certificate",
		"The check of the backend's certificate is turned off, so someone on the network between them can read and change the traffic.",
		"Turn the check on and name the certificate authority that signed the backend's certificate.",
		cvssNetMedium, "nginx/nginx.conf",
		"server {\n  location / {\n    proxy_pass https://api.internal;\n    proxy_ssl_verify off;\n  }\n}\n",
		"server {\n  location / {\n    proxy_pass https://api.internal;\n    proxy_ssl_verify on;\n  }\n}\n")
	rNginxChosenHost = cfgRule("config.nginx-visitor-chooses-backend", "CWE-918", core.SevHigh, true,
		"Visitors choose where nginx sends the request",
		"The address in proxy_pass comes from the request. Anyone can use the server to reach your internal network or cloud credentials.",
		"Send requests to a fixed address, or pick it from a map with known names.",
		cvssNetHigh, "nginx/nginx.conf",
		"server {\n  location /fetch {\n    proxy_pass http://$arg_url;\n  }\n}\n",
		"server {\n  location /fetch {\n    proxy_pass http://images.internal/$arg_url;\n  }\n}\n")
	rNginxSplit = cfgRule("config.nginx-header-injection", "CWE-113", core.SevMedium, true,
		"nginx puts a decoded address into a header",
		"$uri and $document_uri are decoded, so %0d%0a in the address becomes a line break. An attacker can add headers to the answer for a visitor who follows a link.",
		"Use $request_uri instead.",
		cvssNetMedium, "nginx/nginx.conf",
		"server {\n  listen 80;\n  return 301 https://$host$uri;\n}\n",
		"server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}\n")
	rNginxOrigin = cfgRule("config.nginx-origin-check-loose", "CWE-942", core.SevMedium, true,
		"nginx check of the Origin header can be passed by other sites",
		"The pattern that decides which sites may read answers is not anchored, so a name such as yoursite.com.attacker.net also matches.",
		"Start the pattern with ^https:// , end it with $ and escape the dots.",
		cvssNetMedium, "nginx/nginx.conf",
		"server {\n  if ($http_origin ~* (acme\\.io)) {\n    add_header Access-Control-Allow-Origin $http_origin;\n  }\n}\n",
		"server {\n  if ($http_origin ~* ^https://(app|www)\\.acme\\.io$) {\n    add_header Access-Control-Allow-Origin \"https://app.acme.io\";\n  }\n}\n")
	rNginxHeadersLost = cfgRule("config.nginx-security-headers-lost", "CWE-693", core.SevLow, true,
		"nginx drops security headers in a location",
		"A location with its own add_header does not get the ones of the server around it. The security headers set there are missing in these answers.",
		"Repeat the security headers in the location, for example with an include file.",
		cvssInfoLeak, "nginx/nginx.conf",
		"server {\n  add_header X-Frame-Options DENY always;\n  location /static/ {\n    add_header Cache-Control \"public\";\n  }\n}\n",
		"server {\n  add_header X-Frame-Options DENY always;\n  location /static/ {\n    add_header X-Frame-Options DENY always;\n    add_header Cache-Control \"public\";\n  }\n}\n")
)

func init() {
	register(rApacheListing, rApacheTLS, rWebCiphers, rApacheVersion, rApacheTrace, rApacheProxy, rApacheWholeDisk, rWebStatus,
		rApacheCORS, rWebBackendTLS, rNginxChosenHost, rNginxSplit, rNginxOrigin, rNginxHeadersLost)
}

var (
	apacheBlockRe = regexp.MustCompile(`(?mi)^\s*<(?:VirtualHost|Directory|DirectoryMatch|Location|LocationMatch|FilesMatch|Files|IfModule|Proxy)\b|^\s*(?:RewriteEngine|DocumentRoot|LoadModule|AllowOverride)\s`)
	nginxBlockRe  = regexp.MustCompile(`(?m)^\s*(?:server|upstream|http|events|location\s[^{]*|map\s[^{]*)\s*\{`)
)

// directive is one setting of a web server, or a block with settings.
type directive struct {
	name string
	args []string
	line int
	in   []*directive
	up   *directive
}

func (d *directive) all(f func(d *directive)) {
	for _, c := range d.in {
		f(c)
		c.all(f)
	}
}

func (d *directive) has(names ...string) bool {
	for _, c := range d.in {
		for _, n := range names {
			if strings.EqualFold(c.name, n) {
				return true
			}
		}
	}
	return false
}

func (d *directive) arg(i int) string {
	if i < len(d.args) {
		return d.args[i]
	}
	return ""
}

// parseApache reads the lines and the <Section> blocks.
func parseApache(text string) *directive {
	root := &directive{}
	at := root
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		start := i + 1
		l := strings.TrimSpace(lines[i])
		if l == "" || l[0] == '#' {
			continue
		}
		for strings.HasSuffix(l, "\\") && i+1 < len(lines) {
			i++
			l = strings.TrimSuffix(l, "\\") + " " + strings.TrimSpace(lines[i])
		}
		if strings.HasPrefix(l, "</") {
			if at.up != nil {
				at = at.up
			}
			continue
		}
		section := l[0] == '<'
		if section {
			l = strings.TrimSuffix(l[1:], ">")
		}
		words := splitQuoted(l)
		if len(words) == 0 {
			continue
		}
		d := &directive{name: words[0], line: start, up: at}
		for _, w := range words[1:] {
			d.args = append(d.args, strings.Trim(w, `"'`))
		}
		at.in = append(at.in, d)
		if section {
			at = d
		}
	}
	return root
}

// parseNginx reads the settings and blocks of an nginx file.
func parseNginx(text string) *directive {
	root := &directive{}
	at := root
	var words []string
	line, start := 1, 1
	end := func() *directive {
		if len(words) == 0 {
			return nil
		}
		d := &directive{name: words[0], args: words[1:], line: start, up: at}
		at.in = append(at.in, d)
		words = nil
		return d
	}
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == ';':
			end()
			i++
		case c == '{':
			if d := end(); d != nil {
				at = d
			}
			i++
		case c == '}':
			end()
			if at.up != nil {
				at = at.up
			}
			i++
		default:
			if len(words) == 0 {
				start = line
			}
			var b strings.Builder
			var q byte
			for ; i < len(text); i++ {
				c := text[i]
				if c == '\n' {
					if q == 0 {
						break
					}
					line++
				}
				if c == '\\' && i+1 < len(text) {
					b.WriteByte(c)
					i++
					b.WriteByte(text[i])
					continue
				}
				if q != 0 {
					if c == q {
						q = 0
						continue
					}
				} else if (c == '"' || c == '\'') && b.Len() == 0 {
					q = c
					continue
				} else if c == ' ' || c == '\t' || c == '\r' || c == ';' || c == '{' && (b.Len() == 0 || b.String()[b.Len()-1] != '$') {
					break
				} else if c == '}' && !strings.Contains(b.String(), "${") {
					break
				}
				b.WriteByte(c)
			}
			words = append(words, b.String())
		}
	}
	end()
	return root
}

var oldTLS = map[string]bool{"sslv2": true, "sslv3": true, "tlsv1": true, "tlsv1.0": true, "tlsv1.1": true}

// weakCiphers says whether a cipher list lets a broken algorithm in.
func weakCiphers(list string) bool {
	toks := strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == ' ' || r == ',' })
	out := map[string]bool{}
	for _, t := range toks {
		if t[0] == '!' || t[0] == '-' {
			out[strings.ToUpper(t[1:])] = true
		}
	}
	for _, t := range toks {
		t = strings.ToUpper(strings.TrimLeft(t, "+"))
		if t == "" || t[0] == '!' || t[0] == '-' || t[0] == '@' {
			continue
		}
		switch {
		case out[t]:
		case strings.Contains(t, "RC4") && !out["RC4"],
			(strings.Contains(t, "DES-CBC") || strings.Contains(t, "3DES")) && !out["3DES"] && !out["DES"],
			(strings.HasPrefix(t, "EXP") || t == "LOW") && !out["EXP"] && !out["EXPORT"],
			strings.Contains(t, "NULL") && !out["NULL"] && !out["ENULL"],
			t == "ALL" && !out["ANULL"] && !out["ADH"]:
			return true
		}
	}
	return false
}

func webAdder(rel, text string, hits *[]Hit) func(r *Rule, d *directive, sev core.Severity) {
	lines := strings.Split(text, "\n")
	return func(r *Rule, d *directive, sev core.Severity) {
		*hits = append(*hits, Hit{Rule: r, File: rel, Line: d.line, Snippet: strings.TrimSpace(lineAt(lines, d.line)), Severity: sev})
	}
}

// guarded says whether a section or one around it limits who may use it.
func guarded(d *directive) bool {
	for ; d != nil && d.name != ""; d = d.up {
		closed := false
		d.all(func(c *directive) {
			switch strings.ToLower(c.name) {
			case "require":
				closed = closed || !strings.EqualFold(c.arg(0), "all") || strings.EqualFold(c.arg(1), "denied")
			case "deny", "authtype", "auth_basic", "allow", "internal", "satisfy":
				closed = closed || !strings.EqualFold(c.arg(1), "all") || strings.EqualFold(c.name, "deny")
			}
		})
		if closed {
			return true
		}
	}
	return false
}

func apacheHits(rel, text string) []Hit {
	var hits []Hit
	add := webAdder(rel, text, &hits)
	root := parseApache(text)
	credentials := regexp.MustCompile(`(?i)Access-Control-Allow-Credentials["']?\s+["']?true`).MatchString(text)
	root.all(func(d *directive) {
		switch strings.ToLower(d.name) {
		case "options":
			for _, a := range d.args {
				if strings.EqualFold(a, "Indexes") || strings.EqualFold(a, "+Indexes") {
					add(rApacheListing, d, "")
				}
			}
		case "sslprotocol", "sslproxyprotocol":
			set := map[string]bool{}
			for _, a := range d.args {
				a = strings.ToLower(a)
				name, on := strings.TrimLeft(a, "+-"), !strings.HasPrefix(a, "-")
				if name == "all" {
					for _, v := range []string{"tlsv1", "tlsv1.1"} {
						set[v] = on
					}
				} else {
					set[name] = on
				}
			}
			for v := range oldTLS {
				if set[v] {
					add(rApacheTLS, d, "")
					break
				}
			}
		case "sslciphersuite":
			if n := len(d.args); n > 0 && weakCiphers(d.args[n-1]) {
				add(rWebCiphers, d, "")
			}
		case "servertokens":
			if a := strings.ToLower(d.arg(0)); a == "full" || a == "os" || a == "min" || a == "minimal" {
				add(rApacheVersion, d, "")
			}
		case "serversignature":
			if a := strings.ToLower(d.arg(0)); a == "on" || a == "email" {
				add(rApacheVersion, d, "")
			}
		case "traceenable":
			if a := strings.ToLower(d.arg(0)); a == "on" || a == "extended" {
				add(rApacheTrace, d, "")
			}
		case "proxyrequests":
			if strings.EqualFold(d.arg(0), "on") {
				open := true
				root.all(func(p *directive) {
					if strings.EqualFold(p.name, "Proxy") && guarded(p) {
						open = false
					}
				})
				if open {
					add(rApacheProxy, d, "")
				}
			}
		case "directory":
			if d.arg(0) != "/" {
				return
			}
			for _, c := range d.in {
				if strings.EqualFold(c.name, "Require") && strings.EqualFold(c.arg(0), "all") && strings.EqualFold(c.arg(1), "granted") ||
					strings.EqualFold(c.name, "Allow") && strings.EqualFold(c.arg(1), "all") {
					add(rApacheWholeDisk, c, "")
				}
			}
		case "sethandler":
			if h := strings.ToLower(d.arg(0)); (h == "server-status" || h == "server-info") && d.up.name != "" && !guarded(d.up) {
				add(rWebStatus, d, "")
			}
		case "header":
			for i, a := range d.args {
				if !strings.EqualFold(a, "Access-Control-Allow-Origin") {
					continue
				}
				v := d.arg(i + 1)
				repeats := strings.Contains(strings.ToUpper(v), "ORIGIN}E")
				switch {
				case v == "*" && !strings.HasPrefix(strings.ToLower(d.up.name), "files"):
					add(rApacheCORS, d, core.SevLow)
				case repeats && credentials && !strings.Contains(text, "SetEnvIf"):
					add(rApacheCORS, d, "")
				}
			}
		case "sslproxyverify":
			if strings.EqualFold(d.arg(0), "none") {
				add(rWebBackendTLS, d, "")
			}
		}
	})
	return hits
}

var (
	chosenHostRe  = regexp.MustCompile(`^(?:https?://|\$scheme://)?\$\{?(?:arg_\w+|http_(?:x_)?\w+|cookie_\w+|args|query_string|request_uri|[1-9])\b`)
	secHeaders    = map[string]bool{"x-frame-options": true, "content-security-policy": true, "strict-transport-security": true, "x-content-type-options": true}
	decodedURIRe  = regexp.MustCompile(`\$\{?(?:uri|document_uri)\b`)
	originStartRe = regexp.MustCompile(`^\(?\^`)
)

func nginxMoreHits(rel, text string) []Hit {
	var hits []Hit
	add := webAdder(rel, text, &hits)
	root := parseNginx(text)
	setBy := map[string]bool{} // variables that hold a fixed or mapped value
	root.all(func(d *directive) {
		switch d.name {
		case "set", "map":
			setBy[strings.TrimPrefix(d.arg(map[string]int{"set": 0, "map": 1}[d.name]), "$")] = true
		}
	})
	root.all(func(d *directive) {
		switch d.name {
		case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass":
			v := d.arg(0)
			if !chosenHostRe.MatchString(v) {
				return
			}
			if m := regexp.MustCompile(`\$\{?(\d)`).FindString(v); m != "" && !captureIsHost(d) {
				return
			}
			add(rNginxChosenHost, d, "")
		case "return":
			if v := d.arg(1); strings.HasPrefix(d.arg(0), "3") && decodedURIRe.MatchString(v) && !setBy["uri"] {
				add(rNginxSplit, d, "")
			}
		case "add_header":
			if decodedURIRe.MatchString(d.arg(1)) {
				add(rNginxSplit, d, "")
			}
		case "ssl_ciphers":
			if weakCiphers(strings.Join(d.args, " ")) {
				add(rWebCiphers, d, "")
			}
		case "proxy_ssl_verify", "grpc_ssl_verify", "uwsgi_ssl_verify":
			if d.arg(0) == "off" {
				add(rWebBackendTLS, d, "")
			}
		case "if":
			cond := strings.TrimSuffix(strings.TrimPrefix(strings.Join(d.args, " "), "("), ")")
			f := strings.Fields(cond)
			if len(f) < 3 || f[0] != "$http_origin" || !strings.HasPrefix(f[1], "~") {
				return
			}
			allows := false
			d.all(func(c *directive) {
				allows = allows || strings.Contains(strings.Join(c.args, " "), "$http_origin") || c.name == "set"
			})
			if pat := strings.Trim(strings.Join(f[2:], " "), `"'`); allows && strings.Contains(text, "Access-Control-Allow-Origin") &&
				(!originStartRe.MatchString(pat) || !strings.HasSuffix(strings.TrimRight(pat, ")"), "$")) {
				add(rNginxOrigin, d, "")
			}
		case "location":
			var own, outer map[string]bool
			own, outer = headersOf(d), map[string]bool{}
			for u := d.up; u != nil; u = u.up {
				if h := headersOf(u); len(h) > 0 {
					outer = h
					break
				}
			}
			if len(own) == 0 || d.has("include") {
				return
			}
			for h := range outer {
				if secHeaders[h] && !own[h] {
					add(rNginxHeadersLost, d, "")
					break
				}
			}
		case "stub_status":
			if !guarded(d.up) && !localOnly(d) {
				add(rWebStatus, d, core.SevLow)
			}
		}
	})
	return hits
}

// headersOf returns the headers that a block sets itself.
func headersOf(d *directive) map[string]bool {
	out := map[string]bool{}
	for _, c := range d.in {
		if c.name == "add_header" {
			out[strings.ToLower(c.arg(0))] = true
		}
	}
	return out
}

// captureIsHost says whether $1 of the location can be a host name.
func captureIsHost(d *directive) bool {
	for u := d.up; u != nil; u = u.up {
		if u.name == "location" {
			pat := u.arg(len(u.args) - 1)
			open := strings.Index(pat, "(")
			return open >= 0 && regexp.MustCompile(`^\((?:\?:)?(?:\.[*+]|\[\^/\]\+|https?)`).MatchString(pat[open:])
		}
	}
	return false
}

// localOnly says whether the server listens on this machine only.
func localOnly(d *directive) bool {
	for u := d.up; u != nil; u = u.up {
		if u.name != "server" {
			continue
		}
		listens, local := 0, 0
		for _, c := range u.in {
			if c.name == "listen" {
				listens++
				if a := c.arg(0); strings.HasPrefix(a, "127.") || strings.HasPrefix(a, "[::1]") || strings.HasPrefix(a, "localhost") || strings.HasPrefix(a, "unix:") {
					local++
				}
			}
		}
		return listens > 0 && listens == local
	}
	return false
}
