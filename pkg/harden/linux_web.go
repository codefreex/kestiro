// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idCertificates = "linux.certificates"
	idKeyFiles     = "linux.certificate_keys"

	idNginxVersion  = "linux.nginx_version"
	idNginxTLS      = "linux.nginx_encryption"
	idNginxListing  = "linux.nginx_file_lists"
	idApacheVersion = "linux.apache_version"
	idApacheTLS     = "linux.apache_encryption"
	idApacheTrace   = "linux.apache_trace"
	idApacheListing = "linux.apache_file_lists"
	idPHPSettings   = "linux.php_settings"
	idPHPPools      = "linux.php_fpm"
)

const nginxConf = "/etc/nginx/nginx.conf"

// confLine is one setting of a web server and where it is.
type confLine struct {
	file string
	n    int
	key  string
	val  string
}

func (l confLine) String() string { return fmt.Sprintf("%s:%d %s %s", l.file, l.n, l.key, l.val) }

var nginxDirective = regexp.MustCompile(`(?:^|[;{}\s])([a-z_]+)\s+([^;{}]*);`)

// nginxLines reads nginx.conf and the files it includes.
func nginxLines(sys System) (lines []confLine, files []string) {
	seen := map[string]bool{}
	var walk func(p string, depth int)
	walk = func(p string, depth int) {
		if depth > 8 || seen[p] {
			return
		}
		seen[p] = true
		b, err := sys.ReadFile(p)
		if err != nil {
			return
		}
		files = append(files, p)
		for i, l := range strings.Split(string(b), "\n") {
			l, _, _ = strings.Cut(l, "#")
			for _, m := range nginxDirective.FindAllStringSubmatch(l, -1) {
				key, val := m[1], strings.TrimSpace(m[2])
				if key == "include" {
					for _, f := range globAll(sys, absoluteFrom("/etc/nginx", strings.Trim(val, `"'`))) {
						walk(f, depth+1)
					}
					continue
				}
				lines = append(lines, confLine{p, i + 1, key, val})
			}
		}
	}
	walk(nginxConf, 0)
	return lines, files
}

// oldTLS lists the outdated protocols in an ssl_protocols value.
func oldTLS(val string) []string {
	var out []string
	for _, p := range strings.Fields(val) {
		switch p {
		case "SSLv2", "SSLv3", "TLSv1", "TLSv1.1":
			out = append(out, p)
		}
	}
	return out
}

func nginxChecks(h *linuxFacts) []Check {
	ver := Check{ID: idNginxVersion, Title: "nginx does not tell its version", Severity: core.SevLow, Expected: "server_tokens off",
		Fix: "Add \"server_tokens off;\" inside the http block of " + nginxConf + " and run: sudo nginx -t && sudo systemctl reload nginx"}
	tls := Check{ID: idNginxTLS, Title: "nginx refuses outdated encryption", Severity: core.SevMedium, Expected: "ssl_protocols TLSv1.2 TLSv1.3",
		Fix: "Set \"ssl_protocols TLSv1.2 TLSv1.3;\" everywhere ssl_protocols is set and reload nginx."}
	list := Check{ID: idNginxListing, Title: "nginx does not list the files of a folder", Severity: core.SevMedium, Expected: "autoindex off",
		Fix:    "Set \"autoindex off;\" in the places listed and reload nginx.",
		ByName: "Some sites offer their file lists on purpose, such as a download area."}
	if !exists(h.sys, nginxConf) {
		return notUsed("nginx is not installed.", ver, tls, list)
	}
	lines, _ := nginxLines(h.sys)
	tokens, seen := []string{}, false
	for _, l := range lines {
		switch l.key {
		case "server_tokens":
			seen = true
			if v := firstField(l.val); v == "on" || v == "build" {
				tokens = append(tokens, l.String())
			}
		case "ssl_protocols":
			if old := oldTLS(l.val); len(old) > 0 {
				tls.Items = append(tls.Items, l.String())
			}
		case "autoindex":
			if firstField(l.val) == "on" {
				list.Items = append(list.Items, l.String())
			}
		}
	}
	ver.Status, ver.Current = StatusPass, "server_tokens off"
	if !seen || len(tokens) > 0 {
		ver.Status, ver.AutoFix, ver.Items = StatusFail, true, tokens
		ver.Current = "server_tokens on"
		if !seen {
			ver.Current += " (default)"
		}
		ver.Detail = "Every answer names the exact version, so attackers can look up which flaws fit."
	}
	result(&tls, "No outdated protocol is turned on", "TLS 1.0, TLS 1.1 and SSL 3 can be broken by someone between the visitor and the server.")
	result(&list, "No file lists", "Visitors can see and download every file in the folder, also the ones nobody links to.")
	return []Check{ver, tls, list}
}

// result decides a check by its items.
func result(c *Check, good, why string) {
	c.Status, c.Current = StatusPass, good
	if len(c.Items) > 0 {
		c.Status, c.Current, c.Detail, c.AutoFix = StatusFail, listOf(c.Items, 5), why, true
	}
}

func notUsed(why string, cs ...Check) []Check {
	for i := range cs {
		cs[i].Status, cs[i].Detail, cs[i].AutoFix = StatusNotApplicable, why, false
	}
	return cs
}

// ---------------------------------------------------------------- Apache

// apacheMain returns the main settings file, the folder its paths start from
// and the folder for extra settings.
func apacheMain(sys System) (main, root, extra string) {
	switch {
	case exists(sys, "/etc/apache2/apache2.conf"):
		return "/etc/apache2/apache2.conf", "/etc/apache2", "/etc/apache2/conf-enabled"
	case exists(sys, "/etc/httpd/conf/httpd.conf"):
		return "/etc/httpd/conf/httpd.conf", "/etc/httpd", "/etc/httpd/conf.d"
	}
	return "", "", ""
}

func apacheLines(sys System) (lines []confLine) {
	main, root, _ := apacheMain(sys)
	seen := map[string]bool{}
	var walk func(p string, depth int)
	walk = func(p string, depth int) {
		if depth > 8 || seen[p] {
			return
		}
		seen[p] = true
		b, err := sys.ReadFile(p)
		if err != nil {
			return
		}
		for i, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			key, val := splitDirective(l)
			switch strings.ToLower(key) {
			case "include", "includeoptional":
				for _, f := range globAll(sys, absoluteFrom(root, strings.Trim(val, `"`))) {
					walk(f, depth+1)
				}
				continue
			}
			lines = append(lines, confLine{p, i + 1, key, val})
		}
	}
	if main != "" {
		walk(main, 0)
	}
	return lines
}

// apacheOldTLS says whether an SSLProtocol value leaves an outdated protocol
// on. The words are read from left to right, as Apache does.
func apacheOldTLS(val string) bool {
	on := map[string]bool{}
	all := []string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}
	for i, w := range strings.Fields(strings.ToLower(val)) {
		name, set := strings.TrimLeft(w, "+-"), !strings.HasPrefix(w, "-")
		if i == 0 || !strings.ContainsAny(w[:1], "+-") {
			on = map[string]bool{}
		}
		if name == "all" {
			for _, p := range all {
				on[p] = set
			}
			continue
		}
		on[name] = set
	}
	return on["sslv3"] || on["tlsv1"] || on["tlsv1.1"]
}

func apacheChecks(h *linuxFacts) []Check {
	ver := Check{ID: idApacheVersion, Title: "Apache does not tell its version", Severity: core.SevLow, Expected: "ServerTokens Prod, ServerSignature Off",
		Fix: "Set \"ServerTokens Prod\" and \"ServerSignature Off\" in the Apache settings and reload Apache."}
	tls := Check{ID: idApacheTLS, Title: "Apache refuses outdated encryption", Severity: core.SevMedium, Expected: "SSLProtocol -all +TLSv1.2 +TLSv1.3",
		Fix: "Set \"SSLProtocol -all +TLSv1.2 +TLSv1.3\" everywhere SSLProtocol is set and reload Apache."}
	trace := Check{ID: idApacheTrace, Title: "Apache does not answer TRACE requests", Severity: core.SevLow, Expected: "TraceEnable Off",
		Fix: "Set \"TraceEnable Off\" in the Apache settings and reload Apache."}
	list := Check{ID: idApacheListing, Title: "Apache does not list the files of a folder", Severity: core.SevMedium, Expected: "Options without Indexes",
		Fix:    "Take \"Indexes\" out of the Options lines listed and reload Apache.",
		ByName: "Some sites offer their file lists on purpose, such as a download area."}
	main, _, _ := apacheMain(h.sys)
	if main == "" {
		return notUsed("Apache is not installed.", ver, tls, trace, list)
	}
	tokens, sig, tr := "OS", "Off", "On"
	for _, l := range apacheLines(h.sys) {
		switch strings.ToLower(l.key) {
		case "servertokens":
			tokens = l.val
		case "serversignature":
			sig = l.val
		case "traceenable":
			tr = l.val
		case "sslprotocol":
			if apacheOldTLS(l.val) {
				tls.Items = append(tls.Items, l.String())
			}
		case "options":
			for _, o := range strings.Fields(l.val) {
				if o = strings.TrimPrefix(strings.ToLower(o), "+"); o == "indexes" || o == "all" {
					list.Items = append(list.Items, l.String())
				}
			}
		}
	}
	if t := strings.ToLower(firstField(tokens)); t != "prod" && t != "productonly" {
		ver.Items = append(ver.Items, "ServerTokens "+tokens)
	}
	if strings.ToLower(firstField(sig)) != "off" {
		ver.Items = append(ver.Items, "ServerSignature "+sig)
	}
	if strings.ToLower(firstField(tr)) != "off" {
		trace.Items = append(trace.Items, "TraceEnable "+tr)
	}
	result(&ver, "The version is hidden", "Every answer names the version and the system, so attackers can look up which flaws fit.")
	result(&tls, "No outdated protocol is turned on", "TLS 1.0, TLS 1.1 and SSL 3 can be broken by someone between the visitor and the server.")
	result(&trace, "TraceEnable Off", "TRACE sends a request back as it came. It has no use for a website and helps to find out what proxies add.")
	result(&list, "No file lists", "Visitors can see and download every file in the folder, also the ones nobody links to.")
	return []Check{ver, tls, trace, list}
}

// ---------------------------------------------------------------- PHP

func phpInis(sys System) []string {
	return globAll(sys, "/etc/php/*/fpm/php.ini", "/etc/php/*/apache2/php.ini", "/etc/php.ini")
}

func phpPools(sys System) []string {
	return globAll(sys, "/etc/php/*/fpm/pool.d/*.conf", "/etc/php-fpm.d/*.conf")
}

// phpWrong are settings that must be off on a server.
var phpWrong = []string{"expose_php", "display_errors", "allow_url_include"}

// iniValue reads the last value of a key, or def.
func iniValue(text, key, def string) string {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, ";") || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == key {
			v, _, _ = strings.Cut(v, ";")
			def = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return def
}

func iniOn(v string) bool {
	switch strings.ToLower(v) {
	case "", "0", "off", "no", "false", "none", "stderr":
		return false
	}
	return true
}

func phpChecks(h *linuxFacts) []Check {
	ini := Check{ID: idPHPSettings, Title: "PHP does not show errors or its version to visitors", Severity: core.SevMedium, Expected: "expose_php, display_errors and allow_url_include are Off",
		Fix: "Set the values listed to Off in php.ini and reload PHP-FPM or Apache."}
	pool := Check{ID: idPHPPools, Title: "PHP-FPM runs as its own user and takes local connections only", Severity: core.SevHigh, Expected: "user is not root, listen is a socket or 127.0.0.1",
		Fix:    "In the pool file set \"user\" to a normal user such as www-data, and \"listen\" to a socket such as /run/php/php-fpm.sock or to 127.0.0.1:9000.",
		ByName: "Web servers on other machines can no longer reach PHP here, and PHP no longer runs with the rights of root."}
	inis, pools := phpInis(h.sys), phpPools(h.sys)
	if len(inis) == 0 {
		ini = notUsed("PHP is not installed for a web server.", ini)[0]
	} else {
		defaults := map[string]string{"expose_php": "On", "display_errors": "On", "allow_url_include": "Off"}
		for _, f := range inis {
			t := h.read(f)
			for _, k := range phpWrong {
				if v := iniValue(t, k, defaults[k]); iniOn(v) {
					ini.Items = append(ini.Items, f+": "+k+" = "+v)
				}
			}
		}
		result(&ini, "Off", "Error texts show file names and parts of queries, and the version tells attackers which flaws fit.")
	}
	if len(pools) == 0 {
		return []Check{ini, notUsed("PHP-FPM is not installed.", pool)[0]}
	}
	for _, f := range pools {
		t := h.read(f)
		if u := iniValue(t, "user", ""); u == "root" || u == "0" {
			pool.Items = append(pool.Items, f+": user = "+u)
		}
		if l := iniValue(t, "listen", ""); poolIsOpen(t, l) {
			pool.Items = append(pool.Items, f+": listen = "+l)
		}
	}
	result(&pool, "Every pool has its own user and is local", "Anyone who reaches the port of PHP-FPM can run code here, and a pool of root gives away the whole machine.")
	return []Check{ini, pool}
}

// ---------------------------------------------------------------- certificates

// certUse is a certificate and key that a web server is set up with.
func webCertificates(sys System) (certs, keys []string) {
	add := func(list []string, root, p string) []string {
		p = strings.Trim(firstWord(p), `"'`)
		if p == "" || strings.Contains(p, "$") || strings.HasPrefix(p, "data:") || strings.HasPrefix(p, "engine:") {
			return list
		}
		return appendOnce(list, absoluteFrom(root, p))
	}
	if exists(sys, nginxConf) {
		lines, _ := nginxLines(sys)
		for _, l := range lines {
			switch l.key {
			case "ssl_certificate":
				certs = add(certs, "/etc/nginx", l.val)
			case "ssl_certificate_key":
				keys = add(keys, "/etc/nginx", l.val)
			}
		}
	}
	_, root, _ := apacheMain(sys)
	for _, l := range apacheLines(sys) {
		switch strings.ToLower(l.key) {
		case "sslcertificatefile":
			certs = add(certs, root, l.val)
		case "sslcertificatekeyfile":
			keys = add(keys, root, l.val)
		}
	}
	return certs, keys
}

func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

func keyFiles(sys System) []string {
	_, keys := webCertificates(sys)
	return keys
}

// certProblem says what is wrong with a certificate, or "".
func certProblem(c *x509.Certificate, now time.Time) string {
	switch left := c.NotAfter.Sub(now); {
	case left <= 0:
		return "expired on " + c.NotAfter.Format("2 January 2006")
	case left < 14*24*time.Hour:
		return fmt.Sprintf("ends on %s, in %d days", c.NotAfter.Format("2 January 2006"), int(left.Hours()/24))
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Sprintf("has a weak key (RSA %d bits)", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return fmt.Sprintf("has a weak key (%d bits)", k.Curve.Params().BitSize)
		}
	}
	switch c.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		return "is signed with SHA-1 or MD5"
	}
	return ""
}

func certificateChecks(h *linuxFacts) []Check {
	cert := Check{ID: idCertificates, Title: "Website certificates are valid and strong", Severity: core.SevHigh, Expected: "Valid for 14 days or more, RSA 2048 or better",
		Fix: "Renew the certificate, for example: sudo certbot renew. Then reload the web server and check that renewal runs by itself: systemctl list-timers"}
	key := Check{ID: idKeyFiles, Title: "Private keys of websites are private", Severity: core.SevHigh, Expected: "0640 or tighter",
		Fix: "Run: sudo chmod 600 <key file>"}
	certs, keys := webCertificates(h.sys)
	if len(certs) == 0 {
		cert = notUsed("No web server here uses a certificate.", cert)[0]
	} else {
		read := 0
		for _, f := range certs {
			b, err := h.sys.ReadFile(f)
			if err != nil {
				if notExist(err) {
					cert.Items = append(cert.Items, f+" does not exist")
				}
				continue
			}
			for { // the first certificate of the file is the website's own
				var blk *pem.Block
				if blk, b = pem.Decode(b); blk == nil {
					break
				}
				if blk.Type != "CERTIFICATE" {
					continue
				}
				if x, err := x509.ParseCertificate(blk.Bytes); err == nil {
					read++
					if p := certProblem(x, time.Now()); p != "" {
						cert.Items = append(cert.Items, path.Clean(f)+" "+p)
					}
				}
				break
			}
		}
		result(&cert, fmt.Sprintf("%d certificate(s) checked", read), "Browsers warn visitors away from a website whose certificate has ended or is weak.")
		cert.AutoFix = false
		if read == 0 && len(cert.Items) == 0 {
			cert.Status, cert.Current, cert.Detail = StatusUnknown, "", "The certificate files could not be read. Run with sudo."
		}
	}
	if len(keys) == 0 {
		return []Check{cert, notUsed("No web server here uses a private key.", key)[0]}
	}
	if setModeResult(&key, problemsOf(h.sys, idKeyFiles)); key.Status == StatusFail {
		key.Detail = "Whoever can read the key can pretend to be the website."
	}
	return []Check{cert, key}
}
