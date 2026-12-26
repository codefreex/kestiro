// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func jsonEncode(w http.ResponseWriter, v any) error {
	return json.NewEncoder(w).Encode(v)
}

func (p *Proxy) refuse(w http.ResponseWriter, d Decision) {
	http.Error(w, d.Summary(), http.StatusForbidden)
}

func (p *Proxy) pass(w http.ResponseWriter, r *http.Request, upstream string) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, upstream, nil)
	if err != nil {
		http.Error(w, "bad upstream", http.StatusBadGateway)
		return
	}
	req.Header.Set("User-Agent", r.UserAgent())
	resp, err := p.Registry.Client.Do(req)
	if err != nil {
		p.logErr(err.Error())
		http.Error(w, "the registry could not be reached", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Content-Type") {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) decide(r *http.Request, eco, name, version string) Decision {
	pkg := Package{Ecosystem: eco, Name: name, Version: version}
	if p.Checker == nil {
		return Decision{Package: pkg, Verdict: Allow}
	}
	return p.Checker.CheckOffline(pkg)
}

// serveGo is a GOPROXY for module downloads.
func (p *Proxy) serveGo(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/go/")
	mod, file, ok := splitGoPath(rest)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(file, "@v/") && strings.HasSuffix(file, ".info") || strings.HasSuffix(file, ".mod") || strings.HasSuffix(file, ".zip") {
		ver := strings.TrimSuffix(strings.TrimPrefix(file, "@v/"), ".info")
		ver = strings.TrimSuffix(ver, ".mod")
		ver = strings.TrimSuffix(ver, ".zip")
		d := p.decide(r, Go, mod, ver)
		p.note(r.Context(), d, clientOf(r))
		if d.Verdict == Block {
			p.refuse(w, d)
			return
		}
	}
	if file == "@v/list" && p.Checker != nil {
		vers, err := p.Registry.GoVersions(r.Context(), mod)
		if err != nil {
			http.Error(w, "the registry could not be reached", http.StatusBadGateway)
			return
		}
		var keep []string
		for _, v := range vers {
			d := p.decide(r, Go, mod, v)
			if d.Verdict != Block {
				keep = append(keep, v)
			} else {
				p.note(r.Context(), d, clientOf(r))
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, strings.Join(keep, "\n"))
		if len(keep) > 0 {
			fmt.Fprint(w, "\n")
		}
		return
	}
	p.pass(w, r, p.Registry.goBase()+"/"+escapeGoModule(mod)+"/"+file)
}

func splitGoPath(rest string) (module, file string, ok bool) {
	for _, mark := range []string{"/@v/", "/@latest"} {
		if i := strings.Index(rest, mark); i > 0 {
			mod, err := url.PathUnescape(rest[:i])
			if err != nil {
				mod = rest[:i]
			}
			return mod, rest[i+1:], true
		}
	}
	return "", "", false
}

// serveMaven proxies Maven metadata and artifacts.
func (p *Proxy) serveMaven(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/maven/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) < 3 {
		http.NotFound(w, r)
		return
	}
	file := parts[len(parts)-1]
	artifact := parts[len(parts)-2]
	var version, groupParts []string
	if file == "maven-metadata.xml" {
		groupParts = parts[:len(parts)-2]
	} else if len(parts) >= 4 {
		version = []string{parts[len(parts)-2]}
		artifact = parts[len(parts)-3]
		groupParts = parts[:len(parts)-3]
	} else {
		http.NotFound(w, r)
		return
	}
	group := strings.Join(groupParts, ".")
	name := group + ":" + artifact
	if len(version) == 1 {
		d := p.decide(r, Maven, name, version[0])
		p.note(r.Context(), d, clientOf(r))
		if d.Verdict == Block {
			p.refuse(w, d)
			return
		}
	}
	p.pass(w, r, p.Registry.mavenBase()+"/"+rest)
}

// serveCrates proxies the crates.io API and downloads.
func (p *Proxy) serveCrates(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/crates/"), "/")
	parts := strings.Split(rest, "/")
	// api/v1/crates/{name} or api/v1/crates/{name}/{version}/download
	if len(parts) >= 4 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "crates" {
		name := parts[3]
		if len(parts) >= 6 && parts[5] == "download" {
			d := p.decide(r, Crates, name, parts[4])
			p.note(r.Context(), d, clientOf(r))
			if d.Verdict == Block {
				p.refuse(w, d)
				return
			}
		}
	}
	p.pass(w, r, p.Registry.cratesBase()+"/"+rest)
}

// serveComposer proxies Packagist metadata.
func (p *Proxy) serveComposer(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/composer/")
	if strings.HasPrefix(rest, "p2/") && strings.HasSuffix(rest, ".json") && p.Checker != nil {
		name := strings.TrimSuffix(strings.TrimPrefix(rest, "p2/"), ".json")
		doc, err := p.Registry.PackagistProject(r.Context(), name)
		if err != nil {
			http.Error(w, "the registry could not be reached", http.StatusBadGateway)
			return
		}
		for pkg, vers := range doc.Packages {
			kept := vers[:0]
			for _, v := range vers {
				d := p.decide(r, Packagist, pkg, strings.TrimPrefix(v.Version, "v"))
				if d.Verdict == Block {
					p.note(r.Context(), d, clientOf(r))
					continue
				}
				kept = append(kept, v)
			}
			doc.Packages[pkg] = kept
		}
		w.Header().Set("Content-Type", "application/json")
		_ = jsonEncode(w, doc)
		return
	}
	p.pass(w, r, p.Registry.packagistBase()+"/"+rest)
}
