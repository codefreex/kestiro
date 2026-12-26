// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Proxy is the package firewall: npm clients use it as their registry
// (http://host:port/) and pip/uv use it as their index
// (http://host:port/pypi/simple/). Blocked releases are removed from the
// package lists, so installs fall back to the newest acceptable release, and
// direct downloads of a blocked release are refused with a reason.
type Proxy struct {
	Registry *Registry
	Checker  *Checker
	Log      *Log
	// PublicURL is the address clients use to reach the proxy. When empty
	// it is taken from each request's Host header.
	PublicURL string
	// OnBlock is told about every refused release (after logging).
	OnBlock func(d Decision, client string)
	// ErrorLog receives upstream errors (never request contents).
	ErrorLog func(msg string)

	mu     sync.Mutex
	logged map[string]time.Time
}

func (p *Proxy) base(r *http.Request) string {
	if p.PublicURL != "" {
		return strings.TrimRight(p.PublicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func clientOf(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// note logs a blocked or warned decision once per release per hour.
func (p *Proxy) note(ctx context.Context, d Decision, client string) {
	if d.Verdict == Allow {
		return
	}
	key := d.Ecosystem + "|" + d.Name + "|" + d.Version + "|" + string(d.Verdict)
	p.mu.Lock()
	if p.logged == nil {
		p.logged = map[string]time.Time{}
	}
	last, seen := p.logged[key]
	if !seen || time.Since(last) > time.Hour {
		p.logged[key] = time.Now()
	}
	p.mu.Unlock()
	if seen && time.Since(last) <= time.Hour {
		return
	}
	if p.Log != nil {
		if err := p.Log.Record(ctx, d, client, "proxy"); err != nil && p.ErrorLog != nil {
			p.ErrorLog(err.Error())
		}
	}
	if d.Verdict == Block && p.OnBlock != nil {
		p.OnBlock(d, client)
	}
}

func (p *Proxy) logErr(msg string) {
	if p.ErrorLog != nil {
		p.ErrorLog(msg)
	}
}

// ServeHTTP routes npm and PyPI requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		fmt.Fprintln(w, "ok")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/pypi/") {
		p.servePyPI(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/go/") {
		p.serveGo(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/maven/") {
		p.serveMaven(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/crates/") {
		p.serveCrates(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/composer/") {
		p.serveComposer(w, r)
		return
	}
	p.serveNPM(w, r)
}

// ---------------------------------------------------------------------------
// npm

func npmError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// splitNPMPath returns the package name and the path segments after it.
func splitNPMPath(escaped string) (string, []string) {
	p := strings.ReplaceAll(strings.ReplaceAll(escaped, "%2f", "/"), "%2F", "/")
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if len(segs) == 0 || segs[0] == "" {
		return "", nil
	}
	if strings.HasPrefix(segs[0], "@") {
		if len(segs) < 2 {
			return "", nil
		}
		return segs[0] + "/" + segs[1], segs[2:]
	}
	return segs[0], segs[1:]
}

func (p *Proxy) serveNPM(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	if strings.HasPrefix(path, "/-/") {
		if r.Method == http.MethodGet || r.Method == http.MethodHead ||
			r.Method == http.MethodPost && strings.HasPrefix(path, "/-/npm/v1/security/") {
			p.stream(w, r, p.Registry.NPM+path+rawQuery(r))
			return
		}
		npmError(w, http.StatusMethodNotAllowed, "The Kestiro package firewall serves installs only. Publish and sign in directly at your registry.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		npmError(w, http.StatusMethodNotAllowed, "The Kestiro package firewall serves installs only. Publish directly to your registry.")
		return
	}
	name, rest := splitNPMPath(path)
	if name == "" {
		npmError(w, http.StatusNotFound, "not found")
		return
	}
	auth := r.Header.Get("Authorization")
	pk, err := p.Registry.NPMPackument(r.Context(), name, auth)
	if errors.Is(err, ErrMissing) {
		npmError(w, http.StatusNotFound, fmt.Sprintf("%s is not in the registry. If an AI assistant suggested it, the name may be made up.", name))
		return
	}
	if err != nil {
		p.logErr("npm metadata for a package could not be fetched: " + err.Error())
		npmError(w, http.StatusBadGateway, "The package firewall could not reach the registry: "+err.Error())
		return
	}
	client := clientOf(r)
	switch {
	case len(rest) == 0:
		doc, blocked, kept := p.filterPackument(r.Context(), pk, name, p.base(r), client)
		if kept == 0 && len(blocked) > 0 {
			npmError(w, http.StatusForbidden, fmt.Sprintf("Blocked by the Kestiro package firewall: every version of %s is refused (%s)", name, blocked[len(blocked)-1].Summary()))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(doc)
	case len(rest) == 1:
		v := pk.Resolve(rest[0])
		if v == "" {
			npmError(w, http.StatusNotFound, fmt.Sprintf("%s has no version or tag %q", name, rest[0]))
			return
		}
		if rest[0] != v { // a tag: point it at an acceptable version
			doc, _, _ := p.filterPackument(r.Context(), pk, name, p.base(r), client)
			tags, _ := doc["dist-tags"].(map[string]any)
			tv, _ := tags[rest[0]].(string)
			vs, _ := doc["versions"].(map[string]any)
			if vd, ok := vs[tv]; ok {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(vd)
				return
			}
		}
		d := p.Checker.Decide(pk.NPMPackage(name, v))
		p.note(r.Context(), d, client)
		if d.Verdict == Block {
			npmError(w, http.StatusForbidden, fmt.Sprintf("Blocked by the Kestiro package firewall: %s@%s: %s", name, v, d.Summary()))
			return
		}
		doc := rewriteVersion(pk.Versions()[v], p.Registry.NPM, p.base(r))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	case len(rest) == 2 && rest[0] == "-":
		file := rest[1]
		short := name
		if i := strings.IndexByte(name, '/'); i >= 0 {
			short = name[i+1:]
		}
		v := strings.TrimSuffix(strings.TrimPrefix(file, short+"-"), ".tgz")
		if v == file || !strings.HasSuffix(file, ".tgz") {
			npmError(w, http.StatusNotFound, "not a package file")
			return
		}
		if _, ok := pk.Versions()[v]; !ok {
			npmError(w, http.StatusNotFound, fmt.Sprintf("%s has no version %s", name, v))
			return
		}
		d := p.Checker.Decide(pk.NPMPackage(name, v))
		p.note(r.Context(), d, client)
		if d.Verdict == Block {
			npmError(w, http.StatusForbidden, fmt.Sprintf("Blocked by the Kestiro package firewall: %s@%s: %s", name, v, d.Summary()))
			return
		}
		// Download from the configured registry only: a package document
		// could name any host, and the client's credentials go with the
		// request.
		target := p.Registry.NPM + path
		if doc, ok := pk.Versions()[v]; ok {
			if dist, _ := doc["dist"].(map[string]any); dist != nil {
				if tb, _ := dist["tarball"].(string); sameOrigin(tb, p.Registry.NPM) {
					target = tb
				}
			}
		}
		p.stream(w, r, target)
	default:
		npmError(w, http.StatusNotFound, "not found")
	}
}

// sameOrigin reports whether u has the scheme and host of base.
func sameOrigin(u, base string) bool {
	a, err1 := url.Parse(u)
	b, err2 := url.Parse(base)
	return err1 == nil && err2 == nil && a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host)
}

func rawQuery(r *http.Request) string {
	if r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}

// rewriteVersion copies a version document with its download address
// pointed at the proxy.
func rewriteVersion(doc map[string]any, upstream, base string) map[string]any {
	out := make(map[string]any, len(doc))
	for k, v := range doc {
		out[k] = v
	}
	if dist, ok := doc["dist"].(map[string]any); ok {
		nd := make(map[string]any, len(dist))
		for k, v := range dist {
			nd[k] = v
		}
		if tb, _ := dist["tarball"].(string); strings.HasPrefix(tb, upstream+"/") {
			nd["tarball"] = base + strings.TrimPrefix(tb, upstream)
		}
		out["dist"] = nd
	}
	return out
}

// filterPackument returns a copy of the document without blocked versions,
// with dist-tags moved to the newest acceptable version.
func (p *Proxy) filterPackument(ctx context.Context, pk *Packument, name, base, client string) (map[string]any, []Decision, int) {
	out := make(map[string]any, len(pk.Raw))
	for k, v := range pk.Raw {
		out[k] = v
	}
	versions := pk.Versions()
	kept := map[string]any{}
	var blocked []Decision
	keptList := []string{}
	for v, doc := range versions {
		d := p.Checker.Decide(pk.NPMPackage(name, v))
		if d.Verdict == Block {
			blocked = append(blocked, d)
			p.note(ctx, d, client)
			continue
		}
		kept[v] = rewriteVersion(doc, p.Registry.NPM, base)
		keptList = append(keptList, v)
	}
	sort.Slice(blocked, func(i, j int) bool {
		c, _ := Compare(NPM, blocked[i].Version, blocked[j].Version)
		return c < 0
	})
	out["versions"] = kept
	if tm, ok := pk.Raw["time"].(map[string]any); ok {
		nt := map[string]any{}
		for k, v := range tm {
			if _, isVersion := versions[k]; isVersion {
				if _, ok := kept[k]; !ok {
					continue
				}
			}
			nt[k] = v
		}
		out["time"] = nt
	}
	sortVersions(NPM, keptList)
	tags := map[string]any{}
	for tag, v := range pk.DistTags() {
		if _, ok := kept[v]; ok {
			tags[tag] = v
			continue
		}
		wantStable := tag == "latest" || !IsPrerelease(NPM, v)
		best := ""
		for _, k := range keptList {
			if c, ok := Compare(NPM, k, v); !ok || c >= 0 {
				continue
			}
			if wantStable && IsPrerelease(NPM, k) {
				continue
			}
			best = k
		}
		if best != "" {
			tags[tag] = best
		}
	}
	out["dist-tags"] = tags
	return out, blocked, len(kept)
}

// stream passes a request to the upstream and copies the answer back.
func (p *Proxy) stream(w http.ResponseWriter, r *http.Request, target string) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		http.Error(w, "bad upstream address", http.StatusBadGateway)
		return
	}
	for _, h := range []string{"Accept", "Accept-Encoding", "Authorization", "If-None-Match", "If-Modified-Since",
		"Content-Type", "Npm-Command", "User-Agent"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if r.ContentLength > 0 {
		req.ContentLength = r.ContentLength
	}
	client := &http.Client{Timeout: 10 * time.Minute, Transport: p.Registry.Client.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			return nil
		}}
	resp, err := client.Do(req)
	if err != nil {
		p.logErr("upstream download failed: " + scrub(err).Error())
		http.Error(w, "The package firewall could not reach the registry.", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Length", "Content-Encoding", "ETag", "Last-Modified", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, resp.Body)
	}
}

// ---------------------------------------------------------------------------
// PyPI

func pypiError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintln(w, msg)
}

func (p *Proxy) servePyPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		pypiError(w, http.StatusMethodNotAllowed, "The Kestiro package firewall serves installs only. Upload directly to your index.")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/pypi")
	switch {
	case rest == "/simple/" || rest == "/simple":
		p.stream(w, r, p.Registry.PyPI+"/simple/")
	case strings.HasPrefix(rest, "/simple/"):
		project := strings.Trim(strings.TrimPrefix(rest, "/simple/"), "/")
		if project == "" || strings.Contains(project, "/") {
			pypiError(w, http.StatusNotFound, "not found")
			return
		}
		if NormalizeName(PyPI, project) != project {
			http.Redirect(w, r, "/pypi/simple/"+NormalizeName(PyPI, project)+"/", http.StatusMovedPermanently)
			return
		}
		p.serveSimple(w, r, project)
	case strings.HasPrefix(rest, "/files/"):
		p.serveFile(w, r, strings.TrimPrefix(rest, "/files"),
			strings.TrimPrefix(r.URL.EscapedPath(), "/pypi/files"))
	case strings.HasPrefix(rest, "/pypi/") && strings.HasSuffix(rest, "/json"):
		p.serveJSONAPI(w, r, strings.TrimSuffix(strings.TrimPrefix(rest, "/pypi/"), "/json"))
	default:
		pypiError(w, http.StatusNotFound, "not found")
	}
}

func (p *Proxy) serveSimple(w http.ResponseWriter, r *http.Request, project string) {
	sp, err := p.Registry.PyPIProject(r.Context(), project, r.Header.Get("Authorization"))
	if errors.Is(err, ErrMissing) {
		pypiError(w, http.StatusNotFound, project+" is not on the index. If an AI assistant suggested it, the name may be made up.")
		return
	}
	if err != nil {
		p.logErr("PyPI metadata for a project could not be fetched: " + err.Error())
		pypiError(w, http.StatusBadGateway, "The package firewall could not reach the index: "+err.Error())
		return
	}
	client := clientOf(r)
	base := p.base(r)
	decisions := map[string]Decision{}
	var kept []map[string]any
	var lastBlock Decision
	// Group the files by version once: large projects list thousands of
	// files, and building each version's package from scratch re-reads them all.
	versions := sp.Versions()
	for _, f := range sp.SimpleFiles() {
		fn, _ := f["filename"].(string)
		_, v, ok := FileVersion(fn)
		if ok {
			d, done := decisions[v]
			if !done {
				pkg := Package{Ecosystem: PyPI, Name: project, Version: v}
				if vi := versions[v]; vi != nil {
					pkg.PublishedAt = vi.Uploaded
				}
				d = p.Checker.Decide(pkg)
				decisions[v] = d
				p.note(r.Context(), d, client)
			}
			if d.Verdict == Block {
				lastBlock = d
				continue
			}
		}
		nf := make(map[string]any, len(f))
		for k, x := range f {
			nf[k] = x
		}
		if u, _ := f["url"].(string); u != "" {
			nf["url"] = p.rewriteFileURL(u, project, base)
		}
		kept = append(kept, nf)
	}
	if len(kept) == 0 && lastBlock.Name != "" {
		pypiError(w, http.StatusForbidden, fmt.Sprintf("Blocked by the Kestiro package firewall: every release of %s is refused (%s)", project, lastBlock.Summary()))
		return
	}
	if strings.Contains(r.Header.Get("Accept"), simpleJSON) {
		out := map[string]any{}
		for k, v := range sp.Raw {
			out[k] = v
		}
		out["files"] = kept
		if vs, ok := sp.Raw["versions"].([]any); ok {
			var nv []any
			for _, v := range vs {
				s, _ := v.(string)
				if d, ok := decisions[s]; ok && d.Verdict == Block {
					continue
				}
				nv = append(nv, v)
			}
			out["versions"] = nv
		}
		w.Header().Set("Content-Type", simpleJSON)
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Links for %s</title></head><body>\n<h1>Links for %s</h1>\n", html.EscapeString(project), html.EscapeString(project))
	for _, f := range kept {
		fn, _ := f["filename"].(string)
		href, _ := f["url"].(string)
		if hs, ok := f["hashes"].(map[string]any); ok {
			if sha, _ := hs["sha256"].(string); sha != "" && !strings.Contains(href, "#") {
				href += "#sha256=" + sha
			}
		}
		attrs := ""
		if rp, _ := f["requires-python"].(string); rp != "" {
			attrs += ` data-requires-python="` + html.EscapeString(rp) + `"`
		}
		switch y := f["yanked"].(type) {
		case string:
			attrs += ` data-yanked="` + html.EscapeString(y) + `"`
		case bool:
			if y {
				attrs += ` data-yanked=""`
			}
		}
		for _, key := range []string{"core-metadata", "dist-info-metadata"} {
			switch m := f[key].(type) {
			case map[string]any:
				if sha, _ := m["sha256"].(string); sha != "" {
					attrs += ` data-` + key + `="sha256=` + html.EscapeString(sha) + `"`
				}
			case bool:
				if m {
					attrs += ` data-` + key + `="true"`
				}
			}
		}
		fmt.Fprintf(w, "<a href=\"%s\"%s>%s</a><br/>\n", html.EscapeString(href), attrs, html.EscapeString(fn))
	}
	fmt.Fprint(w, "</body></html>\n")
}

// rewriteFileURL points a file at the proxy when it lives on the files host.
func (p *Proxy) rewriteFileURL(u, project, base string) string {
	if strings.HasPrefix(u, p.Registry.PyPIFiles+"/") {
		return base + "/pypi/files" + strings.TrimPrefix(u, p.Registry.PyPIFiles)
	}
	if !strings.Contains(u, "://") && !strings.HasPrefix(u, "/") {
		// Relative to the project page on the upstream index.
		ref, err := url.Parse(p.Registry.PyPI + "/simple/" + project + "/")
		if err == nil {
			if abs, err := ref.Parse(u); err == nil {
				return abs.String()
			}
		}
	}
	return u
}

// serveFile checks and passes on a package file download. rest is the
// decoded path below /pypi/files and escaped the same path as sent. The
// upstream address is built from the escaped form, and a path whose decoded
// form holds ?, # or a .. segment is refused: otherwise the file that is
// checked (the last segment) and the file that is fetched could differ.
func (p *Proxy) serveFile(w http.ResponseWriter, r *http.Request, rest, escaped string) {
	if strings.ContainsAny(rest, "?#\\") || strings.Contains("/"+rest+"/", "/../") || strings.Contains("/"+rest+"/", "/./") {
		pypiError(w, http.StatusNotFound, "not a package file")
		return
	}
	fn := rest[strings.LastIndexByte(rest, '/')+1:]
	project, version, ok := FileVersion(fn)
	if !ok {
		pypiError(w, http.StatusNotFound, "not a package file")
		return
	}
	pkg := Package{Ecosystem: PyPI, Name: project, Version: version}
	if sp, err := p.Registry.PyPIProject(r.Context(), project, r.Header.Get("Authorization")); err == nil {
		pkg = sp.PyPIPackage(project, version)
	}
	d := p.Checker.Decide(pkg)
	p.note(r.Context(), d, clientOf(r))
	if d.Verdict == Block {
		pypiError(w, http.StatusForbidden, fmt.Sprintf("Blocked by the Kestiro package firewall: %s %s: %s", project, version, d.Summary()))
		return
	}
	p.stream(w, r, p.Registry.PyPIFiles+escaped)
}

// serveJSONAPI filters PyPI's JSON API (/pypi/<project>[/<version>]/json).
func (p *Proxy) serveJSONAPI(w http.ResponseWriter, r *http.Request, spec string) {
	project, version, _ := strings.Cut(spec, "/")
	b, status, err := p.Registry.fetch(r.Context(), p.Registry.PyPI+"/pypi/"+url.PathEscape(project)+"/"+
		func() string {
			if version != "" {
				return url.PathEscape(version) + "/"
			}
			return ""
		}()+"json", "application/json", r.Header.Get("Authorization"))
	if err != nil {
		if status == 0 {
			status = http.StatusBadGateway
		}
		pypiError(w, status, err.Error())
		return
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		pypiError(w, http.StatusBadGateway, "the index answer could not be read")
		return
	}
	client := clientOf(r)
	earliest := func(files []any) *time.Time {
		var t *time.Time
		for _, f := range files {
			m, _ := f.(map[string]any)
			s, _ := m["upload_time_iso_8601"].(string)
			if x, err := time.Parse(time.RFC3339Nano, s); err == nil && (t == nil || x.Before(*t)) {
				t = &x
			}
		}
		return t
	}
	base := p.base(r)
	// rewrite points file addresses at the proxy so downloads are checked
	// too (clients such as Poetry download what the JSON API lists).
	rewrite := func(files []any) []any {
		out := make([]any, 0, len(files))
		for _, f := range files {
			m, ok := f.(map[string]any)
			if !ok {
				continue
			}
			nm := make(map[string]any, len(m))
			for k, x := range m {
				nm[k] = x
			}
			if u, _ := m["url"].(string); u != "" {
				nm["url"] = p.rewriteFileURL(u, NormalizeName(PyPI, project), base)
			}
			out = append(out, nm)
		}
		return out
	}
	urls, _ := doc["urls"].([]any)
	shown := version
	if shown == "" {
		// The project document describes its latest release in info and urls.
		if info, ok := doc["info"].(map[string]any); ok {
			shown, _ = info["version"].(string)
		}
	}
	if shown != "" {
		d := p.Checker.Decide(Package{Ecosystem: PyPI, Name: project, Version: shown, PublishedAt: earliest(urls)})
		p.note(r.Context(), d, client)
		if d.Verdict == Block {
			if version != "" {
				pypiError(w, http.StatusForbidden, fmt.Sprintf("Blocked by the Kestiro package firewall: %s %s: %s", project, version, d.Summary()))
				return
			}
			// The latest release is refused: list none of its files.
			urls = nil
		}
	}
	doc["urls"] = rewrite(urls)
	if rels, ok := doc["releases"].(map[string]any); ok {
		nr := map[string]any{}
		for v, files := range rels {
			fl, _ := files.([]any)
			d := p.Checker.Decide(Package{Ecosystem: PyPI, Name: project, Version: v, PublishedAt: earliest(fl)})
			if d.Verdict == Block {
				p.note(r.Context(), d, client)
				continue
			}
			nr[v] = rewrite(fl)
		}
		doc["releases"] = nr
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}
