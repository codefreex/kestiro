// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Ref is an image name in full.
type Ref struct {
	Host   string // docker.io, ghcr.io, registry.example.com:5000
	Repo   string // library/nginx
	Tag    string
	Digest string // sha256:...
}

var (
	repoName   = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagName    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	digestName = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hostName   = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?$`)
)

// ParseRef reads an image name the way Kubernetes does.
func ParseRef(s string) (Ref, error) {
	bad := fmt.Errorf("%q is not an image name", clip(s, 200))
	r := Ref{Host: "docker.io"}
	rest := s
	if name, d, ok := strings.Cut(rest, "@"); ok {
		if !digestName.MatchString(d) {
			return r, bad
		}
		rest, r.Digest = name, d
	}
	if i := strings.LastIndex(rest, ":"); i > strings.LastIndex(rest, "/") {
		rest, r.Tag = rest[:i], rest[i+1:]
		if !tagName.MatchString(r.Tag) {
			return r, bad
		}
	}
	if first, more, ok := strings.Cut(rest, "/"); ok && isHost(first) {
		r.Host, rest = oneHost(first), more
	}
	if r.Host == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	r.Repo = rest
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	if !hostName.MatchString(r.Host) || !repoName.MatchString(r.Repo) || len(r.Repo) > 255 {
		return r, bad
	}
	return r, nil
}

func isHost(s string) bool { return strings.ContainsAny(s, ".:") || s == "localhost" }

// oneHost gives a registry one name, however it is written, so that a rule
// about it cannot be passed by with another spelling.
func oneHost(s string) string {
	s = strings.TrimSuffix(strings.ToLower(s), ":443")
	switch s {
	case "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return "docker.io"
	}
	return s
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// Name is the image without tag and digest.
func (r Ref) Name() string { return r.Host + "/" + r.Repo }

func (r Ref) String() string {
	s := r.Name()
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// fullPattern writes a pattern such as nginx or acme/* with the registry that
// Kubernetes adds to it, so that a pattern means the same as an image name.
func fullPattern(p string) string {
	first, rest, ok := strings.Cut(p, "/")
	if ok && isHost(first) {
		first = oneHost(first)
		p = first + "/" + rest
	}
	switch {
	case strings.HasPrefix(p, "*"), digestName.MatchString(p), strings.HasPrefix(p, "sha256:"):
		return p
	case !ok:
		return "docker.io/library/" + p
	case first == "docker.io" && !strings.Contains(rest, "/") && rest != "*":
		return "docker.io/library/" + rest
	case isHost(first) || strings.Contains(first, "*"):
		return p
	}
	return "docker.io/" + p
}

// imageFits says whether an image fits one of the patterns. A pattern without
// a tag fits every version.
func imageFits(patterns []string, image string) bool {
	r, err := ParseRef(image)
	if err != nil {
		return false
	}
	return r.fits(patterns)
}

func (r Ref) fits(patterns []string) bool {
	for _, p := range patterns {
		p = fullPattern(p)
		if p == r.Digest || fits(p, r.Name()) || r.Tag != "" && fits(p, r.Name()+":"+r.Tag) || r.Digest != "" && (fits(p, r.Name()+"@"+r.Digest) || fits(p, r.String())) {
			return true
		}
	}
	return false
}

// Registry reads images from their registries. It never writes.
type Registry struct {
	// Plain lists registries, with their port, that are asked without
	// encryption. Only these may be on this machine.
	Plain []string
	// Logins is a Docker config.json with the sign-ins, or empty.
	Logins string
	Client *http.Client

	once   sync.Once
	client *http.Client
	mu     sync.Mutex
	tokens map[string]token
}

type token struct {
	header string
	until  time.Time
}

const (
	typeIndex    = "application/vnd.oci.image.index.v1+json"
	typeManifest = "application/vnd.oci.image.manifest.v1+json"
	typeList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	typeDocker   = "application/vnd.docker.distribution.manifest.v2+json"
	maxManifest  = 8 << 20
)

// errNotThere means that the registry answered and has no such thing.
var errNotThere = errors.New("the registry does not have it")

// unavailable is an error that says nothing about the image: the registry
// cannot be reached or does not let Kestiro in. A broken file in the registry
// is not such an error, so nobody can get past a check with one.
type unavailable struct{ error }

func (u unavailable) Unwrap() error { return u.error }

func away(err error) bool {
	var u unavailable
	return errors.As(err, &u) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

type descriptor struct {
	MediaType    string            `json:"mediaType"`
	ArtifactType string            `json:"artifactType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	Annotations  map[string]string `json:"annotations"`
	Platform     *struct {
		OS   string `json:"os"`
		Arch string `json:"architecture"`
	} `json:"platform"`
}

type manifest struct {
	MediaType    string            `json:"mediaType"`
	ArtifactType string            `json:"artifactType"`
	Config       descriptor        `json:"config"`
	Layers       []descriptor      `json:"layers"`
	Manifests    []descriptor      `json:"manifests"`
	Annotations  map[string]string `json:"annotations"`
}

func (g *Registry) setup() {
	g.once.Do(func() {
		g.tokens = map[string]token{}
		if g.client = g.Client; g.client != nil {
			return
		}
		// Anyone who may create a pod chooses the address that is asked here,
		// so addresses that only this machine can reach are refused.
		notHere := func(_, addr string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil {
				return err
			}
			if a := ap.Addr().Unmap(); a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
				return errors.New("the address of the registry is not allowed")
			}
			return nil
		}
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			if !g.plain(addr) && !g.plain(strings.TrimSuffix(addr, ":80")) {
				d.Control = notHere
			}
			return d.DialContext(ctx, network, addr)
		}
		t.ResponseHeaderTimeout = 15 * time.Second
		g.client = &http.Client{Transport: t}
	})
}

// plain says whether the owner named this registry as one without encryption.
func (g *Registry) plain(host string) bool {
	return slices.ContainsFunc(g.Plain, func(p string) bool { return strings.EqualFold(p, host) })
}

func (g *Registry) base(host string) string {
	scheme := "https://"
	if g.plain(host) {
		scheme = "http://"
	}
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	return scheme + host
}

// get asks the registry, and signs in when it wants that.
func (g *Registry) get(ctx context.Context, method string, r Ref, path string, accept ...string) (*http.Response, error) {
	g.setup()
	u := g.base(r.Host) + "/v2/" + r.Repo + path
	key := r.Name()
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "kestiro-admission")
		if len(accept) > 0 {
			req.Header.Set("Accept", strings.Join(accept, ", "))
		}
		g.mu.Lock()
		if t := g.tokens[key]; t.header != "" && time.Now().Before(t.until) {
			req.Header.Set("Authorization", t.header)
		}
		g.mu.Unlock()
		res, err := g.client.Do(req)
		if err != nil {
			return nil, unavailable{hideQuery(err)}
		}
		switch {
		case res.StatusCode == http.StatusOK:
			return res, nil
		case res.StatusCode == http.StatusUnauthorized && try == 0:
			res.Body.Close()
			if err := g.signIn(ctx, r, key, res.Header.Values("WWW-Authenticate")); err != nil {
				return nil, unavailable{err}
			}
		default:
			res.Body.Close()
			if res.StatusCode == http.StatusNotFound {
				return nil, errNotThere
			}
			return nil, unavailable{fmt.Errorf("the registry %s answered %d", r.Host, res.StatusCode)}
		}
	}
}

// hideQuery takes the address out of an error: download addresses can carry
// a signature.
func hideQuery(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("the registry did not answer: %w", ue.Err)
	}
	return err
}

var challenge = regexp.MustCompile(`([a-z]+)="([^"]*)"`)

func (g *Registry) signIn(ctx context.Context, r Ref, key string, offers []string) error {
	user, pass := g.login(r.Host)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	keep := func(h string, d time.Duration) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if len(g.tokens) > 5000 {
			clear(g.tokens)
		}
		g.tokens[key] = token{h, time.Now().Add(d)}
	}
	for _, o := range offers {
		kind, rest, _ := strings.Cut(o, " ")
		if strings.EqualFold(kind, "basic") && user != "" {
			keep(basic, 10*time.Minute)
			return nil
		}
		if !strings.EqualFold(kind, "bearer") {
			continue
		}
		p := map[string]string{}
		for _, m := range challenge.FindAllStringSubmatch(rest, -1) {
			p[m[1]] = m[2]
		}
		u, err := url.Parse(p["realm"])
		if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && g.plain(r.Host)) {
			return fmt.Errorf("the registry %s asks to sign in at an address that is not safe", r.Host)
		}
		q := u.Query()
		if p["service"] != "" {
			q.Set("service", p["service"])
		}
		q.Set("scope", "repository:"+r.Repo+":pull")
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		if user != "" {
			req.Header.Set("Authorization", basic)
		}
		res, err := g.client.Do(req)
		if err != nil {
			return hideQuery(err)
		}
		var t struct {
			Token   string `json:"token"`
			Access  string `json:"access_token"`
			Expires int    `json:"expires_in"`
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&t)
		res.Body.Close()
		if t.Token == "" {
			t.Token = t.Access
		}
		if res.StatusCode != http.StatusOK || err != nil || t.Token == "" {
			return fmt.Errorf("signing in at the registry %s failed (%d)", r.Host, res.StatusCode)
		}
		life := time.Duration(max(t.Expires, 60)) * time.Second
		keep("Bearer "+t.Token, life*9/10)
		return nil
	}
	return fmt.Errorf("the registry %s wants a sign-in that is not set up", r.Host)
}

// login finds the sign-in for a registry in the Docker config file. The file
// is read each time, so a changed password works at once.
func (g *Registry) login(host string) (user, pass string) {
	if g.Logins == "" {
		return "", ""
	}
	b, err := os.ReadFile(g.Logins)
	if err != nil {
		return "", ""
	}
	var c struct {
		Auths map[string]struct {
			Auth, Username, Password string
		} `json:"auths"`
	}
	if json.Unmarshal(b, &c) != nil {
		return "", ""
	}
	for name, a := range c.Auths {
		n := strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://")
		n, _, _ = strings.Cut(n, "/")
		if oneHost(n) != host {
			continue
		}
		if a.Auth != "" {
			raw, err := base64.StdEncoding.DecodeString(a.Auth)
			if u, p, ok := strings.Cut(string(raw), ":"); err == nil && ok {
				return u, p
			}
		}
		return a.Username, a.Password
	}
	return "", ""
}

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// manifest reads a manifest by tag or digest and gives its digest too.
func (g *Registry) manifest(ctx context.Context, r Ref, at string) (*manifest, string, error) {
	res, err := g.get(ctx, http.MethodGet, r, "/manifests/"+at, typeIndex, typeManifest, typeList, typeDocker)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxManifest+1))
	if err != nil {
		return nil, "", err
	}
	if len(b) > maxManifest {
		return nil, "", errors.New("the description of the image is too large")
	}
	d := digestOf(b)
	if strings.HasPrefix(at, "sha256:") && d != at {
		return nil, "", errors.New("the registry gave another image than the one that was asked for")
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, "", fmt.Errorf("the description of the image cannot be read: %w", err)
	}
	return &m, d, nil
}

// Resolve gives the digest that an image name stands for now.
func (g *Registry) Resolve(ctx context.Context, r Ref) (string, error) {
	if r.Digest != "" {
		return r.Digest, nil
	}
	// This question does not count as a download at Docker Hub.
	res, err := g.get(ctx, http.MethodHead, r, "/manifests/"+r.Tag, typeIndex, typeManifest, typeList, typeDocker)
	if err == nil {
		res.Body.Close()
		if d := res.Header.Get("Docker-Content-Digest"); digestName.MatchString(d) {
			return d, nil
		}
	} else if errors.Is(err, errNotThere) {
		return "", err
	}
	_, d, err := g.manifest(ctx, r, r.Tag)
	return d, err
}

// blob reads a small file of an image and checks it.
func (g *Registry) blob(ctx context.Context, r Ref, digest string, limit int64) ([]byte, error) {
	if !digestName.MatchString(digest) {
		return nil, errors.New("the image names a file in a way that Kestiro does not know")
	}
	res, err := g.get(ctx, http.MethodGet, r, "/blobs/"+digest)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("a file of the image is too large")
	}
	if digestOf(b) != digest {
		return nil, errors.New("a file of the image was changed on the way")
	}
	return b, nil
}

// open streams a layer. The reader fails at the end when the content does
// not have the promised digest.
func (g *Registry) open(ctx context.Context, r Ref, d descriptor) (io.ReadCloser, error) {
	if !digestName.MatchString(d.Digest) {
		return nil, errors.New("the image names a file in a way that Kestiro does not know")
	}
	res, err := g.get(ctx, http.MethodGet, r, "/blobs/"+d.Digest)
	if err != nil {
		return nil, err
	}
	return &checked{body: res.Body, want: d.Digest}, nil
}

type checked struct {
	body io.ReadCloser
	sum  hashing
	want string
}

type hashing struct {
	h interface{ Sum([]byte) []byte }
}

func (c *checked) Read(p []byte) (int, error) {
	if c.sum.h == nil {
		c.sum.h = sha256.New()
	}
	n, err := c.body.Read(p)
	c.sum.h.(io.Writer).Write(p[:n])
	if err == io.EOF && "sha256:"+hex.EncodeToString(c.sum.h.Sum(nil)) != c.want {
		return n, errors.New("a file of the image was changed on the way")
	}
	return n, err
}

func (c *checked) Close() error { return c.body.Close() }

// attached lists the things that were added to an image later, such as
// signatures.
func (g *Registry) attached(ctx context.Context, r Ref, digest string) ([]descriptor, error) {
	var idx manifest
	res, err := g.get(ctx, http.MethodGet, r, "/referrers/"+digest, typeIndex)
	switch {
	case err == nil:
		b, rerr := io.ReadAll(io.LimitReader(res.Body, maxManifest))
		res.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		if json.Unmarshal(bytes.TrimSpace(b), &idx) == nil && len(idx.Manifests) > 0 {
			return idx.Manifests, nil
		}
	case ctx.Err() != nil:
		return nil, err
	}
	// Registries without this feature keep the list under a tag.
	m, _, err := g.manifest(ctx, r, strings.Replace(digest, ":", "-", 1))
	if errors.Is(err, errNotThere) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m.Manifests, nil
}
