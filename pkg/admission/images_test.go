// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// recorded answers like the registries that testdata/registry.json was read
// from: signatures made with cosign 2.6.1 and 3.0.4 and a key of this test,
// and the public signatures of some public images.
type recorded map[string][]byte

func (r recorded) RoundTrip(q *http.Request) (*http.Response, error) {
	b, ok := r[q.URL.Host+"/"+strings.TrimPrefix(q.URL.Path, "/v2/")]
	res := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), Request: q}
	if !ok {
		res.StatusCode = 404
	}
	return res, nil
}

func recording(t *testing.T) recorded {
	t.Helper()
	b, err := os.ReadFile("testdata/registry.json")
	r := recorded{}
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const (
	github = "https://token.actions.githubusercontent.com"
	google = "https://accounts.google.com"
)

func TestREQ_EID006_Signatures(t *testing.T) {
	pub, err := os.ReadFile("testdata/cosign.pub")
	if err != nil {
		t.Fatal(err)
	}
	key := string(pub)
	const other = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEVs/o5+uQbTjL3chynL4wXgUg2R9\nq9UU8I5mEovUf86QZ7kOBIjJwqnzD1omageEHWwHdBO6B+dFabmdT9POxg==\n-----END PUBLIC KEY-----\n"
	root, err := LoadTrustRoot("")
	if err != nil {
		t.Fatal(err)
	}
	id := func(issuer, subject string) Signed { return Signed{Identities: []Identity{{issuer, subject}}} }
	for _, x := range []struct {
		name, image string
		rule        Signed
		want        string // a part of who signed, or empty
	}{
		{"key, older form", "lab.test:5000/lab/old:1", Signed{Keys: []string{key}}, "key 1"},
		{"key, newer form", "lab.test:5000/lab/new:1", Signed{Keys: []string{key}}, "key 1"},
		{"second key", "lab.test:5000/lab/new:1", Signed{Keys: []string{other, key}}, "key 2"},
		{"wrong key, older form", "lab.test:5000/lab/old:1", Signed{Keys: []string{other}}, ""},
		{"wrong key, newer form", "lab.test:5000/lab/new:1", Signed{Keys: []string{other}}, ""},
		{"no signature", "lab.test:5000/lab/unsigned:1", Signed{Keys: []string{key}}, ""},
		{"key, but a person is wanted", "lab.test:5000/lab/new:1", id(github, "https://github.com/*"), ""},
		{"Google account", "ghcr.io/sigstore/cosign/cosign:v2.6.1", id(google, "keyless@projectsigstore.iam.gserviceaccount.com"), "keyless@"},
		{"Google account of a public base image", "gcr.io/distroless/static-debian12:latest", id(google, "keyless@distroless.iam.gserviceaccount.com"), "keyless@distroless"},
		{"another account", "gcr.io/distroless/static-debian12:latest", id(google, "keyless@evil.iam.gserviceaccount.com"), ""},
		{"right name at another place", "gcr.io/distroless/static-debian12:latest", id(github, "keyless@distroless.iam.gserviceaccount.com"), ""},
		{"build pipeline, older form", "ghcr.io/fluxcd/source-controller:v1.6.2", id(github, "https://github.com/fluxcd/source-controller/.github/workflows/release.yml@refs/tags/v1.6.2"), "fluxcd/source-controller"},
		{"build pipeline of another project", "ghcr.io/fluxcd/source-controller:v1.6.2", id(github, "https://github.com/fluxcd/flux2/*"), ""},
		{"build pipeline", "cgr.dev/chainguard/static:latest", id(github, "https://github.com/chainguard-images/images/.github/workflows/release.yaml@*"), "chainguard-images"},
	} {
		c := controller(t, "mode: enforce\nrules: {known_exploited: off}")
		p := c.policy.Load()
		x.rule.Images = []string{"*"}
		p.Images.Signatures = []Signed{x.rule}
		c.Registry, c.Trust = &Registry{Client: &http.Client{Transport: recording(t)}}, root
		out, _ := ask(t, c, "/validate/open", create("Pod", "shop", pod(t, `{containers: [{name: a, image: "`+x.image+`"}]}`)))
		if out.Allowed != (x.want != "") {
			t.Errorf("%s: allowed %v, %+v", x.name, out.Allowed, out)
		}
		r, _ := ParseRef(x.image)
		d, err := c.Registry.Resolve(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		by, err := c.checkSignatures(context.Background(), p, r, d, p.Images.Signatures)
		if x.want == "" && !errors.Is(err, errUnsigned) || x.want != "" && (err != nil || !strings.Contains(by[0], x.want)) {
			t.Errorf("%s: %v %v", x.name, by, err)
		}
	}
}

// Every form of signature by time and by log has to hold on its own.
func TestSignatureProofs(t *testing.T) {
	root, err := LoadTrustRoot("")
	if err != nil {
		t.Fatal(err)
	}
	read := func(image string) []signature {
		g := &Registry{Client: &http.Client{Transport: recording(t)}}
		r, _ := ParseRef(image)
		d, err := g.Resolve(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		s, err := g.signatures(context.Background(), r, d)
		if err != nil || len(s) == 0 {
			t.Fatal(image, len(s), err)
		}
		return s
	}
	rule := &Signed{Identities: []Identity{{github, "https://github.com/*"}}}
	logged := read("ghcr.io/fluxcd/source-controller:v1.6.2")[0]
	var stamped signature
	for _, s := range read("cgr.dev/chainguard/static:latest") {
		if len(s.stamps) > 0 {
			stamped = s
		}
	}
	if len(logged.entries) != 1 || len(stamped.stamps) != 1 {
		t.Fatalf("log entries %d, time stamps %d", len(logged.entries), len(stamped.stamps))
	}
	if logged.signedBy(rule, root) == "" || stamped.signedBy(rule, root) == "" {
		t.Fatal("a good signature is refused")
	}
	for name, change := range map[string]func(l, s *signature){
		"no proof of the time": func(l, s *signature) { l.entries, s.stamps = nil, nil },
		"another message":      func(l, s *signature) { l.message, s.message = []byte("x"), []byte("x") },
		"another time": func(l, s *signature) {
			e := l.entries[0]
			e.time++
			l.entries = []logEntry{e}
			b := bytes.Clone(s.stamps[0])
			i := bytes.Index(b, []byte("202")) // the year in the answer of the time service
			b[i+2]--
			s.stamps = [][]byte{b}
		},
		"proof of another signature": func(l, s *signature) {
			l.payload = []byte("x")
			s.stamps = [][]byte{bytes.Replace(s.stamps[0], hash(5, s.sig), hash(5, []byte("x")), 1)}
		},
		"no trusted authority": func(l, s *signature) {},
	} {
		l, s, r := logged, stamped, root
		change(&l, &s)
		if name == "no trusted authority" {
			r = &TrustRoot{logs: root.logs, stamps: root.stamps}
		}
		if l.signedBy(rule, r) != "" {
			t.Errorf("%s: the log entry still counts", name)
		}
		if s.signedBy(rule, r) != "" {
			t.Errorf("%s: the time stamp still counts", name)
		}
	}
	late := *root
	late.authorities = slices.Clone(root.authorities)
	for i := range late.authorities {
		end := time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC)
		late.authorities[i].End = &end
	}
	if logged.signedBy(rule, &late) != "" {
		t.Error("an authority that is no longer trusted still counts")
	}
}

func TestREQ_EID006_TagsAreReplacedByTheCheckedImage(t *testing.T) {
	pub, _ := os.ReadFile("testdata/cosign.pub")
	text := fmt.Sprintf("mode: enforce\nrules: {known_exploited: off}\nimages: {signatures: [{images: ['lab.test:5000/*'], keys: [%q]}]}", pub)
	c := controller(t, text)
	c.Registry = &Registry{Client: &http.Client{Transport: recording(t)}}
	spec := `{initContainers: [{name: i, image: "nginx:1.27"}], containers: [{name: b, image: "nginx:1.27"}, {name: a, image: "lab.test:5000/lab/new:1"}]}`
	out, _ := ask(t, c, "/pin", create("Pod", "shop", pod(t, spec)))
	var ps []Patch
	if err := json.Unmarshal(out.Patch, &ps); err != nil || out.PatchType != "JSONPatch" || len(ps) != 1 {
		t.Fatalf("%+v %v", out, err)
	}
	want := Patch{"replace", "/spec/containers/1/image", "lab.test:5000/lab/new:1@sha256:d32344ac555a6a798964a2b7ff29865e1d265834733bad73bb4eaafcf5eaeb12"}
	if ps[0] != want {
		t.Errorf("%+v", ps[0])
	}
	// Another spelling of the registry is the same registry.
	out, _ = ask(t, c, "/pin", create("Pod", "shop", pod(t, `{containers: [{name: a, image: "Lab.Test:5000/lab/new:1"}]}`)))
	if err := json.Unmarshal(out.Patch, &ps); err != nil || len(ps) != 1 || !strings.HasPrefix(ps[0].Value, "Lab.Test:5000/lab/new:1@sha256:d32344ac") {
		t.Errorf("%+v %v", ps, err)
	}
	for _, x := range []string{strings.Replace(text, "enforce", "watch", 1), strings.Replace(text, "images: {", "images: {pin: false, ", 1)} {
		c.SetPolicy(policy(t, x))
		if out, _ := ask(t, c, "/pin", create("Pod", "shop", pod(t, spec))); !out.Allowed || out.Patch != nil {
			t.Errorf("changed although it should not: %+v", out)
		}
	}
}

// store is a small registry for the images that the tests build.
type store struct {
	blobs map[string][]byte
	tags  map[string]string
}

func (s *store) put(b []byte) descriptor {
	d := digestOf(b)
	s.blobs[d] = b
	return descriptor{Digest: d, Size: int64(len(b))}
}

func (s *store) image(tag string, layers ...[]byte) string {
	m := manifest{MediaType: typeManifest}
	for _, l := range layers {
		m.Layers = append(m.Layers, s.put(l))
	}
	b, _ := json.Marshal(m)
	d := s.put(b).Digest
	// The image is one of several kinds of machines.
	b, _ = json.Marshal(map[string]any{"mediaType": typeIndex, "manifests": []any{
		map[string]any{"digest": "sha256:" + strings.Repeat("0", 64), "platform": map[string]string{"os": "windows", "architecture": "amd64"}},
		map[string]any{"digest": d, "platform": map[string]string{"os": "linux", "architecture": "amd64"}}}})
	s.tags[tag] = s.put(b).Digest
	return s.tags[tag]
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	at := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	if t := s.tags[at]; t != "" {
		at = t
	}
	b, ok := s.blobs[at]
	if u, p, _ := r.BasicAuth(); u != "robot" || p != "lab" {
		w.Header().Set("WWW-Authenticate", `Basic realm="lab"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Docker-Content-Digest", at)
	_, _ = w.Write(b)
}

type file struct {
	name, text string
	mode       int64
}

func layer(files ...file) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, f := range files {
		_ = w.WriteHeader(&tar.Header{Name: f.name, Size: int64(len(f.text)), Mode: f.mode | 0o600, Typeflag: tar.TypeReg})
		_, _ = io.WriteString(w, f.text)
	}
	_ = w.Close()
	_ = z.Close()
	return b.Bytes()
}

func zipped(files ...file) string {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		x, _ := w.Create(f.name)
		_, _ = io.WriteString(x, f.text)
	}
	_ = w.Close()
	return b.String()
}

// flawList is a list of flaws by package.
type flawList map[string][]deps.Advisory

func (l flawList) Lookup(_ context.Context, ps []deps.Package) (map[string][]deps.Advisory, deps.Stats, error) {
	out := map[string][]deps.Advisory{}
	for _, p := range ps {
		if a := l[p.Name+" "+p.Version]; a != nil {
			out[p.Key()] = a
		}
	}
	return out, deps.Stats{Checked: len(ps)}, nil
}

func lab(t *testing.T) (*store, *Registry, string) {
	s := &store{map[string][]byte{}, map[string]string{}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	logins := t.TempDir() + "/config.json"
	b, _ := json.Marshal(map[string]any{"auths": map[string]any{host: map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte("robot:lab"))}}})
	if err := os.WriteFile(logins, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return s, &Registry{Plain: []string{host}, Logins: logins}, host
}

const (
	osRelease = "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n"
	dpkg      = "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nVersion: %s\nMaintainer: x\n\n"
	pom       = "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"
)

func TestREQ_EID006_ImagesWithExploitedFlaws(t *testing.T) {
	s, g, host := lab(t)
	inner := zipped(file{"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", pom, 0})
	jar := file{"app/shop.jar", zipped(file{"BOOT-INF/lib/log4j-core-2.14.1.jar", inner, 0}), 0}
	base := layer(file{"etc/os-release", osRelease, 0}, file{"var/lib/dpkg/status", fmt.Sprintf(dpkg, "webp", "1.0"), 0})
	s.image("java", base, layer(jar))
	s.image("fixed", base, layer(jar), layer(file{"app/.wh.shop.jar", "", 0}))
	s.image("gone", base, layer(jar), layer(file{"app/.wh..wh..opq", "", 0}, file{"app/new.txt", "x", 0}))
	s.image("system", layer(file{"etc/os-release", osRelease, 0}, file{"var/lib/dpkg/status", fmt.Sprintf(dpkg, "webp", "0.9"), 0}))
	s.image("open", layer(file{"app/node_modules/old/package.json", `{"name":"old","version":"1.0.0"}`, 0}))
	flaws := flawList{
		"org.apache.logging.log4j:log4j-core 2.14.1": {{ID: "GHSA-jfh8-c2jp-5v3q", Aliases: []string{"CVE-2021-44228"}, Fixed: []string{"2.15.0"}}, {ID: "GHSA-x", Aliases: []string{"CVE-2021-1"}, Fixed: []string{"2.17.0"}}},
		"webp 0.9":  {{ID: "DEBIAN-CVE-2023-4863", Fixed: []string{"1.0"}}},
		"old 1.0.0": {{ID: "CVE-2024-1"}},
	}
	x := &Exploited{Registry: g, Dir: t.TempDir(), Libraries: flaws, System: deps.SystemSource{OSV: flaws},
		List: func(context.Context) (map[string]bool, error) {
			return map[string]bool{"CVE-2021-44228": true, "CVE-2023-4863": true, "CVE-2024-1": true}, nil
		}}
	c := controller(t, "mode: enforce\nrules: {known_exploited: block}\nimages: {machines: [amd64]}")
	c.Registry, c.Exploited = g, x
	x.Start(t.Context())
	try := func(tag string) (*response, Decision) {
		q := create("Deployment", "shop", fromYAML(t, `{metadata: {name: x}, spec: {template: {spec: {containers: [{name: a, image: "`+host+`/shop:`+tag+`"}]}}}}`))
		out, log := ask(t, c, "/validate/open", q)
		if len(log) == 0 {
			return out, Decision{}
		}
		return out, log[0]
	}
	// The first time there is no result yet, and by default it comes in.
	if out, _ := try("java"); !out.Allowed || !strings.Contains(strings.Join(out.Warnings, ""), "being checked") {
		t.Fatalf("%+v", out)
	}
	for tag, want := range map[string]string{"java": "CVE-2021-44228 in org.apache.logging.log4j:log4j-core 2.14.1 (fixed in 2.15.0)", "system": "CVE-2023-4863 in webp 0.9 (fixed in 1.0)", "fixed": "", "gone": "", "open": ""} {
		var out *response
		for range 200 {
			if out, _ = try(tag); !strings.Contains(strings.Join(out.Warnings, ""), "being checked") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if out.Allowed != (want == "") || want != "" && !strings.Contains(out.Status.Message, want) {
			t.Errorf("%s: %+v %+v", tag, out, out.Status)
		}
		if tag == "open" && !strings.Contains(strings.Join(out.Warnings, ""), "CVE-2024-1 in old 1.0.0 (no fixed version yet)") {
			t.Errorf("a flaw without a fix: %+v", out)
		}
	}
	// A new start knows the results.
	y := &Exploited{Registry: g, Dir: x.Dir}
	y.Start(t.Context())
	if r := y.Look(Ref{}, s.tags["java"], []string{"amd64"}); r == nil || len(r.Flaws) != 1 || r.Parts != 2 {
		t.Errorf("after a new start: %+v", r)
	}
}

// An image can hold other programs for each kind of machine. The policy says
// which machines the cluster has.
func TestREQ_EID006_ImagesForOtherMachines(t *testing.T) {
	s, g, host := lab(t)
	one := func(version string) map[string]any {
		b, _ := json.Marshal(manifest{MediaType: typeManifest, Layers: []descriptor{s.put(layer(file{"etc/os-release", osRelease, 0}, file{"var/lib/dpkg/status", fmt.Sprintf(dpkg, "webp", version), 0}))}})
		return map[string]any{"digest": s.put(b).Digest}
	}
	index := func(tag string, versions ...string) {
		var ms []any
		for i := 0; i < len(versions); i += 2 {
			m := one(versions[i+1])
			m["platform"] = map[string]string{"os": "linux", "architecture": versions[i]}
			ms = append(ms, m)
		}
		b, _ := json.Marshal(map[string]any{"mediaType": typeIndex, "manifests": ms})
		s.tags[tag] = s.put(b).Digest
	}
	index("arm-old", "amd64", "1.0", "arm64", "0.9") // only the one for ARM has the flaw
	index("one", "s390x", "0.9")
	flaws := flawList{"webp 0.9": {{ID: "DEBIAN-CVE-2023-4863", Fixed: []string{"1.0"}}}}
	x := &Exploited{Registry: g, Libraries: flaws, System: deps.SystemSource{OSV: flaws}, List: func(context.Context) (map[string]bool, error) { return map[string]bool{"CVE-2023-4863": true}, nil }}
	for _, c := range []struct {
		tag, machines string
		blocked       bool
	}{{"arm-old", "[amd64]", false}, {"arm-old", "[arm64]", true}, {"arm-old", "[arm64, amd64]", true}, {"one", "[amd64]", true}} {
		k := controller(t, "mode: enforce\nrules: {known_exploited: block, root_user: off}\nimages: {machines: "+c.machines+"}")
		k.Registry, k.Exploited = g, x
		d, err := k.CheckNow(t.Context(), "Pod", "shop", mustJSON(t, pod(t, `{containers: [{name: a, image: "`+host+`/shop:`+c.tag+`"}]}`)))
		if err != nil || (d.Result == Blocked) != c.blocked || len(d.Problems) != map[bool]int{true: 1}[c.blocked] {
			t.Errorf("%+v: %v %+v", c, err, d)
		}
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestImagesThatCannotBeChecked(t *testing.T) {
	s, g, host := lab(t)
	x := NewExploited(g, "")
	x.List = func(context.Context) (map[string]bool, error) { return map[string]bool{}, nil }
	try := func(tag string) string {
		r, err := ParseRef(host + "/shop:" + tag)
		if err != nil {
			t.Fatal(err)
		}
		d, err := g.Resolve(t.Context(), r)
		if err != nil {
			return err.Error()
		}
		return x.Check(t.Context(), r, d, []string{"amd64"}).Failed
	}
	s.image("zstd", []byte{0x28, 0xb5, 0x2f, 0xfd, 0}) // broken
	s.image("changed", layer(file{"a", "b", 0}))
	for d, b := range s.blobs {
		if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
			s.blobs[d] = layer(file{"etc/os-release", osRelease, 0})
		}
	}
	for tag, want := range map[string]string{"zstd": "a layer of the image cannot be read", "changed": "changed on the way", "none": "does not have it"} {
		if got := try(tag); !strings.Contains(got, want) {
			t.Errorf("%s: %q", tag, got)
		}
	}
	g.Logins = ""
	g.tokens = nil
	g2 := &Registry{Plain: g.Plain}
	if _, err := g2.Resolve(t.Context(), Ref{Host: host, Repo: "shop", Tag: "zstd"}); err == nil || !away(err) || !strings.Contains(err.Error(), "sign-in that is not set up") {
		t.Errorf("without a sign-in: %v", err)
	}
	// An address that only the controller can reach is refused.
	g3 := &Registry{}
	if _, err := g3.Resolve(t.Context(), Ref{Host: host, Repo: "shop", Tag: "zstd"}); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("an address on this machine: %v", err)
	}
	// Also when the owner named another registry without encryption, and when
	// that one sends the request on.
	other := httptest.NewServer(http.RedirectHandler("http://"+host+"/v2/shop/manifests/zstd", http.StatusFound))
	defer other.Close()
	g4 := &Registry{Plain: []string{strings.TrimPrefix(other.URL, "http://")}}
	for _, h := range []string{host, g4.Plain[0]} {
		if _, err := g4.Resolve(t.Context(), Ref{Host: h, Repo: "shop", Tag: "zstd"}); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("an address next to an allowed one: %v", err)
		}
	}
}

// Images that newer build programs pack with zstd are looked into as well.
func TestREQ_EID006_ImagesPackedWithZstd(t *testing.T) {
	s, g, host := lab(t)
	z, err := gzip.NewReader(bytes.NewReader(layer(file{"etc/os-release", osRelease, 0}, file{"var/lib/dpkg/status", fmt.Sprintf(dpkg, "webp", "0.9"), 0})))
	if err != nil {
		t.Fatal(err)
	}
	var packed bytes.Buffer
	w, _ := zstd.NewWriter(&packed)
	if _, err := io.Copy(w, z); err != nil || w.Close() != nil {
		t.Fatal(err)
	}
	d := s.image("new", packed.Bytes())
	flaws := flawList{"webp 0.9": {{ID: "DEBIAN-CVE-2023-4863", Fixed: []string{"1.0"}}}}
	x := &Exploited{Registry: g, Dir: t.TempDir(), Libraries: flaws, System: deps.SystemSource{OSV: flaws},
		List: func(context.Context) (map[string]bool, error) { return map[string]bool{"CVE-2023-4863": true}, nil }}
	if r := x.Check(t.Context(), Ref{Host: host, Repo: "shop", Tag: "new"}, d, []string{"amd64"}); r.Failed != "" || len(r.Flaws) != 1 {
		t.Fatalf("%+v", r)
	}
}

// A program of any size is read, and what cannot be read is said.
func TestLargeProgramsAreRead(t *testing.T) {
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	want := goProgram(self, "x")
	got, whole, err := goStream(bytes.NewReader(self), "x")
	if err != nil || !whole || len(want) < 2 || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v: %d packages, want %d", whole, err, len(got), len(want))
	}
	defer func(n int64) { maxInner = n }(maxInner)
	maxInner = 2 << 20
	const mark = "\xff Go buildinf:"
	text := func(s string) string { return string(binary.AppendUvarint(nil, uint64(len(s)))) + s }
	pad := strings.Repeat("\x7f", 3<<20)
	frame := strings.Repeat("a", 16)
	info := mark + "\x08\x02" + strings.Repeat("\x00", 16) + text("go1.20.1") + text(frame+"path\tx\nmod\tx\t(devel)\t\ndep\tgolang.org/x/net\tv0.1.0\th1:x=\n"+frame)
	program := "\x7fELF" + pad[4:]
	bad := mark + "\x08\x02" + strings.Repeat("\x00", 16) + "\xff\xff\xff" // the mark as a text in the program
	s, g, host := lab(t)
	// The mark is a text in the program itself first, in a place that does not
	// count and in one that would.
	s.image("large", layer(file{"app", program + bad + strings.Repeat("\x00", 16-len(bad)%16+3) + info[:14] + strings.Repeat("\x00", 32-14-3) + info + "rest", 0o111}))
	s.image("old", layer(file{"app", program + mark + "\x08\x00" + strings.Repeat("\x00", 64), 0o111}))
	s.image("c", layer(file{"app", program, 0o111}))
	s.image("jar", layer(file{"app/big.jar", pad, 0}, file{"app/broken.jar", "x", 0}))
	for tag, x := range map[string]struct {
		parts  int
		unread string
	}{"large": {2, ""}, "old": {0, "app is too large and was not read"}, "c": {0, ""},
		"jar": {0, "app/big.jar is too large and was not read; app/broken.jar is not a Java archive that Kestiro can read"}} {
		r, _ := ParseRef(host + "/shop:" + tag)
		d, err := g.Resolve(t.Context(), r)
		if err != nil {
			t.Fatal(err)
		}
		invs, err := g.Inventory(t.Context(), r, d, "amd64")
		if err != nil || len(invs) != 1 {
			t.Fatal(tag, err, len(invs))
		}
		if inv := invs[0]; len(inv.Packages) != x.parts || strings.Join(inv.Unread, "; ") != x.unread {
			t.Errorf("%s: %+v", tag, inv)
		}
	}
	// The owner decides whether such an image comes in.
	for action, want := range map[string]bool{"warn": true, "block": false} {
		c := controller(t, "mode: enforce\nrules: {known_exploited: block}\nimages: {not_checked_yet: "+action+"}")
		x := NewExploited(g, "")
		x.List = func(context.Context) (map[string]bool, error) { return map[string]bool{}, nil }
		x.Libraries, x.System = flawList{}, deps.SystemSource{OSV: flawList{}}
		c.Registry, c.Exploited = g, x
		x.Start(t.Context())
		var out *response
		for range 200 {
			out, _ = ask(t, c, "/validate/open", create("Pod", "shop", pod(t, `{containers: [{name: a, image: "`+host+`/shop:old"}]}`)))
			if text := fmt.Sprint(out.Warnings, out.Status); !strings.Contains(text, "being checked") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if text := fmt.Sprint(out.Warnings, out.Status); out.Allowed != want || !strings.Contains(text, "could not be checked completely for known exploited flaws: app is too large") {
			t.Errorf("%s: %+v %s", action, out, text)
		}
	}
}

func TestLibrariesWithoutMavenRecord(t *testing.T) {
	manifest := func(v string) file {
		return file{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nImplementation-Version: " + v + "\r\n", 0}
	}
	v := &inventory{}
	fat := []byte(zipped(file{"BOOT-INF/lib/spring-beans-5.3.17.jar", zipped(manifest("5.3.17")), 0}, file{"BOOT-INF/lib/spring-security-core-5.6.1.jar", zipped(manifest("5.6.1")), 0},
		file{"BOOT-INF/lib/tomcat-embed-core-9.0.60.jar", zipped(manifest("9.0.60")), 0}, file{"BOOT-INF/lib/unknown-1.0.jar", zipped(manifest("1.0")), 0}))
	var got []string
	for _, p := range append(v.jar(fat, "shop.jar", "app/shop.jar", 0), v.jar([]byte(zipped(manifest("9.0.98"))), "catalina.jar", "usr/local/tomcat/lib/catalina.jar", 0)...) {
		got = append(got, p.Name+" "+p.Version+" "+p.File)
	}
	want := []string{"org.springframework:spring-beans 5.3.17 app/shop.jar", "org.springframework.security:spring-security-core 5.6.1 app/shop.jar",
		"org.apache.tomcat.embed:tomcat-embed-core 9.0.60 app/shop.jar", "org.apache.tomcat:tomcat-catalina 9.0.98 usr/local/tomcat/lib/catalina.jar"}
	if !slices.Equal(got, want) || len(v.notes) > 0 {
		t.Errorf("%q %q", got, v.notes)
	}
}
