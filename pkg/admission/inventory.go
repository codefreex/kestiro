// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing/fstest"

	"github.com/klauspost/compress/zstd"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// To find known flaws, Kestiro reads what is installed in an image: the
// packages of the Linux system, and the libraries of Java, JavaScript, Python
// and Go programs. It streams the layers and keeps only the files that say
// this, so it needs little memory and no disk.

const (
	maxKept  = 64 << 20  // one file that lists packages
	maxAll   = 256 << 20 // everything kept from one image
	maxLayer = 8 << 30   // unpacked size of one layer
)

// maxInner is the largest Java archive or program that is read into memory.
var maxInner int64 = 128 << 20

var systemFiles = []string{
	"etc/os-release", "usr/lib/os-release", "etc/debian_version", "etc/alpine-release", "etc/redhat-release", "etc/system-release-cpe",
	"var/lib/dpkg/status", "lib/apk/db/installed", "usr/lib/apk/db/installed",
	"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages.db",
	"var/lib/rpm/Packages", "usr/lib/sysimage/rpm/Packages", "usr/share/rpm/rpmdb.sqlite",
}

// Inventory is what is installed in an image.
type Inventory struct {
	Digest   string           `json:"digest"`
	System   []deps.SystemSet `json:"-"`
	Packages []deps.Package   `json:"-"` // libraries of programs
	Unread   []string         `json:"unread,omitempty"`
}

// content is what one path of an image holds, as far as Kestiro reads it.
type content struct {
	data     []byte         // a file that lists packages
	packages []deps.Package // what an archive or program contains
}

type inventory struct {
	files map[string]content
	kept  int64
	notes []string
}

func (v *inventory) note(f string, a ...any) {
	if s := fmt.Sprintf(f, a...); len(v.notes) < 20 && !slices.Contains(v.notes, s) {
		v.notes = append(v.notes, s)
	}
}

// Inventory reads what is installed in an image. An image can hold other
// programs for each kind of machine: it reads the ones for the machines that
// are named. When there is none for them, it reads the first one for Linux.
func (g *Registry) Inventory(ctx context.Context, r Ref, digest string, machines ...string) ([]*Inventory, error) {
	m, d, err := g.manifest(ctx, r, digest)
	if err != nil {
		return nil, err
	}
	if len(m.Manifests) == 0 {
		v, err := g.contents(ctx, r, m, d)
		return []*Inventory{v}, err
	}
	var picks []string
	first := ""
	for _, x := range m.Manifests {
		if x.Platform == nil || x.Platform.OS != "linux" {
			continue
		}
		if first == "" {
			first = x.Digest
		}
		// ARM comes in several versions under one name; all of them count.
		if slices.Contains(machines, x.Platform.Arch) && !slices.Contains(picks, x.Digest) && len(picks) < 8 {
			picks = append(picks, x.Digest)
		}
	}
	if len(picks) == 0 {
		if first == "" {
			return nil, errors.New("the image is not for Linux")
		}
		picks = []string{first}
	}
	var out []*Inventory
	for _, p := range picks {
		if m, d, err = g.manifest(ctx, r, p); err != nil {
			return nil, err
		}
		v, err := g.contents(ctx, r, m, d)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (g *Registry) contents(ctx context.Context, r Ref, m *manifest, d string) (*Inventory, error) {
	if len(m.Layers) == 0 || len(m.Layers) > 500 {
		return nil, errors.New("the image has no files, or is in a form that Kestiro does not know")
	}
	v := &inventory{files: map[string]content{}}
	for _, l := range m.Layers {
		if err := v.layer(ctx, g, r, l); err != nil {
			return nil, err
		}
	}
	return v.finish(d), nil
}

func (v *inventory) layer(ctx context.Context, g *Registry, r Ref, l descriptor) error {
	body, err := g.open(ctx, r, l)
	if err != nil {
		return err
	}
	defer body.Close()
	b := bufio.NewReaderSize(body, 1<<20)
	var in io.Reader = b
	head, _ := b.Peek(4)
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		z, err := gzip.NewReader(b)
		if err != nil {
			return err
		}
		defer z.Close()
		in = z
	case bytes.Equal(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		// 128 MB is the most that the strongest setting of zstd asks for.
		z, err := zstd.NewReader(b, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(128<<20))
		if err != nil {
			return err
		}
		defer z.Close()
		in = z
	}
	in = &capped{r: in, left: maxLayer}
	// A layer first takes files away from the layers below it, and then adds
	// its own.
	added := map[string]content{}
	for t := tar.NewReader(in); ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("a layer of the image cannot be read: %w", err)
		}
		name := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(h.Name, "\\", "/")), "/")
		dir, base := path.Split(name)
		if base == ".wh..wh..opq" {
			v.remove(strings.TrimSuffix(dir, "/"), false)
			continue
		}
		if gone, ok := strings.CutPrefix(base, ".wh."); ok {
			v.remove(dir+gone, true)
			continue
		}
		if h.Typeflag != tar.TypeReg {
			if h.Typeflag != tar.TypeDir {
				v.remove(name, true)
			}
			continue
		}
		c, keep, err := v.read(name, h, t)
		if err != nil {
			return err
		}
		if keep {
			added[name] = c
		} else {
			delete(v.files, name)
		}
	}
	for n, c := range added {
		v.files[n] = c
	}
	// Read to the end, so that the whole layer is checked.
	_, err = io.Copy(io.Discard, b)
	return err
}

func (v *inventory) remove(name string, self bool) {
	if self {
		delete(v.files, name)
	}
	if name != "" {
		name += "/"
	}
	for f := range v.files {
		if strings.HasPrefix(f, name) {
			delete(v.files, f)
		}
	}
}

type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return n, errors.New("a layer of the image is too large")
	}
	return n, err
}

func (v *inventory) read(name string, h *tar.Header, r io.Reader) (content, bool, error) {
	base := path.Base(name)
	list := slices.Contains(systemFiles, name) || strings.HasPrefix(name, "var/lib/dpkg/status.d/") && !strings.HasSuffix(name, ".md5sums") ||
		base == "package.json" && strings.Contains("/"+name, "/node_modules/") && !strings.Contains(name, "/test/") ||
		(base == "METADATA" && strings.HasSuffix(path.Dir(name), ".dist-info") || base == "PKG-INFO" && strings.HasSuffix(path.Dir(name), ".egg-info"))
	java := slices.Contains([]string{".jar", ".war", ".ear"}, path.Ext(base))
	program := h.Mode&0o111 != 0 && h.Size > 1<<20 && !strings.Contains(base, ".so")
	limit := maxInner
	if list {
		limit = maxKept
	}
	switch {
	case !list && !java && !program:
		return content{}, false, nil
	case h.Size > limit && (list || java):
		v.note("%s is too large and was not read", name)
		return content{}, false, nil
	}
	if program && !java && !list {
		// Only Go programs say what they are made of. Look at the start before
		// reading the rest.
		head := make([]byte, 4)
		if _, err := io.ReadFull(r, head); err != nil {
			return content{}, false, err
		}
		if string(head) != "\x7fELF" {
			return content{}, false, nil
		}
		r = io.MultiReader(bytes.NewReader(head), r)
		if h.Size > limit {
			ps, whole, err := goStream(r, name)
			if !whole {
				v.note("%s is too large and was not read", name)
			}
			return content{packages: ps}, len(ps) > 0, err
		}
	}
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return content{}, false, err
	}
	switch {
	case list:
		if v.kept += int64(len(b)); v.kept > maxAll {
			return content{}, false, errors.New("the lists of packages in the image are too large")
		}
		return content{data: b}, true, nil
	case java:
		ps := v.jar(b, base, name, 0)
		return content{packages: ps}, len(ps) > 0, nil
	}
	ps := goProgram(b, name)
	return content{packages: ps}, len(ps) > 0, nil
}

// jar lists the libraries in a Java archive, and in the archives inside it.
// Name is the name of this archive, file the path in the image.
func (v *inventory) jar(b []byte, name, file string, depth int) []deps.Package {
	if len(b) == 0 {
		return nil
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) > 100000 {
		v.note("%s is not a Java archive that Kestiro can read", file)
		return nil
	}
	var out []deps.Package
	read := func(f *zip.File, limit int64) []byte {
		if f.UncompressedSize64 <= uint64(limit) {
			if r, err := f.Open(); err == nil {
				defer r.Close()
				if b, err := io.ReadAll(io.LimitReader(r, limit)); err == nil {
					return b
				}
			}
		}
		v.note("%s in %s could not be read", f.Name, file)
		return nil
	}
	// Both kinds of files are lists of names and values.
	values := func(f *zip.File, sep string) map[string]string {
		p := map[string]string{}
		for l := range strings.Lines(string(read(f, 1<<20))) {
			if k, val, ok := strings.Cut(strings.TrimSpace(l), sep); ok && p[strings.TrimSpace(k)] == "" {
				p[strings.TrimSpace(k)] = strings.TrimSpace(val)
			}
		}
		return p
	}
	var manifest map[string]string
	named := false
	for _, f := range z.File {
		switch {
		case f.Name == "META-INF/MANIFEST.MF":
			manifest = values(f, ":")
		case strings.HasPrefix(f.Name, "META-INF/maven/") && path.Base(f.Name) == "pom.properties":
			p := values(f, "=")
			if p["groupId"] != "" && p["artifactId"] != "" && p["version"] != "" {
				out, named = append(out, deps.Package{Ecosystem: deps.Maven, Name: p["groupId"] + ":" + p["artifactId"], Version: p["version"], File: file}), true
			}
		case depth < 2 && strings.HasSuffix(f.Name, ".jar"):
			if in := read(f, maxInner); in != nil {
				out = append(out, v.jar(in, path.Base(f.Name), file, depth+1)...)
			}
		}
	}
	if !named {
		if p, ok := unnamedJar(name, manifest["Implementation-Version"]); ok {
			p.File = file
			out = append(out, p)
		}
	}
	return out
}

// jarGroups says who publishes well-known libraries whose archives do not say
// it themselves. The first match counts.
var jarGroups = []struct{ start, group string }{
	{"spring-boot", "org.springframework.boot"}, {"spring-security-", "org.springframework.security"}, {"spring-cloud-", "org.springframework.cloud"},
	{"spring-data-", "org.springframework.data"}, {"spring-", "org.springframework"},
	{"tomcat-embed-", "org.apache.tomcat.embed"}, {"tomcat-", "org.apache.tomcat"},
}

var jarName = regexp.MustCompile(`^([a-z][a-z0-9-]*?)-(\d[\w.-]*)\.jar$`)

// unnamedJar names a library by its file name.
func unnamedJar(name, version string) (deps.Package, bool) {
	if name == "catalina.jar" && version != "" { // the Tomcat server itself
		return deps.Package{Ecosystem: deps.Maven, Name: "org.apache.tomcat:tomcat-catalina", Version: version}, true
	}
	if m := jarName.FindStringSubmatch(name); m != nil {
		for _, g := range jarGroups {
			if strings.HasPrefix(m[1], g.start) {
				return deps.Package{Ecosystem: deps.Maven, Name: g.group + ":" + m[1], Version: m[2]}, true
			}
		}
	}
	return deps.Package{}, false
}

func goProgram(b []byte, name string) []deps.Package {
	info, err := buildinfo.Read(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	return goParts(info, name)
}

// goStream finds what a Go program is made of without keeping the program in
// memory: some are several hundred MB. Go writes it into the program behind a
// mark, at an address that 16 divides. It gives false when the program is so
// old (before Go 1.18) that the text is somewhere else.
func goStream(in io.Reader, name string) ([]deps.Package, bool, error) {
	mark := []byte("\xff Go buildinf:")
	r, at, whole := bufio.NewReaderSize(in, 1<<20), 0, true
	skip := func(n int) { n, _ = r.Discard(n); at += n }
	text := func(most uint64) (string, bool) {
		b, _ := r.Peek(binary.MaxVarintLen64)
		size, n := binary.Uvarint(b)
		if n <= 0 || size > most {
			return "", false
		}
		skip(n)
		t := make([]byte, size)
		n, err := io.ReadFull(r, t)
		at += n
		return string(t), err == nil
	}
	for {
		b, err := r.Peek(1 << 20)
		if err != nil && err != io.EOF {
			return nil, false, err
		}
		i := bytes.Index(b, mark)
		switch {
		case i < 0 && err != nil:
			return nil, whole, nil
		case i < 0:
			skip(len(b) - len(mark) + 1)
			continue
		case (at+i)%16 != 0:
			skip(i + 1)
			continue
		}
		skip(i)
		head, err := r.Peek(32)
		if err != nil {
			return nil, whole, nil
		}
		if head[15]&2 == 0 {
			whole = false
			skip(1)
			continue
		}
		skip(32)
		version, ok := text(256)
		if !ok || !strings.HasPrefix(version, "go") {
			continue
		}
		mod, ok := text(16 << 20)
		if !ok || len(mod) < 33 || mod[len(mod)-17] != '\n' {
			continue
		}
		info, err := debug.ParseBuildInfo(mod[16 : len(mod)-16])
		if err != nil {
			continue
		}
		info.GoVersion = version
		return goParts(info, name), true, nil
	}
}

func goParts(info *debug.BuildInfo, name string) []deps.Package {
	var out []deps.Package
	if v, ok := strings.CutPrefix(info.GoVersion, "go"); ok {
		v, _, _ = strings.Cut(v, " ")
		out = append(out, deps.Package{Ecosystem: deps.Go, Name: "stdlib", Version: v, File: name})
	}
	for _, m := range info.Deps {
		if m.Replace != nil {
			m = m.Replace
		}
		if m.Version != "" && m.Version != "(devel)" {
			out = append(out, deps.Package{Ecosystem: deps.Go, Name: m.Path, Version: m.Version, File: name})
		}
	}
	return out
}

func (v *inventory) finish(digest string) *Inventory {
	out := &Inventory{Digest: digest}
	files := fstest.MapFS{}
	for name, c := range v.files {
		base := path.Base(name)
		switch {
		case c.data == nil:
			out.Packages = append(out.Packages, c.packages...)
		case base == "package.json":
			var p struct{ Name, Version string }
			// The name must be the one of the folder: tests and examples inside
			// a package have their own file.
			if json.Unmarshal(c.data, &p) == nil && p.Name != "" && p.Version != "" && strings.HasSuffix(path.Dir(name), "node_modules/"+p.Name) {
				out.Packages = append(out.Packages, deps.Package{Ecosystem: deps.NPM, Name: p.Name, Version: p.Version, File: name})
			}
		case base == "METADATA" || base == "PKG-INFO":
			p := map[string]string{}
			for l := range strings.Lines(string(c.data)) {
				l = strings.TrimRight(l, "\r\n")
				if l == "" {
					break
				}
				if k, val, ok := strings.Cut(l, ": "); ok && p[k] == "" {
					p[k] = val
				}
			}
			if p["Name"] != "" && p["Version"] != "" {
				out.Packages = append(out.Packages, deps.Package{Ecosystem: deps.PyPI, Name: p["Name"], Version: p["Version"], File: name})
			}
		default:
			files[name] = &fstest.MapFile{Data: c.data, Mode: 0o600}
		}
	}
	slices.SortFunc(out.Packages, func(a, b deps.Package) int {
		return strings.Compare(a.Key()+a.File, b.Key()+b.File)
	})
	out.Packages = slices.CompactFunc(out.Packages, func(a, b deps.Package) bool { return a.Key() == b.Key() })
	var notes []string
	out.System, notes = deps.SystemPackages(files)
	for _, n := range notes {
		v.note("%s", strings.TrimSuffix(n, "."))
	}
	out.Unread = v.notes
	return out
}
