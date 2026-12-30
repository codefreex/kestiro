// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/codefreex/kestiro/pkg/pubkeys"
	"github.com/codefreex/kestiro/pkg/update"
)

const (
	oneLine  = "Security layer for code and AI agents: finds, proves and fixes flaws"
	homepage = "https://kestiro.io"
	repoURL  = "https://github.com/codefreex/kestiro"
)

func releasedKey() string { return pubkeys.ReleaseBase64() }

// ---- npm ----

// npmPlatform maps a release target to npm's names.
func npmPlatform(t update.Target) (osName, cpu string) {
	osName, cpu = t.OS, t.Arch
	if osName == "windows" {
		osName = "win32"
	}
	if cpu == "amd64" {
		cpu = "x64"
	}
	return osName, cpu
}

type tarEntry struct {
	Name string
	Data []byte
	Mode int64
}

// npmPackages writes one package per platform and the `kestiro` wrapper.
func npmPackages(moduleDir, root string, info releaseInfo, priv ed25519.PrivateKey, log io.Writer) error {
	dir := filepath.Join(root, npmDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	shared := []tarEntry{}
	for _, n := range []string{"LICENSE", "NOTICE", "THIRD_PARTY_LICENSES"} {
		b, err := os.ReadFile(filepath.Join(moduleDir, n))
		if err != nil {
			return err
		}
		shared = append(shared, tarEntry{n, b, 0o644})
	}
	common := func(name, desc string) map[string]any {
		return map[string]any{
			"name": name, "version": info.Version, "description": desc,
			"license": "Apache-2.0", "homepage": homepage,
			"repository": map[string]string{"type": "git", "url": "git+" + repoURL + ".git"},
			"bugs":       map[string]string{"url": repoURL + "/issues"},
		}
	}
	optional := map[string]string{}
	sums := map[string]string{}
	for _, t := range info.targets() {
		bin, err := os.ReadFile(binaryPath(root, t))
		if err != nil {
			return err
		}
		suffix := ""
		if t.OS == "windows" {
			suffix = ".exe"
		}
		sums["kestiro_"+info.Version+"_"+t.OS+"_"+t.Arch+suffix] = update.SHA256Hex(bin)
		osName, cpu := npmPlatform(t)
		name := "@kestiro/cli-" + osName + "-" + cpu
		optional[name] = info.Version
		p := common(name, "The kestiro program for "+osName+" "+cpu+". Install the package \"kestiro\" instead.")
		p["os"], p["cpu"] = []string{osName}, []string{cpu}
		p["preferUnplugged"] = true
		files := append([]tarEntry{{"bin/" + update.BinaryName(t.OS), bin, 0o755}}, shared...)
		if err := writeNpm(dir, "kestiro-cli-"+osName+"-"+cpu, info, p, files); err != nil {
			return err
		}
	}
	list := update.FormatChecksums(sums)
	launcher, err := os.ReadFile(filepath.Join(moduleDir, "packaging", "npm", "launcher.cjs"))
	if err != nil {
		return err
	}
	if launcher, err = Stamp(launcher, info.PublicKey); err != nil {
		return err
	}
	launcher = bytes.ReplaceAll(launcher, []byte("\r\n"), []byte("\n"))
	launcher = bytes.ReplaceAll(launcher, []byte("__KESTIRO_VERSION__"), []byte(info.Version))
	readme, err := os.ReadFile(filepath.Join(moduleDir, "packaging", "npm", "README.md"))
	if err != nil {
		return err
	}
	p := common("kestiro", oneLine)
	p["bin"] = map[string]string{"kestiro": "bin/kestiro.cjs", "kst": "bin/kestiro.cjs"}
	p["engines"] = map[string]string{"node": ">=18"}
	p["optionalDependencies"] = optional
	p["keywords"] = []string{
		"security", "appsec", "devsecops", "sast", "sca", "sbom", "secret-scanning", "vulnerability-scanner", "static-analysis",
		"ai-security", "ai-agents", "mcp", "mcp-security", "prompt-injection", "supply-chain", "cli",
	}
	files := append([]tarEntry{
		{"bin/kestiro.cjs", launcher, 0o755},
		{"binaries.txt", list, 0o644},
		{"binaries.txt.sig", update.SignChecksums(priv, list), 0o644},
		{"README.md", readme, 0o644},
	}, shared...)
	if err := writeNpm(dir, "kestiro", info, p, files); err != nil {
		return err
	}
	fmt.Fprintf(log, "wrote %d npm packages\n", len(optional)+1)
	return nil
}

func writeNpm(dir, file string, info releaseInfo, manifest map[string]any, files []tarEntry) error {
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	files = append([]tarEntry{{"package.json", append(b, '\n'), 0o644}}, files...)
	data, err := tarGz("package/", files, info.Date)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, file+"-"+info.Version+".tgz"), data, 0o644)
}

func tarGz(prefix string, files []tarEntry, mtime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	for _, f := range files {
		h := &tar.Header{Name: prefix + f.Name, Mode: f.Mode, Size: int64(len(f.Data)), ModTime: mtime, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ---- deb, rpm, apk ----

// linuxPackages builds deb, rpm and apk files with nfpm.
func linuxPackages(moduleDir, root string, info releaseInfo, log io.Writer) error {
	var arches []string
	for _, a := range []string{"amd64", "arm64"} {
		if info.has("linux", a) {
			arches = append(arches, a)
		}
	}
	if len(arches) == 0 {
		return nil
	}
	fmt.Fprintln(log, "building deb, rpm and apk packages")
	work, err := os.MkdirTemp("", "kestiro-packages-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	nfpm := filepath.Join(work, "nfpm")
	if runtime.GOOS == "windows" {
		nfpm += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", nfpm, "github.com/goreleaser/nfpm/v2/cmd/nfpm")
	cmd.Dir = filepath.Join(moduleDir, "scripts", "release", "nfpm")
	cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build the package tool: %w\n%s", err, out)
	}
	comps, err := completions(moduleDir, root, info, work)
	if err != nil {
		return err
	}
	assetsAbs, err := filepath.Abs(filepath.Join(root, assetsDir))
	if err != nil {
		return err
	}
	for _, arch := range arches {
		binAbs, err := filepath.Abs(binaryPath(root, update.Target{OS: "linux", Arch: arch}))
		if err != nil {
			return err
		}
		cfg, err := nfpmConfig(info, arch, binAbs, moduleDir, comps)
		if err != nil {
			return err
		}
		cfgPath := filepath.Join(work, "nfpm-"+arch+".json") // JSON is valid YAML
		b, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
			return err
		}
		for _, format := range []string{"deb", "rpm", "apk"} {
			target := filepath.Join(assetsAbs, fmt.Sprintf("kestiro_%s_linux_%s.%s", info.Version, arch, format))
			cmd := exec.Command(nfpm, "package", "-f", cfgPath, "-p", format, "-t", target)
			cmd.Dir = work
			cmd.Env = append(os.Environ(), fmt.Sprintf("SOURCE_DATE_EPOCH=%d", info.Date.Unix()))
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("build %s for %s: %w\n%s", format, arch, err, out)
			}
		}
	}
	return nil
}

func nfpmConfig(info releaseInfo, arch, bin, moduleDir string, comps map[string]string) (map[string]any, error) {
	mt := info.Date.Format(time.RFC3339)
	file := func(src, dst string, mode int) map[string]any {
		return map[string]any{"src": filepath.ToSlash(src), "dst": dst,
			"file_info": map[string]any{"mode": mode, "mtime": mt, "owner": "root", "group": "root"}}
	}
	moduleDir, err := filepath.Abs(moduleDir)
	if err != nil {
		return nil, err
	}
	contents := []map[string]any{
		file(bin, "/usr/bin/kestiro", 0o755),
		{"src": "kestiro", "dst": "/usr/bin/kst", "type": "symlink", "file_info": map[string]any{"mtime": mt}},
		file(filepath.Join(moduleDir, "LICENSE"), "/usr/share/doc/kestiro/copyright", 0o644),
		file(filepath.Join(moduleDir, "NOTICE"), "/usr/share/doc/kestiro/NOTICE", 0o644),
		file(filepath.Join(moduleDir, "THIRD_PARTY_LICENSES"), "/usr/share/doc/kestiro/THIRD_PARTY_LICENSES", 0o644),
	}
	for _, c := range []struct{ shell, dst string }{
		{"bash", "/usr/share/bash-completion/completions/kestiro"},
		{"zsh", "/usr/share/zsh/site-functions/_kestiro"},
		{"fish", "/usr/share/fish/vendor_completions.d/kestiro.fish"},
	} {
		if p, ok := comps[c.shell]; ok {
			contents = append(contents, file(p, c.dst, 0o644))
		}
	}
	return map[string]any{
		"name": "kestiro", "arch": arch, "platform": "linux", "version": info.Version, "release": "1",
		"section": "utils", "priority": "optional", "maintainer": "Kestiro <security@kestiro.io>",
		"description": oneLine, "vendor": "Kestiro", "homepage": homepage, "license": "Apache-2.0",
		"mtime": mt, "contents": contents,
		// Without this the rpm names the computer that built it, which is
		// private and gives another file on every computer.
		"rpm": map[string]any{"buildhost": "kestiro.io"},
	}, nil
}

// completions runs the program for this computer to write shell completions.
func completions(moduleDir, root string, info releaseInfo, work string) (map[string]string, error) {
	host := update.Target{OS: runtime.GOOS, Arch: runtime.GOARCH}
	bin := binaryPath(root, host)
	if !info.has(host.OS, host.Arch) {
		bin = filepath.Join(work, "host-"+update.BinaryName(host.OS))
		if err := goBuild(buildConfig{Version: info.Version, Commit: info.Commit, Date: info.Date, ModuleDir: moduleDir}, host, bin); err != nil {
			return nil, err
		}
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, sh := range []string{"bash", "zsh", "fish"} {
		cmd := exec.Command(bin, "completion", sh)
		cmd.Env = append(os.Environ(), update.EnvNoUpdate+"=1")
		b, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("write %s completions: %w", sh, err)
		}
		p := filepath.Join(work, "completion."+sh)
		if err := os.WriteFile(p, bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), 0o644); err != nil {
			return nil, err
		}
		out[sh] = p
	}
	return out, nil
}

// ---- container image ----

func dockerContext(moduleDir, root string, info releaseInfo) error {
	dir := filepath.Join(root, dockerDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for src, dst := range map[string]string{
		"packaging/docker/Dockerfile": "Dockerfile", "LICENSE": "LICENSE", "NOTICE": "NOTICE", "THIRD_PARTY_LICENSES": "THIRD_PARTY_LICENSES",
	} {
		b, err := os.ReadFile(filepath.Join(moduleDir, filepath.FromSlash(src)))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, dst), bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), 0o644); err != nil {
			return err
		}
	}
	for name, text := range map[string]string{
		"passwd": "root:x:0:0:root:/:/sbin/nologin\nkestiro:x:65532:65532:kestiro:/home/kestiro:/sbin/nologin\n",
		"group":  "root:x:0:\nkestiro:x:65532:\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if !info.has("linux", arch) {
			continue
		}
		// Docker takes a file for unchanged when its size and time are the
		// same, and would put an older program under the new version. The name
		// says what is in it, so another program is another file.
		from := binaryPath(root, update.Target{OS: "linux", Arch: arch})
		b, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		if err := copyFile(from, filepath.Join(dir, "linux_"+arch, fmt.Sprintf("kestiro-%x", sha256.Sum256(b))), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// ---- Homebrew, Scoop, winget, AUR ----

// channelData is what the package-manager templates can use.
type channelData struct {
	releaseInfo
	OneLine, Homepage, Repo string
	Sums                    map[string]string
	Day                     string
}

func (c channelData) URL(name string) string { return c.downloadURL(name) }

func (c channelData) Archive(goos, arch string) string {
	return update.ArchiveName(c.Version, goos, arch)
}

func (c channelData) Sum(name string) (string, error) {
	s, ok := c.Sums[name]
	if !ok {
		return "", fmt.Errorf("no checksum for %s", name)
	}
	return s, nil
}

// Upper is for winget, which writes hashes in capitals.
func (c channelData) Upper(s string) string { return strings.ToUpper(s) }

// ArchVersion is the version as pacman accepts it (no hyphen).
func (c channelData) ArchVersion() string { return strings.ReplaceAll(c.Version, "-", "_") }

func channelFiles(moduleDir, root string, info releaseInfo, sums map[string]string) error {
	d := channelData{releaseInfo: info, OneLine: oneLine, Homepage: homepage, Repo: repoURL, Sums: sums, Day: info.Date.Format("2006-01-02")}
	tmplDir := filepath.Join(moduleDir, "packaging", "channels")
	winget := "winget/manifests/c/Codefreex/Kestiro/" + info.Version + "/Codefreex.Kestiro"
	files := map[string]string{}
	linux := info.has("linux", "amd64") && info.has("linux", "arm64")
	if linux && info.has("darwin", "amd64") && info.has("darwin", "arm64") {
		files["homebrew/Formula/kestiro.rb"] = "homebrew.rb.tmpl"
	}
	if info.has("windows", "amd64") && info.has("windows", "arm64") {
		files["scoop/bucket/kestiro.json"] = "scoop.json.tmpl"
		files[winget+".yaml"] = "winget.version.yaml.tmpl"
		files[winget+".installer.yaml"] = "winget.installer.yaml.tmpl"
		files[winget+".locale.en-US.yaml"] = "winget.locale.yaml.tmpl"
	}
	if linux {
		files["aur/PKGBUILD"] = "PKGBUILD.tmpl"
		files["aur/.SRCINFO"] = "SRCINFO.tmpl"
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		src, err := os.ReadFile(filepath.Join(tmplDir, files[n]))
		if err != nil {
			return err
		}
		t, err := template.New(files[n]).Delims("<<", ">>").Parse(strings.ReplaceAll(string(src), "\r\n", "\n"))
		if err != nil {
			return err
		}
		var b bytes.Buffer
		if err := t.Execute(&b, d); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		p := filepath.Join(root, channelsDir, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// publishGuide lists the exact steps for the person who publishes. The tool
// itself never publishes anything. files is how many files the GitHub release
// has. The first part is a complete release. The second part needs names at
// other companies, so nothing in the first part waits for it.
func publishGuide(i releaseInfo, files int) []byte {
	v := i.Version
	pre, latest, npmTag := "", " --latest", "latest"
	if strings.Contains(v, "-") {
		pre, latest, npmTag = " --prerelease", "", "next"
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Publishing Kestiro %s", v)
	w("")
	w("Everything here is built, signed and checked. Nothing is public yet.")
	w("Run the commands in Git Bash, from this folder, in order. Stop when one says")
	w("something else than what is written under it.")
	w("")
	w("## Part 1: the release on GitHub")
	w("")
	w("This is the whole release. It needs none of the names in part 2.")
	w("")
	w("1. The source is public, and its checks are green:")
	w("")
	w("       gh api repos/codefreex/kestiro/commits/%s --jq .sha", i.SourceCommit)
	w("       gh api repos/codefreex/kestiro/commits/%s/check-runs --jq '.check_runs[] | [.name, .conclusion] | @tsv'", i.SourceCommit)
	w("       git ls-remote --tags https://github.com/codefreex/kestiro v%s", v)
	w("")
	w("   The first prints the same commit, the second says success or skipped on")
	w("   every line, and the third prints nothing, because the tag is made in step 3.")
	w("   The line for macOS can say cancelled: GitHub had no Mac free. Then nobody has")
	w("   tried the program on a Mac, and the release notes have to say so.")
	w("")
	w("2. Make a draft. Only people who can write to the repository see it:")
	w("")
	w("       gh release create v%s --repo codefreex/kestiro --target %s --draft%s \\", v, i.SourceCommit, pre)
	w("         --title \"Kestiro %s\" --notes-file %s assets/*", v, notesFile)
	w("       gh release view v%s --repo codefreex/kestiro --json assets --jq '.assets | length'", v)
	w("")
	w("   The last command prints %d. Open the draft on GitHub and read it.", files)
	w("")
	w("3. Publish it. This also makes the tag v%s at the commit of step 1:", v)
	w("")
	w("       gh release edit v%s --repo codefreex/kestiro --draft=false%s", v, latest)
	w("")
	w("4. Look at it from outside:")
	w("")
	w("       gh api repos/codefreex/kestiro/commits/v%s --jq .sha", v)
	w("       gh release download v%s --repo codefreex/kestiro --dir ../kestiro-%s-check", v, v)
	w("       (cd ../kestiro-%s-check && sha256sum --quiet -c checksums.txt) && cmp assets/checksums.txt ../kestiro-%s-check/checksums.txt && echo the same", v, v)
	w("")
	w("   The first prints the commit of step 1, the last says: the same.")
	w("")
	w("5. The install scripts on the website are the ones of this release:")
	w("")
	w("       for f in install.sh install.ps1; do curl -fsSL https://kestiro.io/$f | cmp - assets/$f && echo $f is the same; done")
	w("")
	w("   Where they differ, put the file from assets on the website and run it again.")
	w("")
	w("6. On a clean computer, as a customer would: run the install command of")
	w("   https://kestiro.io and then `kestiro version`. It says %s and %s.", v, i.Commit)
	w("")
	w("## Part 2: other places, each on its own, now or later")
	w("")
	w("Do a step only when the name in it is ours: an account or a package that")
	w("belongs to Kestiro. Until then leave it out. The README and the install page")
	w("name none of these places; change them after a step is done, not before.")
	w("")
	w("- npm (the names kestiro and @kestiro), the platform packages first:")
	w("")
	for _, t := range i.targets() {
		o, c := npmPlatform(t)
		w("       npm publish --access public --tag %s ./npm/kestiro-cli-%s-%s-%s.tgz", npmTag, o, c, v)
	}
	w("       npm publish --access public --tag %s ./npm/kestiro-%s.tgz", npmTag, v)
	w("")
	w("- Container image (ghcr.io/codefreex):")
	w("")
	w("       docker buildx build --platform linux/amd64,linux/arm64 --provenance=true --sbom=true \\")
	image := "         -t ghcr.io/codefreex/kestiro:" + v
	if pre == "" {
		image += " -t ghcr.io/codefreex/kestiro:latest"
	}
	w("%s --push docker", image)
	w("")
	w("- Homebrew: copy channels/homebrew/Formula/kestiro.rb into our tap repository and push.")
	w("- Scoop: copy channels/scoop/bucket/kestiro.json into our bucket repository and push.")
	w("- winget: open a pull request to microsoft/winget-pkgs with channels/winget/manifests.")
	w("- AUR: copy channels/aur/PKGBUILD and .SRCINFO into the package kestiro-bin and push.")
	return []byte(b.String())
}
