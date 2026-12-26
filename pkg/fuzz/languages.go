// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/toolchain/project"
)

// Rust, C#, PHP, Ruby, Python and JavaScript targets run with a small runner
// that Kestiro brings along and that needs only the language itself, because
// an isolated run has no network. The harness forms are the usual ones of
// each language, so the same files also work with cargo-fuzz, PHP-Fuzzer,
// Atheris and Jazzer.js.

//go:embed drivers
var drivers embed.FS

// language is what differs between the languages with their own runner.
type language struct {
	engine Engine
	title  string // for people
	plan   string // the project plan's name
	exts   []string
	// harness marks a file that is a fuzz target.
	harness *regexp.Regexp
	suggest func(root, rel string, data []byte, add func(line int, s Suggestion))
}

var languages = []language{
	{EngineRust, "Rust", "rust", []string{".rs"}, regexp.MustCompile(`(?m)^\s*(?:libfuzzer_sys::)?fuzz_target!\s*[({]`), suggestRust},
	{EngineCSharp, "C#", "dotnet", []string{".cs"}, regexp.MustCompile(`static\s+void\s+FuzzOneInput\s*\(\s*byte\[\]`), suggestCSharp},
	{EnginePHP, "PHP", "php", []string{".php"}, regexp.MustCompile(`\$config->setTarget\s*\(`), suggestPHP},
	{EngineRuby, "Ruby", "ruby", []string{".rb"}, regexp.MustCompile(`(?m)^\s*def\s+fuzz_one_input\b`), suggestRuby},
	{EnginePython, "Python", "python", []string{".py"}, regexp.MustCompile(`(?m)^def\s+TestOneInput\s*\(`), suggestPython},
	{EngineNode, "JavaScript", "javascript", []string{".js", ".mjs", ".cjs", ".ts", ".mts"}, regexp.MustCompile(`(?m)^\s*(?:module\.)?exports\.fuzz\s*=|^export\s+(?:async\s+)?function\s+fuzz\s*\(|^export\s+const\s+fuzz\s*=`), suggestJS},
}

// languageImages are used when the project does not say which version it
// needs.
var languageImages = map[Engine]string{EngineRust: "rust:1", EngineCSharp: "mcr.microsoft.com/dotnet/sdk:8.0", EnginePHP: "php:8.4-cli",
	EngineRuby: "ruby:3.4", EnginePython: "python:3.12", EngineNode: "node:22"}

func languageOf(e Engine) *language {
	for i := range languages {
		if languages[i].engine == e {
			return &languages[i]
		}
	}
	return nil
}

func languageFor(rel string) *language {
	ext := strings.ToLower(path.Ext(rel))
	for i := range languages {
		for _, x := range languages[i].exts {
			if x == ext {
				return &languages[i]
			}
		}
	}
	return nil
}

const (
	hangSeconds = 15
	// maxWords is how many constants of the code the runner tries in inputs.
	maxWords = 300
)

// languageScript holds the shell function around a runner. A hang and a
// process that dies cannot be reported by the runner itself, so they are
// noticed from outside: the input it was working on is in $st/last.
var languageScript = fmt.Sprintf(`st=%s
run_target() {
  rm -f $st/last $st/hung
  "$@" & pid=$!
  ( while sleep 1; do
      kill -0 $pid 2>/dev/null || exit 0
      [ -f $st/last ] || continue
      if [ $(( $(date +%%s) - $(stat -c %%Y $st/last) )) -gt %[2]d ]; then : > $st/hung; kill -9 $pid; exit 0; fi
    done ) & watch=$!
  wait $pid; code=$?
  kill $watch 2>/dev/null
  if [ -f $st/hung ]; then printf 'KESTIRO-CRASH Timeout: one input ran for more than %[2]d seconds\nKESTIRO-CRASH-END\n'
  elif [ $code -gt 128 ]; then printf 'KESTIRO-CRASH Signal: the program was stopped by signal %%s\nKESTIRO-CRASH-END\n' $((code-128)); fi
  if [ $code -ne 0 ] && [ -f $st/last ] && [ -z "$(ls -A $st/art)" ]; then cp $st/last $st/art/crash-last; fi
  return $code
}
`, workState, hangSeconds)

func shFile(name string, data []byte) string {
	return "printf %s " + shQuote(base64.StdEncoding.EncodeToString(data)) + " | base64 -d > " + shQuote(name) + "\n"
}

func driver(name string) []byte {
	b, err := drivers.ReadFile("drivers/" + name)
	if err != nil {
		panic(err) // part of the program
	}
	return b
}

// languageEnv is the environment for a runner: everything is written inside
// the scratch folder, and nothing is looked up on the network.
func languageEnv(e Engine) map[string]string {
	if languageOf(e) == nil {
		return nil
	}
	st := "/work/" + workState
	m := map[string]string{"HOME": st + "/home", "TMPDIR": st + "/tmp"}
	switch e {
	case EngineRust:
		m["CARGO_HOME"], m["CARGO_NET_OFFLINE"], m["CARGO_TERM_COLOR"] = st+"/cargo", "true", "never"
		m["RUST_BACKTRACE"] = "1"
		// Coverage and memory checks are switched on by options that the
		// release compiler only accepts with this.
		m["RUSTC_BOOTSTRAP"] = "1"
		m["ASAN_SYMBOLIZER_PATH"] = "/usr/bin/addr2line"
	case EngineCSharp:
		m["DOTNET_CLI_HOME"], m["DOTNET_NOLOGO"], m["DOTNET_CLI_TELEMETRY_OPTOUT"] = st+"/home", "1", "1"
		m["DOTNET_SKIP_FIRST_TIME_EXPERIENCE"], m["MSBUILDDISABLENODEREUSE"], m["DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE"] = "1", "1", "1"
	case EnginePython:
		m["PYTHONDONTWRITEBYTECODE"], m["PYTHONUNBUFFERED"] = "1", "1"
	case EngineNode:
		m["NODE_NO_WARNINGS"] = "1"
	}
	return m
}

// firstInputs are small inputs that are tried before anything is made up:
// the edges of common formats, which a parser from a package gives no hint
// about. One per line, as hex.
func firstInputs() []byte {
	var out strings.Builder
	for _, s := range []string{"\x00", "0", "-1", "1e999", "18446744073709551616", "NaN", "true", "null", "\"\"", "''", "[]", "{}", "[[]]", "[{}]", "{\"a\":[]}", "{\"a\":null}", "[null]",
		"\"\\ud800\"", "()", "<>", "<a/>", "<a></a>", "<a b=\"\"/>", "<!---->", "=", "a=", "=b", "a=b", "a:", ":", "- ", "---", "[a]", "[]\na=b", "a;b", ",", ",\n,", "\"a", "%", "%0", "%00", "%s%n", "/", "../", "//", "?a", "&", "http://", "http://[", "a@", "\r\n", "\r\n\r\n",
		"\xff", "\xef\xbb\xbf", "\xc3", "\u00e9", "\U0001f600", "1970-01-01", "24:60", "0x", "1/0", "*", "\\", "${a}", "{{a}}"} {
		out.WriteString(hex.EncodeToString([]byte(s)) + "\n")
	}
	return []byte(out.String())
}

// languagePlan is what the isolated run does for a target in one of these
// languages.
func languagePlan(root string, t Target, l *language, secs int, seeds string) (commands, error) {
	if t.Engine != l.engine {
		return commands{}, fmt.Errorf("%s is not a %s fuzz target", t.Path, l.title)
	}
	st := workState
	p := project.Detect(root, projectFile(root, t))
	c := commands{Image: p.Image, ArtifactDirs: []string{st + "/art"}, CorpusOut: st + "/corpus", CorpusIn: st + "/corpus"}
	if p.Name != l.plan || c.Image == "" {
		c.Image = languageImages[l.engine]
	}
	var b strings.Builder
	b.WriteString("mkdir -p " + st + "/corpus " + st + "/home " + st + "/cargo\n")
	b.WriteString(shFile(st+"/dict", dictionary(root, t)))
	b.WriteString(shFile(st+"/first", firstInputs()))
	target := shQuote(t.Path)
	runArgs := fmt.Sprintf(" run %s %s %d", target, st, secs)
	replayArgs := fmt.Sprintf(" replay %s %s/replay.input", target, st)
	var run, replay string
	switch l.engine {
	case EngineRust:
		build, err := rustBuild(root, t)
		if err != nil {
			return commands{}, err
		}
		b.WriteString(build)
		run, replay = fmt.Sprintf("%s/bin/target run %s %d", st, st, secs), fmt.Sprintf("%s/bin/target replay %s/replay.input", st, st)
	case EngineCSharp:
		b.WriteString(csharpBuild(root, t))
		run, replay = fmt.Sprintf("dotnet %s/cs/out/kestiro-driver.dll run %s %d", st, st, secs), fmt.Sprintf("dotnet %s/cs/out/kestiro-driver.dll replay %s/replay.input", st, st)
	case EnginePHP:
		// phpdbg comes with PHP and tells which lines ran.
		b.WriteString(shFile(st+"/driver.php", driver("driver.php")))
		b.WriteString("php=php; command -v phpdbg >/dev/null 2>&1 && php='phpdbg -qrr'\n")
		b.WriteString("php -l " + target + " >/dev/null || { php -l " + target + "; exit 1; }\n")
		run, replay = "$php "+st+"/driver.php"+runArgs, "php "+st+"/driver.php"+replayArgs+" 0"
	case EngineRuby:
		b.WriteString(shFile(st+"/driver.rb", driver("driver.rb")))
		b.WriteString("rb=ruby; [ -n \"$KESTIRO_PACKAGES\" ] && command -v bundle >/dev/null 2>&1 && rb='bundle exec ruby'\n")
		run, replay = "$rb "+st+"/driver.rb"+runArgs, "$rb "+st+"/driver.rb"+replayArgs
	case EnginePython:
		b.WriteString(shFile(st+"/driver.py", driver("driver.py")))
		b.WriteString("py=python3; command -v python3 >/dev/null 2>&1 || py=python\n")
		run, replay = "$py "+st+"/driver.py"+runArgs, "$py "+st+"/driver.py"+replayArgs
	case EngineNode:
		b.WriteString(shFile(st+"/driver.mjs", driver("driver.mjs")))
		run, replay = "node "+st+"/driver.mjs"+runArgs, "node "+st+"/driver.mjs"+replayArgs
	}
	c.Build = languageScript + b.String() + ":"
	if seeds != "" {
		c.Fuzz = "{ cp -R " + shQuote(seeds) + "/. " + st + "/corpus/ 2>/dev/null || :; } && "
	}
	c.Fuzz += "run_target " + run
	// The input counts as the one in work, so a hang is noticed here too.
	c.Replay = "cat > " + st + "/replay.input && replay_target() { cp " + st + "/replay.input " + st + "/last; exec " + replay + "; }; run_target replay_target"
	return c, nil
}

// moduleRoot is the nearest folder at or above dir that has one of the files.
func moduleRoot(root, dir string, match func(name string) bool) (string, string) {
	for d := path.Clean(dir); ; d = path.Dir(d) {
		ents, _ := os.ReadDir(filepath.Join(root, filepath.FromSlash(d)))
		for _, e := range ents {
			if !e.IsDir() && match(e.Name()) {
				return d, e.Name()
			}
		}
		if d == "." || d == "/" {
			return "", ""
		}
	}
}

func readFile(root, rel string) []byte {
	p := filepath.Join(root, filepath.FromSlash(rel))
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFileBytes {
		return nil
	}
	b, _ := os.ReadFile(p)
	return b
}

var (
	tomlSection = regexp.MustCompile(`(?m)^\s*\[+([^\]]+)\]+`)
	tomlName    = regexp.MustCompile(`(?m)^\s*name\s*=\s*"([^"]+)"`)
	crateName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	rustParam   = regexp.MustCompile(`fuzz_target!\s*[({]\s*(?:init:[^|]*)?\|\s*\w+\s*:\s*([^|]+)\|`)
)

// cargoCrate reads a package's name and its library's name from Cargo.toml.
func cargoCrate(b []byte) (pkg, lib string) {
	s := string(b)
	idx := tomlSection.FindAllStringSubmatchIndex(s, -1)
	for i, m := range idx {
		end := len(s)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		n := tomlName.FindStringSubmatch(s[m[1]:end])
		if n == nil || !crateName.MatchString(n[1]) {
			continue
		}
		switch strings.TrimSpace(s[m[2]:m[3]]) {
		case "package":
			pkg = n[1]
		case "lib":
			lib = n[1]
		}
	}
	if lib == "" {
		lib = strings.ReplaceAll(pkg, "-", "_")
	}
	return pkg, lib
}

// rustCrate is the crate a target tests: the nearest one that is not the
// folder of fuzz targets itself.
func rustCrate(root, dir string) (at, pkg, lib string) {
	for d := path.Clean(dir); ; d = path.Dir(d) {
		if b := string(readFile(root, path.Join(d, "Cargo.toml"))); b != "" && !strings.Contains(b, "cargo-fuzz") && !strings.Contains(b, "libfuzzer-sys") {
			if p, l := cargoCrate([]byte(b)); p != "" {
				return d, p, l
			}
		}
		if d == "." || d == "/" {
			return "", "", ""
		}
	}
}

func rustBuild(root string, t Target) (string, error) {
	if m := rustParam.FindStringSubmatch(string(readFile(root, t.Path))); m != nil && strings.TrimSpace(m[1]) != "&[u8]" {
		return "", fmt.Errorf("%s takes %s; Kestiro runs targets that take the bytes themselves, |data: &[u8]|", t.Path, strings.TrimSpace(m[1]))
	}
	at, pkg, _ := rustCrate(root, t.Dir)
	st := workState + "/rust"
	manifest := "[package]\nname = \"kestiro-target\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[workspace]\n\n[[bin]]\nname = \"target\"\npath = \"../../" + t.Path +
		"\"\n\n[dependencies]\nlibfuzzer-sys = { path = \"shim\" }\n"
	if at != "" && readFile(root, path.Join(at, "src/lib.rs")) != nil {
		manifest += pkg + " = { path = \"../../" + at + "\" }\n"
	}
	manifest += "\n[profile.release]\ndebug = 1\ndebug-assertions = true\noverflow-checks = true\ncodegen-units = 1\n"
	shim := "[package]\nname = \"libfuzzer-sys\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n[lib]\npath = \"lib.rs\"\n"
	var b strings.Builder
	b.WriteString("mkdir -p " + st + "/shim\n" + shFile(st+"/Cargo.toml", []byte(manifest)) + shFile(st+"/shim/Cargo.toml", []byte(shim)) + shFile(st+"/shim/lib.rs", driver("driver.rs")))
	// The project's lock file keeps its versions; the new entries are added.
	for d := at; at != ""; d = path.Dir(d) {
		if readFile(root, path.Join(d, "Cargo.lock")) != nil {
			b.WriteString("cp " + shQuote(path.Join(d, "Cargo.lock")) + " " + st + "/Cargo.lock\n")
			break
		}
		if d == "." || d == "/" {
			break
		}
	}
	// Without the memory checks (a compiler or computer that has none) the
	// run still finds panics.
	b.WriteString(`host=$(rustc -vV | sed -n 's/^host: //p')
flags='-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3 -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cforce-frame-pointers=yes'
rust_build() { RUSTFLAGS="$1" cargo build --quiet --release --offline --manifest-path ` + st + `/Cargo.toml --target "$host"; }
rust_build "$flags -Zsanitizer=address" || rust_build "$flags" || exit 1
cp ` + st + `/target/"$host"/release/target ` + workState + "/bin/target || exit 1\n")
	return b.String(), nil
}

func csharpProject(name string) bool { return strings.HasSuffix(name, ".csproj") }

// projectFile is the file that says which project a target belongs to, and
// so which version of the language and which packages it needs. A C# target
// often lies beside the projects, in a folder that has none.
func projectFile(root string, t Target) string {
	if t.Engine == EngineCSharp {
		if refs := csharpProjects(root, t); len(refs) > 0 {
			return refs[0]
		}
	}
	return t.Path
}

// csharpProjects are the projects a target needs: the one it lies in, or
// those that define the types it names.
func csharpProjects(root string, t Target) []string {
	var out []string
	seen := map[string]bool{}
	add := func(dir string) {
		if d, n := moduleRoot(root, dir, csharpProject); n != "" && !seen[path.Join(d, n)] {
			seen[path.Join(d, n)] = true
			out = append(out, path.Join(d, n))
		}
	}
	if add(t.Dir); len(out) > 0 {
		return out
	}
	words := identifiers(readFile(root, t.Path))
	_ = walk(root, func(rel string, data []byte) {
		if !strings.HasSuffix(rel, ".cs") || rel == t.Path || len(out) >= 8 {
			return
		}
		for _, m := range csType.FindAllSubmatch(data, -1) {
			if words[string(m[2])] {
				add(path.Dir(rel))
			}
		}
	})
	return out
}

func csharpBuild(root string, t Target) string {
	st := workState + "/cs"
	refs := csharpProjects(root, t)
	var items strings.Builder
	for _, r := range refs {
		fmt.Fprintf(&items, "    <ProjectReference Include=\"../../../%s\" />\n", xmlAttr(r))
	}
	csproj := func(name, items string) []byte {
		return []byte(`<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net$(BundledNETCoreAppTargetFrameworkVersion)</TargetFramework>
    <AssemblyName>` + name + `</AssemblyName>
    <UseAppHost>false</UseAppHost>
    <EnableDefaultItems>false</EnableDefaultItems>
    <Nullable>disable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <LangVersion>latest</LangVersion>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
    <TreatWarningsAsErrors>false</TreatWarningsAsErrors>
    <NoWarn>$(NoWarn);CS0436</NoWarn>
  </PropertyGroup>
  <ItemGroup>
` + items + `  </ItemGroup>
</Project>
`)
	}
	// Added to every project of the copy: the counters, and access to
	// internal types for the target.
	targets := `<Project>
  <ItemGroup Condition="'$(MSBuildProjectName)' != 'driver'">
    <Compile Include="$(MSBuildThisFileDirectory)Hits.cs" Visible="false" />
    <InternalsVisibleTo Include="kestiro-driver" />
  </ItemGroup>
</Project>
`
	compiler := ""
	for _, n := range []string{"Microsoft.CodeAnalysis", "Microsoft.CodeAnalysis.CSharp"} {
		compiler += "    <Reference Include=\"" + n + "\"><HintPath>$(KESTIRO_SDK)/Roslyn/bincore/" + n + ".dll</HintPath></Reference>\n"
	}
	var b strings.Builder
	b.WriteString("mkdir -p " + st + "/driver " + st + "/counters\n")
	// NuGet's first-run step needs a system-wide lock that is not available
	// in isolation; this marker says that it was done.
	b.WriteString("mkdir -p $HOME/.local/share/NuGet/Migrations && : > $HOME/.local/share/NuGet/Migrations/1\n")
	b.WriteString(shFile(st+"/kestiro.targets", []byte(targets)) + shFile(st+"/Hits.cs", driver("Hits.cs")))
	b.WriteString(shFile(st+"/driver/Driver.cs", driver("Driver.cs")) + shFile(st+"/counters/Counters.cs", driver("Counters.cs")))
	b.WriteString(shFile(st+"/driver/driver.csproj", csproj("kestiro-driver", "    <Compile Include=\"Driver.cs\" />\n    <Compile Include=\"../../../"+xmlAttr(t.Path)+"\" />\n"+items.String())))
	b.WriteString(shFile(st+"/counters/counters.csproj", csproj("counters", "    <Compile Include=\"Counters.cs\" />\n"+compiler)))
	const quiet = " -v quiet --nologo -clp:ErrorsOnly -p:RestoreIgnoreFailedSources=true -p:NuGetAudit=false "
	if len(refs) > 0 {
		var dirs []string
		for _, r := range refs {
			dirs = append(dirs, shQuote("./"+path.Dir(r)))
		}
		// Without counters the run still works, only less directed.
		b.WriteString("export KESTIRO_SDK=$(dirname \"$(readlink -f \"$(command -v dotnet)\")\")/sdk/$(dotnet --version)\n")
		b.WriteString("if dotnet build " + st + "/counters" + quiet + "-o " + st + "/counters/out; then\n  find " + strings.Join(dirs, " ") +
			" -name '*.cs' -type f ! -path '*/obj/*' ! -path '*/bin/*' ! -path '*/" + workState + "/*' ! -path " + shQuote("*/"+t.Path) +
			" | dotnet " + st + "/counters/out/counters.dll\nfi\n")
	}
	// Optimised code reports the wrong line for an exception.
	b.WriteString("dotnet build " + st + "/driver -c Release" + quiet + "-p:Optimize=false -p:CustomAfterMicrosoftCommonTargets=$PWD/" + st + "/kestiro.targets -o " + st + "/out || exit 1\n")
	return b.String()
}

func xmlAttr(s string) string {
	return strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;").Replace(s)
}

var (
	identRe      = regexp.MustCompile(`\b[A-Za-z_]\w*\b`)
	literalRe    = regexp.MustCompile(`"((?:[^"\\\n]|\\.){1,40})"|'((?:[^'\\\n]|\\.){1,40})'`)
	hexConstRe   = regexp.MustCompile(`\b0x([0-9a-fA-F]{2,16})\b`)
	numConstRe   = regexp.MustCompile(`\b[1-9][0-9]{1,18}\b`)
	escapeRe     = regexp.MustCompile(`\\(?:x[0-9a-fA-F]{2}|u\{?[0-9a-fA-F]{1,6}\}?|.)`)
	definitionRe = regexp.MustCompile(`\b(?:fn|def|function|class|struct|enum|module|namespace|const|let|var)\s+(?:self\.)?(\w+)`)
)

func identifiers(b []byte) map[string]bool {
	out := map[string]bool{}
	for _, w := range identRe.FindAll(b, -1) {
		out[string(w)] = true
	}
	return out
}

// dictionary lists the constants of the code under test, hex encoded, one per
// line: a parser compares its input with them. Files that define what the
// target calls come first.
func dictionary(root string, t Target) []byte {
	l := languageFor(t.Path)
	words := identifiers(readFile(root, t.Path))
	type file struct {
		score int
		data  []byte
	}
	var files []file
	_ = walk(root, func(rel string, data []byte) {
		if languageFor(rel) != l || rel == t.Path || len(files) >= 2000 {
			return
		}
		score := 0
		if words[strings.TrimSuffix(path.Base(rel), path.Ext(rel))] {
			score += 3
		}
		for _, m := range definitionRe.FindAllSubmatch(data, 400) {
			if words[string(m[1])] {
				score++
			}
		}
		if score > 0 || len(files) < 200 {
			files = append(files, file{score, data})
		}
	})
	sort.SliceStable(files, func(i, j int) bool { return files[i].score > files[j].score })
	seen := map[string]bool{}
	var out strings.Builder
	n := 0
	add := func(w []byte) {
		if len(w) == 0 || len(w) > 40 || n >= maxWords || seen[string(w)] {
			return
		}
		seen[string(w)] = true
		n++
		out.WriteString(hex.EncodeToString(w) + "\n")
	}
	for i, f := range files {
		if i > 20 && f.score == 0 {
			break
		}
		for _, m := range literalRe.FindAllSubmatch(f.data, 400) {
			add([]byte(escapeRe.ReplaceAllStringFunc(string(m[1])+string(m[2]), unescape)))
		}
		for _, m := range hexConstRe.FindAllSubmatch(f.data, 100) {
			h := string(m[1])
			if len(h)%2 == 1 {
				h = "0" + h
			}
			b, _ := hex.DecodeString(h)
			add(b)
			r := make([]byte, len(b)) // the other byte order
			for i := range b {
				r[len(b)-1-i] = b[i]
			}
			add(r)
		}
		for _, m := range numConstRe.FindAll(f.data, 60) {
			add(m)
		}
	}
	return []byte(out.String())
}

func unescape(s string) string {
	switch s[1] {
	case 'n':
		return "\n"
	case 'r':
		return "\r"
	case 't':
		return "\t"
	case '0':
		return "\x00"
	case 'x':
		if len(s) == 4 {
			if n, err := strconv.ParseUint(s[2:], 16, 8); err == nil {
				return string([]byte{byte(n)})
			}
		}
	case 'u':
		if n, err := strconv.ParseUint(strings.Trim(s[2:], "{}"), 16, 32); err == nil {
			return string(rune(n))
		}
	}
	return s[1:]
}
