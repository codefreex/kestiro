// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fuzz

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Images used when none is given. The Go image follows the project's go.mod.
const (
	ImageNative = "aflplusplus/aflplusplus"
	imageGoBase = "golang"
)

// workState is Kestiro's scratch folder inside the sandbox's copy of the
// project. /tmp is mounted without exec rights, so builds go here.
const workState = ".kestiro-fuzz"

// Markers in the sandbox output.
const (
	markStatus   = "@@kestiro-status "
	markLogBegin = "@@kestiro-log-begin"
	markLogEnd   = "@@kestiro-log-end"
	markArtifact = "@@kestiro-artifact "
	markStats    = "@@kestiro-stats "
	markCorpus   = "@@kestiro-corpus "
)

// Limits on what comes back from a run.
const (
	maxArtifacts     = 10
	maxArtifactBytes = 64 << 10
	logTailBytes     = 256 << 10
)

// shQuote quotes s for a POSIX shell.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// envFor is the environment the engine needs inside the sandbox.
func envFor(e Engine) map[string]string {
	st := "/work/" + workState
	m := map[string]string{"KESTIRO_FUZZ": "1", "ASAN_OPTIONS": "abort_on_error=1:symbolize=1:detect_leaks=0", "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}
	if e == EngineGo {
		m["GOCACHE"] = st + "/gocache"
		m["GOTMPDIR"] = st + "/tmp"
		m["GOPATH"] = st + "/gopath"
		m["GOFLAGS"] = "-mod=mod"
		m["GOPROXY"] = "off"
		m["GOTOOLCHAIN"] = "local"
		m["GOTELEMETRY"] = "off"
	}
	for k, v := range languageEnv(e) {
		m[k] = v
	}
	if e == EngineAFL {
		m["AFL_NO_UI"] = "1"
		m["AFL_SKIP_CPUFREQ"] = "1"
		m["AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"] = "1"
		m["AFL_NO_AFFINITY"] = "1"
	}
	return m
}

// wrap runs body inside the sandbox and prints the engine's exit code, the
// tail of its log, any files under the artifact folders newer than the
// start marker (base64, one per line), stats files and whatever after prints.
func wrap(setup, body string, artifactDirs, statsFiles []string, after string) string {
	var b strings.Builder
	b.WriteString("set +e\nmkdir -p " + workState + "/tmp " + workState + "/bin " + workState + "/art\n")
	b.WriteString(": > " + workState + "/start\nsleep 1\n")
	if setup != "" {
		b.WriteString(setup + "\n")
	}
	b.WriteString("( " + body + " ) > " + workState + "/log 2>&1\n")
	b.WriteString("code=$?\n")
	b.WriteString("echo '" + markStatus + "'\"$code\"\n")
	b.WriteString("echo '" + markLogBegin + "'\n")
	fmt.Fprintf(&b, "tail -c %d %s/log\n", logTailBytes, workState)
	b.WriteString("echo\necho '" + markLogEnd + "'\n")
	if len(artifactDirs) > 0 {
		var dirs []string
		for _, d := range artifactDirs {
			dirs = append(dirs, shQuote(d))
		}
		fmt.Fprintf(&b, "n=0\nfor f in $(find %s -type f ! -name README.txt -newer %s/start 2>/dev/null | sort); do\n", strings.Join(dirs, " "), workState)
		fmt.Fprintf(&b, "  n=$((n+1)); [ $n -gt %d ] && break\n", maxArtifacts)
		fmt.Fprintf(&b, "  printf '%%s%%s ' '%s' \"$(basename \"$f\")\"; head -c %d \"$f\" | base64 | tr -d '\\n'; echo\n", markArtifact, maxArtifactBytes)
		b.WriteString("done\n")
	}
	for _, s := range statsFiles {
		fmt.Fprintf(&b, "[ -f %s ] && sed 's/^/%s/' %s\n", shQuote(s), markStats, shQuote(s))
	}
	b.WriteString(after)
	b.WriteString("exit 0\n")
	return b.String()
}

// keepCorpus adds the inputs the fuzzer built up to a run's answer, packed
// and small enough to store: "<bytes> <base64>" on one line.
func keepCorpus(dir string) string {
	st := workState
	return fmt.Sprintf(`if [ -d %[1]s ]; then
  ( cd %[1]s && find . -type f -size -129 ! -path '*/.state/*' ) > %[2]s/corpus.all 2>/dev/null
  n=8000
  while [ $n -gt 0 ]; do
    head -n $n %[2]s/corpus.all > %[2]s/corpus.list
    tar -czf %[2]s/corpus.tgz -C %[1]s -T %[2]s/corpus.list 2>/dev/null
    size=$(wc -c < %[2]s/corpus.tgz | tr -d ' ')
    [ "$size" -le %[3]d ] && break
    n=$((n/2))
  done
  if [ -s %[2]s/corpus.list ] && [ $n -gt 0 ]; then printf '%%s%%s ' '%[4]s' "$size"; base64 < %[2]s/corpus.tgz | tr -d '\n'; echo; fi
fi
`, shQuote(dir), st, maxCorpusBytes, markCorpus)
}

// useCorpus unpacks a kept corpus, given on standard input, inside the run.
func useCorpus(dir string) string {
	return "mkdir -p " + shQuote(dir) + " && tar -xzf - -C " + shQuote(dir) + " 2>/dev/null"
}

// artifact is one file the run brought back.
type artifact struct {
	Name string
	Data []byte
}

// wrapped is a parsed sandbox answer.
type wrapped struct {
	Exit      int
	Log       string
	Artifacts []artifact
	Stats     map[string]string
	Corpus    []byte
	Complete  bool // the status marker was seen
}

func parseWrapped(out []byte) wrapped {
	w := wrapped{Exit: -1, Stats: map[string]string{}}
	var log strings.Builder
	inLog := false
	for _, raw := range bytes.Split(out, []byte("\n")) {
		line := strings.TrimRight(string(raw), "\r")
		switch {
		case strings.HasPrefix(line, markStatus):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, markStatus))); err == nil {
				w.Exit, w.Complete = n, true
			}
		case line == markLogBegin:
			inLog = true
		case line == markLogEnd:
			inLog = false
		case inLog:
			log.WriteString(line)
			log.WriteByte('\n')
		case strings.HasPrefix(line, markArtifact):
			rest := strings.TrimPrefix(line, markArtifact)
			name, enc, _ := strings.Cut(rest, " ")
			data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
			name = cleanName(name)
			if err == nil && len(w.Artifacts) < maxArtifacts && name != "" && !strings.HasPrefix(strings.ToUpper(name), "README") {
				w.Artifacts = append(w.Artifacts, artifact{Name: name, Data: data})
			}
		case strings.HasPrefix(line, markCorpus):
			size, enc, _ := strings.Cut(strings.TrimPrefix(line, markCorpus), " ")
			data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
			if n, _ := strconv.Atoi(size); err == nil && n == len(data) && n <= maxCorpusBytes {
				w.Corpus = data
			}
		case strings.HasPrefix(line, markStats):
			k, v, ok := strings.Cut(strings.TrimPrefix(line, markStats), ":")
			if ok {
				w.Stats[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
	}
	w.Log = log.String()
	return w
}

// goImage picks golang:<version> from the go.mod nearest the target.
func goImage(root, dir string) string {
	d := filepath.Join(root, filepath.FromSlash(dir))
	for i := 0; i < 20; i++ {
		if b, err := os.ReadFile(filepath.Join(d, "go.mod")); err == nil {
			if m := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindSubmatch(b); m != nil {
				return imageGoBase + ":" + string(m[1])
			}
			break
		}
		parent := filepath.Dir(d)
		if parent == d || !strings.HasPrefix(parent, filepath.Clean(root)) {
			break
		}
		d = parent
	}
	return imageGoBase + ":1.27"
}

// goPackageDir is the target folder relative to the module root (the
// sandbox runs go test from the project root copy).
func pkgArg(dir string) string {
	if dir == "." || dir == "" {
		return "."
	}
	return "./" + dir
}

// nativeSources lists the C or C++ files built with a harness: the harness
// and the other sources in its folder that are neither a harness nor a
// program with its own main.
func nativeSources(root string, t Target) ([]string, bool) {
	dir := filepath.Join(root, filepath.FromSlash(t.Dir))
	ents, err := os.ReadDir(dir)
	if err != nil {
		return []string{t.Path}, false
	}
	cpp := strings.ToLower(filepath.Ext(t.Path)) != ".c"
	main := regexp.MustCompile(`(?m)^\s*int\s+main\s*\(`)
	out := []string{t.Path}
	for _, e := range ents {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || !cExts[ext] {
			continue
		}
		rel := filepath.ToSlash(filepath.Join(t.Dir, e.Name()))
		if rel == t.Path || strings.HasPrefix(rel, "./") && rel[2:] == t.Path {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || cHarness.Match(b) || main.Match(b) {
			continue
		}
		if ext != ".c" {
			cpp = true
		}
		out = append(out, strings.TrimPrefix(rel, "./"))
	}
	sort.Strings(out[1:])
	return out, cpp
}

// commands holds what the sandbox runs for one target.
type commands struct {
	Image string
	// Build compiles the target (empty for Go, which builds as it runs).
	Build string
	// Fuzz runs the fuzzer for the given time.
	Fuzz         string
	ArtifactDirs []string
	StatsFiles   []string
	// Replay runs one input given on standard input.
	Replay string
	// CorpusOut is where the engine keeps the inputs it built up, and
	// CorpusIn where they go when the run continues.
	CorpusOut, CorpusIn string
}

func plan(root string, t Target, e Engine, d time.Duration, seeds, build string) (commands, error) {
	secs := int(d.Seconds())
	if secs < 1 {
		secs = 1
	}
	if l := languageOf(e); l != nil {
		return languagePlan(root, t, l, secs, seeds)
	}
	switch e {
	case EngineGo:
		if t.Engine != EngineGo {
			return commands{}, fmt.Errorf("%s is not a Go fuzz test", t.Path)
		}
		if !safeName.MatchString(t.Name) {
			return commands{}, fmt.Errorf("unusual fuzz function name %q", t.Name)
		}
		corpus := filepath.ToSlash(filepath.Join(t.Dir, "testdata", "fuzz", t.Name))
		fuzz := fmt.Sprintf("go test -run='^$' -fuzz='^%s$' -fuzztime=%ds -parallel=2 %s", t.Name, secs, shQuote(pkgArg(t.Dir)))
		replay := fmt.Sprintf("mkdir -p %s && cat > %s/kestiro-replay && go test -count=1 -run='^%s$/^kestiro-replay$' %s",
			shQuote(corpus), shQuote(corpus), t.Name, shQuote(pkgArg(t.Dir)))
		return commands{Image: goImage(root, t.Dir), Fuzz: fuzz, Replay: replay, ArtifactDirs: []string{corpus},
			CorpusOut: workState + "/gocache/fuzz", CorpusIn: workState + "/gocache/fuzz"}, nil
	case EngineLibFuzzer, EngineAFL:
		if t.Engine != EngineLibFuzzer {
			return commands{}, fmt.Errorf("%s is not a C or C++ fuzz harness", t.Path)
		}
		bin := workState + "/bin/target"
		b := nativeBuild(root, t, e)
		if strings.TrimSpace(build) != "" {
			b = build
		}
		c := commands{Image: ImageNative, Build: b}
		corpus := workState + "/corpus"
		dict := workState + "/dict"
		seedCopy := fmt.Sprintf("printf %%s %s | base64 -d > %s && mkdir -p %s", shQuote(base64.StdEncoding.EncodeToString(nativeDict(root, t))), dict, corpus)
		if seeds != "" {
			seedCopy += " && cp -R " + shQuote(seeds) + "/. " + corpus + "/ 2>/dev/null"
		}
		if e == EngineLibFuzzer {
			c.Fuzz = fmt.Sprintf("%s && %s -max_total_time=%d -print_final_stats=1 -artifact_prefix=%s/art/ -dict=%s %s", seedCopy, bin, secs, workState, dict, corpus)
			c.ArtifactDirs = []string{workState + "/art"}
			c.CorpusOut = corpus
		} else {
			// AFL++ does not start when the reports of the sanitizer are to
			// name functions, which costs time in every run. The replay does.
			c.Fuzz = fmt.Sprintf("%s && { [ -n \"$(ls -A %s)\" ] || printf 'a' > %s/seed; } && ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0 afl-fuzz -i %s -o %s/afl -x %s -V %d -- %s",
				seedCopy, corpus, corpus, corpus, workState, dict, secs, bin)
			c.ArtifactDirs = []string{workState + "/afl/default/crashes"}
			c.StatsFiles = []string{workState + "/afl/default/fuzzer_stats"}
			c.CorpusOut = workState + "/afl/default/queue"
		}
		c.CorpusIn = corpus
		c.Replay = fmt.Sprintf("cat > %s/replay.input && %s %s/replay.input", workState, bin, workState)
		return c, nil
	}
	return commands{}, fmt.Errorf("unknown engine %q", e)
}

var (
	goExecs = regexp.MustCompile(`execs: (\d+)`)
	lfExecs = regexp.MustCompile(`(?m)^#(\d+)\s`)
	lfCov   = regexp.MustCompile(`cov: (\d+)`)
	lfUnits = regexp.MustCompile(`stat::number_of_executed_units: (\d+)`)
)

// stats reads executions and coverage from the engine output.
func stats(e Engine, w wrapped) (execs, edges int64) {
	last := func(re *regexp.Regexp, s string) int64 {
		ms := re.FindAllStringSubmatch(s, -1)
		if len(ms) == 0 {
			return 0
		}
		n, _ := strconv.ParseInt(ms[len(ms)-1][1], 10, 64)
		return n
	}
	switch e {
	case EngineGo:
		return last(goExecs, w.Log), 0
	case EngineLibFuzzer:
		execs = last(lfUnits, w.Log)
		if execs == 0 {
			execs = last(lfExecs, w.Log)
		}
		return execs, last(lfCov, w.Log)
	case EngineAFL:
		execs, _ = strconv.ParseInt(w.Stats["execs_done"], 10, 64)
		edges, _ = strconv.ParseInt(w.Stats["edges_found"], 10, 64)
		return execs, edges
	}
	if languageOf(e) != nil { // the runners report the way libFuzzer does
		return stats(EngineLibFuzzer, w)
	}
	return 0, 0
}

// cleanName keeps a file name safe to show and store: letters, digits,
// dot, dash and underscore; anything else becomes an underscore.
func cleanName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.TrimLeft(b.String(), ".")
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

// SandboxAnswer is what the sandbox prints for a wrapped run: the engine's
// exit code, its log and the files it brought back. Fake sandboxes in tests
// answer with it.
func SandboxAnswer(exit int, log string, artifacts map[string][]byte) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s%d\n%s\n%s\n%s\n", markStatus, exit, markLogBegin, log, markLogEnd)
	names := make([]string, 0, len(artifacts))
	for n := range artifacts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "%s%s %s\n", markArtifact, n, base64.StdEncoding.EncodeToString(artifacts[n]))
	}
	return []byte(b.String())
}
