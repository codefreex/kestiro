// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/sandbox"
)

// Control is the second run of a test. In the copy, the program now ends just
// before the reported line. A test that shows the flaw all the same proves
// something else, and the finding is not confirmed. A test that passes all the
// same did not try the reported code either, so it does not close the finding.
// When the run does not tell whether the program got to the line, neither is
// decided and the finding stays as it was.
//
// The line is not taken out or changed to raise an error, because a test may
// well fail with its marker for that reason alone (an empty page, a status 500
// where it wanted a 403).
type Control struct {
	File string `json:"file"`
	Line int    `json:"line"`
	// StopLine is where the program ended when that is not Line itself: the
	// start of the statement or declaration that Line belongs to, or the first
	// line inside the function that Line begins.
	StopLine int `json:"stop_line,omitempty"`
	// StillShown is true when the test showed the flaw again, and Reached when
	// the program is known to have ended at the line. When neither is true the
	// run says nothing, for example because the change did not compile.
	StillShown bool   `json:"still_shown"`
	Reached    bool   `json:"reached"`
	ExitCode   int    `json:"exit_code"`
	RunID      string `json:"run_id"`
	// Output is what the run printed.
	Output string `json:"-"`
	// Passed is true when a test that passed did so again, so its result does
	// not depend on the line.
	Passed bool `json:"-"`
	ran    bool
}

// At names the place in messages.
func (c Control) At() string {
	if c.StopLine > c.Line {
		return fmt.Sprintf("the function on line %d of %s", c.Line, c.File)
	}
	if c.StopLine > 0 && c.StopLine < c.Line {
		return fmt.Sprintf("lines %d to %d of %s", c.StopLine, c.Line, c.File)
	}
	return fmt.Sprintf("line %d of %s", c.Line, c.File)
}

// Goes says that the test's result depends on the reported line: its program
// gets there, and the result is another one when it ends there.
func (c *Control) Goes() bool { return c != nil && c.Reached && !c.StillShown && !c.Passed }

// Elsewhere says that the result does not depend on the reported line.
func (c *Control) Elsewhere() bool { return c != nil && (c.StillShown || c.Passed) }

// Why says in words why a test with this second run decides nothing.
func (c *Control) Why() string {
	switch {
	case c.StillShown && c.Reached:
		return "the test fails in the same way when the program ends at " + c.At() + ", so it does not show this flaw"
	case c.StillShown:
		return "the test never gets to " + c.At() + ", so it shows something else"
	case c.Passed && c.Reached:
		return "the test passes also when the program ends at " + c.At() + ", so it says nothing about the flaw"
	case c.Passed:
		return "the test passed without getting to " + c.At() + ", so it says nothing about the flaw"
	}
	if !c.ran {
		return "there is no code on " + c.At() + " that the test could go through"
	}
	return "a second run could not show whether the test goes through " + c.At()
}

// stopCode is the exit code of the program at the reported line. Most test
// runners pass it on or name it in their output. The .NET one only says that
// the program went away, which it did not in the run before.
const stopCode = 97

var stoppedThere = regexp.MustCompile(`(?i)exit[\w :-]{0,28}\b97\b|test host process crashed`)

// lineEnv names the file that the stop creates, and lineMarker is printed when
// it is there. So the run also tells when the line runs in a program that the
// test starts, and no exit code gets back.
const (
	lineEnv    = "KESTIRO_LINE"
	lineMarker = "KESTIRO_LINE:"
)

// watched makes cmd say whether the stop was reached. When it was, the test
// gets 20 seconds to notice, because some wait for ever for a program that is
// gone. The file is in the run's own copy of the project, so it goes away with
// the copy, also when the run is stopped or runs out of time.
func watched(cmd []string, nonce string) []string {
	const f = `"$` + lineEnv + `"`
	return []string{"sh", "-c", lineEnv + `="$PWD/.kestiro-` + nonce + `"; export ` + lineEnv + "; rm -f " + f + "\n" + ShellJoin(cmd) + ` &
p=$!
while kill -0 $p 2>/dev/null; do
  if [ -e ` + f + ` ]; then
    n=0
    while kill -0 $p 2>/dev/null && [ $n -lt 40 ]; do sleep 0.5; n=$((n+1)); done
    kill -9 $p 2>/dev/null
    break
  fi
  sleep 0.2
done
wait $p
c=$?
if [ -e ` + f + ` ]; then printf '\n%s%s\n' ` + lineMarker + " " + nonce + `; fi
rm -f ` + f + `
exit $c`}
}

// SecondRun runs a test again with a stop before the reported line.
type SecondRun struct {
	// Dir is the copy of the project, with the test in it. It is as it was
	// before when Do returns.
	Dir string
	// Location is the reported line.
	Location core.Location
	// Path and Command are the test's, and Marker is what it prints when it
	// shows the flaw.
	Path    string
	Command []string
	Marker  string
	// First is how long the first run took; this one gets little more than
	// that, and never more than Limit (0: ten minutes).
	First time.Duration
	Limit time.Duration
	// Clean says that the test passed in the first run.
	Clean bool
	// Run runs a command on Dir, as the first run did.
	Run func(ctx context.Context, cmd []string, timeout time.Duration) (sandbox.Result, error)
	Log func(string)
}

// Do returns nil when the file is of a kind that no stop can be put in, such as
// a template, or the finding names no line.
func (s SecondRun) Do(ctx context.Context) (*Control, error) {
	limit := s.Limit
	if limit <= 0 {
		limit = 10 * time.Minute
	}
	if l := 2*s.First + time.Minute; l < limit {
		limit = l
	}
	var last *Control
	for _, form := range []stopForm{atLine, atStatement, atDeclaration} {
		if last != nil && last.StopLine > last.Line {
			break // the other places run when the function is made, not used
		}
		c, moved, restore := stopBefore(s.Dir, s.Location, form)
		if c == nil {
			continue
		}
		if s.Log != nil {
			s.Log(fmt.Sprintf("Checking that %s goes through %s", s.Path, c.At()))
		}
		nonce := NewNonce()
		res, err := s.Run(ctx, watched(s.Command, nonce), limit)
		restore()
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err // stopped by the user: this run says nothing
		}
		tr := testRun(s.Command, s.Marker, res)
		c.ran, c.StillShown, c.ExitCode, c.RunID, c.Output = true, tr.Reproduced(), tr.ExitCode, res.ID, tr.Output
		c.Passed = s.Clean && tr.Clean()
		saw := strings.Contains(string(res.Stdout), lineMarker+nonce)
		c.Reached = saw || !c.StillShown && !c.Passed && (tr.ExitCode == stopCode || tr.ExitCode == killed && res.LimitHit == "" || stoppedThere.MatchString(tr.Output))
		if moved && !c.Reached {
			c.StillShown, c.Passed = false, false // the stop may be at the wrong place
		}
		if c.Reached || c.StillShown || c.Passed {
			return c, nil
		}
		if last == nil {
			last = c
		}
	}
	if last == nil && stops[strings.ToLower(path.Ext(s.Location.File))] != "" && s.Location.StartLine > 0 {
		last = &Control{File: s.Location.File, Line: s.Location.StartLine}
	}
	return last, nil
}

// control is the second run of pt for a check.
func (o *Options) control(ctx context.Context, sb *Sandbox, dir string, loc core.Location, pt *ProofTest, lang Lang, network bool, first time.Duration, clean bool) (*Control, error) {
	return SecondRun{Dir: dir, Location: loc, Path: pt.Path, Command: pt.Command, Marker: pt.Marker(), First: first, Limit: sb.Timeout, Clean: clean, Log: func(s string) { o.log("%s", s) },
		Run: func(ctx context.Context, cmd []string, timeout time.Duration) (sandbox.Result, error) {
			short := *sb
			short.Timeout = timeout
			return short.Run(ctx, RunSpec{Purpose: sandbox.PurposeVerify, Dir: dir, Cmd: cmd, Lang: lang, Network: network})
		}}.Do(ctx)
}

// jsStop ends every process of the run when it is in a container (user 65534):
// some test runners run tests in a worker and wait for ever when it is gone.
// It is a text, so that no type check or bundler looks into it.
const jsStop = `Function("try { process.getBuiltinModule('fs').writeFileSync(process.env.KESTIRO_LINE, '') } catch (e) {} if (process.getuid && process.getuid() === 65534) process.kill(0, 'SIGKILL'); (process.reallyExit || process.exit)(97)")()`

// killed is the exit code of a run that jsStop ended.
const killed = 137

const (
	javaStop = `try { new java.io.File(System.getenv("KESTIRO_LINE")).createNewFile(); } catch (Throwable kestiroIgnored) { } Runtime.getRuntime().halt(97);`
	ktStop   = `try { java.io.File(System.getenv("KESTIRO_LINE")).createNewFile() } catch (kestiroIgnored: Throwable) { }; Runtime.getRuntime().halt(97)`
	csStop   = `try { System.IO.File.WriteAllText(System.Environment.GetEnvironmentVariable("KESTIRO_LINE") + "", ""); } catch { } System.Environment.Exit(97);`
	// C has no way to create a file that needs no header.
	cStop = `__builtin__Exit(97);`
)

// stops holds, per file type, the statement that notes that the line was
// reached and ends the program at once: no handler catches it, and no code
// after it runs.
var stops = map[string]string{
	".py": `exec("import os\ntry:\n open(os.environ['KESTIRO_LINE'], 'w').close()\nexcept BaseException:\n pass\nos._exit(97)")`,
	".rb": `(File.write(ENV["KESTIRO_LINE"], "") rescue nil); Process.exit!(97)`, ".php": `@touch(getenv("KESTIRO_LINE") ?: ".kestiro-line"); exit(97);`,
	".rs":   `{ let _ = std::env::var("KESTIRO_LINE").map(|p| std::fs::write(p, "")); std::process::exit(97); }`,
	".java": javaStop, ".kt": ktStop, ".cs": csStop, ".go": `kestiroStop()`, ".c": cStop, ".h": cStop, ".cc": cStop, ".cpp": cStop, ".cxx": cStop, ".hpp": cStop, ".hh": cStop,
	// In braces it is a statement in code and an expression between JSX tags.
	".js": "{" + jsStop + "}", ".mjs": "{" + jsStop + "}", ".cjs": "{" + jsStop + "}", ".jsx": "{" + jsStop + "}",
	".ts": "{" + jsStop + "}", ".mts": "{" + jsStop + "}", ".cts": "{" + jsStop + "}", ".tsx": "{" + jsStop + "}",
}

// declared holds the stop for a line outside any function, such as a field or
// a package variable. It runs when that declaration does.
var declared = map[string]string{
	".go": `var _ = func() int { kestiroStop(); return 0 }()`, ".java": `static { if (true) { ` + javaStop + ` } }`, ".kt": `init { ` + ktStop + ` }`,
	".cs": `static readonly int kestiroLine = ((System.Func<int>)(() => { ` + csStop + ` return 0; }))();`,
	".js": "static {" + jsStop + "}", ".mjs": "static {" + jsStop + "}", ".cjs": "static {" + jsStop + "}", ".jsx": "static {" + jsStop + "}",
	".ts": "static {" + jsStop + "}", ".mts": "static {" + jsStop + "}", ".cts": "static {" + jsStop + "}", ".tsx": "static {" + jsStop + "}",
}

// stopForm is a place for the stop. They are tried in this order until a run
// tells something.
type stopForm int

const (
	atLine        stopForm = iota // right before the line, or in the function it begins
	atStatement                   // before the statement the line is part of
	atDeclaration                 // before the declaration the line is part of
)

var (
	// noCode matches lines with only a comment, brackets or nothing.
	noCode     = regexp.MustCompile(`^\s*(?://.*|#(?:[\s!].*)?|/\*.*|\*(?:[\s/].*)?|<!--.*|[\s(){}\[\];,]*)$`)
	goPackage  = regexp.MustCompile(`(?m)^package\s+(\w+)`)
	goTopLevel = regexp.MustCompile(`^(?:func|var|const|type)\b`)
	heredoc    = regexp.MustCompile(`<<[<~-]?\s*["']?([A-Za-z_]\w*)["']?`)
)

// stopBefore puts the stop in front of the line of loc in the copy at dir. The
// file gets a new time stamp, so build tools compile it again. moved is set
// when the stop had to go further up. It returns nil when it changed nothing.
func stopBefore(dir string, loc core.Location, form stopForm) (c *Control, moved bool, restore func()) {
	ext := strings.ToLower(path.Ext(loc.File))
	stop := stops[ext]
	if stop == "" || loc.StartLine < 1 {
		return nil, false, nil
	}
	full, err := SafeJoin(dir, loc.File)
	if err != nil {
		return nil, false, nil
	}
	st, err := os.Stat(full)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 {
		return nil, false, nil
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, false, nil
	}
	lines := strings.Split(string(data), "\n")
	at := loc.StartLine - 1
	for last := min(at+10, len(lines)); at < last && noCode.MatchString(lines[at]); {
		at++ // the first code from the reported line on
	}
	if at >= len(lines) || noCode.MatchString(lines[at]) {
		return nil, false, nil
	}
	c = &Control{File: loc.File, Line: at + 1}
	open := stringStart(ext, lines, at)
	switch {
	case open < 0:
	case form == atLine && strings.HasPrefix(stop, "{"):
		stop = "$" + stop // a template string runs it in place
	default:
		at, moved = open, true // the statement that the text belongs to
	}
	if form == atLine && open < 0 {
		for _, from := range []int{at, statementStart(ext, lines, at)} {
			row, col, expr, ok := bodyOf(ext, lines, from)
			if !ok || row < at {
				continue
			}
			c.StopLine = row + 2
			head, tail := lines[row][:col], lines[row][col:]
			indent := head[:len(head)-len(strings.TrimLeft(head, " \t"))]
			switch {
			case expr:
				head, tail = head+" "+strings.Trim(stop, "{}")+" +"+tail, ""
			case ext == ".py" && strings.TrimSpace(mask(ext, tail)) != "":
				head, tail = head+" "+stop+";"+tail, ""
			case ext == ".py" || ext == ".rb":
				if row+1 >= len(lines) {
					return nil, false, nil
				}
				next := lines[row+1]
				head += tail + "\n" + next[:len(next)-len(strings.TrimLeft(next, " \t"))] + stop
				tail = ""
			default:
				head += "\n" + indent + "\t" + stop
				if strings.TrimSpace(tail) != "" {
					head += "\n"
				}
			}
			out := slices.Clone(lines)
			out[row] = head + tail
			c, restore := writeStop(full, loc.File, data, []byte(strings.Join(out, "\n")), st.Mode().Perm(), c)
			return c, false, restore
		}
	}
	if form != atLine {
		from := statementStart(ext, lines, at)
		if form == atDeclaration {
			if stop = declared[ext]; stop == "" {
				return nil, false, nil
			}
			if ext == ".go" {
				for from > 0 && !goTopLevel.MatchString(lines[from]) {
					from--
				}
				if !strings.HasPrefix(lines[from], "var") {
					return nil, false, nil
				}
			}
			for from > 0 && annotation.MatchString(lines[from-1]) {
				from--
			}
		} else if from == at {
			return nil, false, nil // it was there already
		}
		at, moved = from, true
	}
	if at < c.Line-1 {
		c.StopLine = at + 1
	}
	if ext == ".php" {
		before := strings.Join(lines[:at], "\n")
		if strings.LastIndex(before, "<?") <= strings.LastIndex(before, "?>") {
			stop = "<?php " + stop + " ?>" // between HTML, not in code
		}
	}
	indent := lines[at][:len(lines[at])-len(strings.TrimLeft(lines[at], " \t"))]
	c, restore = writeStop(full, loc.File, data, []byte(strings.Join(slices.Insert(lines, at, indent+stop), "\n")), st.Mode().Perm(), c)
	return c, moved && c != nil, restore
}

// writeStop replaces the file with changed, and restore puts data back. It
// returns nil when that is not possible.
func writeStop(full, name string, data, changed []byte, perm os.FileMode, c *Control) (_ *Control, restore func()) {
	files := map[string][]byte{full: changed}
	if strings.EqualFold(path.Ext(name), ".go") {
		m := goPackage.FindSubmatch(data)
		if m == nil {
			return nil, nil
		}
		file := "kestiro_stop.go"
		if strings.HasSuffix(name, "_test.go") {
			file = "kestiro_stop_test.go"
		}
		helper := filepath.Join(filepath.Dir(full), file)
		if _, err := os.Lstat(helper); !errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		files[helper] = []byte("package " + string(m[1]) + "\n\nimport \"os\"\n\nfunc kestiroStop() {\n\tif f, err := os.Create(os.Getenv(\"KESTIRO_LINE\")); err == nil {\n\t\tf.Close()\n\t}\n\tos.Exit(97)\n}\n")
	}
	restore = func() {
		for f := range files {
			if f != full {
				_ = os.Remove(f)
			}
		}
		_ = os.WriteFile(full, data, perm)
	}
	for f, b := range files {
		if err := os.WriteFile(f, b, perm); err != nil {
			restore()
			return nil, nil
		}
	}
	return c, restore
}

// stringStart returns the line on which the text that contains line at starts,
// or -1 when that line is code. A stop inside a text would never run.
func stringStart(ext string, lines []string, at int) int {
	var marks []string
	switch ext {
	case ".py":
		marks = []string{`"""`, `'''`}
	case ".java", ".kt", ".cs":
		marks = []string{`"""`}
	case ".rb", ".php":
		end := ""
		open := -1
		for i := 0; i < at; i++ {
			if open >= 0 {
				if t := strings.TrimSpace(lines[i]); t == end || strings.HasPrefix(t, end) && ext == ".php" {
					open = -1
				}
				continue
			}
			if m := heredoc.FindStringSubmatch(lines[i]); m != nil {
				open, end = i, m[1]
			}
		}
		return open
	case ".go", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx":
		marks = []string{"`"}
	}
	open, mark := -1, ""
	for i := 0; i < at; i++ {
		rest := lines[i]
		for rest != "" {
			if open >= 0 {
				_, after, ok := strings.Cut(rest, mark)
				if !ok {
					break
				}
				open, rest = -1, after
				continue
			}
			first := -1
			for _, m := range marks {
				if j := strings.Index(rest, m); j >= 0 && (first < 0 || j < first) {
					first, mark = j, m
				}
			}
			if first < 0 {
				break
			}
			open, rest = i, rest[first+len(mark):]
		}
	}
	return open
}

var (
	quoted = regexp.MustCompile("\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|`[^`]*`")
	// goesOn ends a line whose statement continues, and continues starts a
	// line that belongs to the one above.
	goesOn    = regexp.MustCompile(`(?:=|=>|->|[^+]\+|&&|\|\||\?|\.|\\|\b(?:return|in|not|and|or|new|await))$`)
	continues = regexp.MustCompile(`^(?:\?\.|\.\w|::|->|[+*%?&|=:]|and\b|or\b)`)
	// value is what stands before a brace that opens a value and not a block.
	value = regexp.MustCompile(`(?:[(\[:=,?&|]|\breturn|\bnew(?: \w+(?:\([^)]*\))?)?)\s*$`)
)

// mask is a line with other text in its strings and spaces for a comment. It is
// as long as the line.
func mask(ext, line string) string {
	s := quoted.ReplaceAllStringFunc(line, func(q string) string { return q[:1] + strings.Repeat("x", len(q)-2) + q[len(q)-1:] })
	mark := "//"
	if ext == ".py" || ext == ".rb" {
		mark = "#"
	}
	if i := strings.Index(s, mark); i >= 0 {
		s = s[:i] + strings.Repeat(" ", len(s)-i)
	}
	return s
}

func bare(ext, line string) string { return strings.TrimSpace(mask(ext, line)) }

var (
	annotation = regexp.MustCompile(`^\s*(?:@\w|#?\[\w)`)
	// route is a call that gives a path and the function that answers it.
	route    = regexp.MustCompile("^\\s*(?:[\\w.()]+\\s*)?\\.\\w+\\(\\s*[\"'`]/[^\"'`]*[\"'`]\\s*,.*(?:=>|\\bfunc(?:tion)?\\b[^{]*)\\s*\\{\\s*$")
	jsArrow  = regexp.MustCompile(`^\s*(?:export\s+(?:default\s+)?)?(?:(?:const|let|var)\s+|(?:exports|module\.exports|this)\.)?[\w$]+\s*(?::[^=]+)?[=:]\s*(?:async\s*)?(?:\([^()]*\)|[\w$]+)\s*(?::[^=]+)?=>`)
	jsFunc   = regexp.MustCompile(`^\s*(?:export\s+(?:default\s+)?)?(?:(?:(?:const|let|var)\s+)?[\w$.]+\s*[=:]\s*)?(?:async\s+)?function\b`)
	jsMethod = regexp.MustCompile(`^\s*(?:(?:async|static|get|set|public|private|protected|override|readonly)\s+|\*\s*)*[\w$#]+\s*\(`)
	// cMethod is a method in Java, C# and C: a type, a name and arguments.
	cMethod  = regexp.MustCompile(`^\s*(?:[\w<>\[\],.?&*:~]+\s+[*&]*)*[\w~:]+\s*\(`)
	keyword  = regexp.MustCompile(`^\s*(?:\}\s*)?(?:if|for|foreach|while|switch|catch|return|new|else|do|try|using|lock|throw|synchronized|await|yield|delete|with|super|this|typeof|sizeof|when|case|assert)\b`)
	callsTop = regexp.MustCompile(`^\s*(?:super|this)\s*\(.*;\s*$`)
	headers  = map[string]*regexp.Regexp{".go": regexp.MustCompile(`^func\b`), ".py": regexp.MustCompile(`^\s*(?:async\s+)?def\b`), ".rb": regexp.MustCompile(`^\s*def\s+[\w.?!]+\s*(?:\(.*\))?\s*$`),
		".php": regexp.MustCompile(`^\s*(?:(?:abstract|final|public|private|protected|static)\s+)*function\b`), ".rs": regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe)\s+)*fn\b`),
		".kt": regexp.MustCompile(`^\s*(?:\w+\s+)*fun\b`), ".java": cMethod, ".cs": cMethod, ".c": cMethod, ".h": cMethod, ".cc": cMethod, ".cpp": cMethod, ".cxx": cMethod, ".hpp": cMethod, ".hh": cMethod}
)

// bodyOf returns the place right after the bracket that opens the body of the
// function that line at begins. A stop before such a line would run when the
// function is made and not when it is used. expr is set for a body that is one
// expression and has no brackets.
func bodyOf(ext string, lines []string, at int) (row, col int, expr, ok bool) {
	js := strings.HasPrefix(stops[ext], "{") && ext != ".rs"
	first := at
	for at < len(lines)-1 && at-first < 20 && annotation.MatchString(lines[at]) {
		for depth := 0; at < len(lines)-1; { // the arguments may take more lines
			b := bare(ext, lines[at])
			depth += strings.Count(b, "(") - strings.Count(b, ")")
			at++
			if depth <= 0 {
				break
			}
		}
	}
	if at >= len(lines) {
		return 0, 0, false, false
	}
	b := mask(ext, lines[at])
	if route.MatchString(lines[at]) && (js || ext == ".go") {
		return at, strings.LastIndex(b, "{") + 1, false, true
	}
	if js {
		if m := jsArrow.FindStringIndex(b); m != nil {
			rest := strings.TrimSpace(b[m[1]:])
			if strings.HasPrefix(rest, "{") {
				return at, m[1] + strings.Index(b[m[1]:], "{") + 1, false, true
			}
			return at, m[1], rest != "", rest != ""
		}
		if !jsFunc.MatchString(b) && (!jsMethod.MatchString(b) || keyword.MatchString(b)) {
			return 0, 0, false, false
		}
	} else if h := headers[ext]; h == nil || !h.MatchString(b) || h == cMethod && keyword.MatchString(b) {
		return 0, 0, false, false
	}
	if ext == ".rb" {
		return at, len(lines[at]), false, true
	}
	depth := 0
	for row = at; row < len(lines) && row-at < 30; row++ {
		b := mask(ext, lines[row])
		for col := 0; col < len(b); col++ {
			switch c := b[col]; {
			case c == '(' || c == '[':
				depth++
			case c == ')' || c == ']':
				depth--
			case depth > 0:
			case c == ':' && ext == ".py":
				return row, col + 1, false, true
			case c == ';' || c == '=' && ext != ".py" && row == at && !js && !strings.Contains(b[:col], "("):
				return 0, 0, false, false // no body, or a call and not a function
			case c == '{':
				if row+1 < len(lines) && callsTop.MatchString(lines[row+1]) && strings.TrimSpace(b[col+1:]) == "" {
					return row + 1, len(strings.TrimRight(lines[row+1], "\r")), false, true // it has to come first
				}
				return row, col + 1, false, true
			}
		}
		if row == at && js && !jsFunc.MatchString(b) && depth == 0 && !strings.Contains(b, "{") {
			return 0, 0, false, false // a call
		}
	}
	return 0, 0, false, false
}

// statementStart returns the line on which the statement that line at is part
// of begins: at itself when that line begins one. It reads brackets and
// operators only, so it can be wrong, and then the run after it says nothing.
func statementStart(ext string, lines []string, at int) int {
	line := func(i int) string { return bare(ext, lines[i]) }
	// opener goes up from line i to the bracket that is open there. open is how
	// many brackets are closed below and must be opened first.
	opener := func(i, open int) (row, col int) {
		for ; i >= 0; i-- {
			b := line(i)
			for j := len(b) - 1; j >= 0; j-- {
				switch b[j] {
				case ')', ']', '}':
					open++
				case '(', '[', '{':
					if open--; open < 0 {
						return i, j
					}
				}
			}
		}
		return -1, 0
	}
	start := at
	if b := line(at); strings.IndexAny(b, ")]}") == 0 { // "} else if (x) {"
		if i, _ := opener(at-1, 0); i >= 0 {
			start = i
		}
	}
	for steps := 0; steps < 60 && start > 0; steps++ {
		prev := start - 1
		for prev >= 0 && line(prev) == "" {
			prev--
		}
		if prev < 0 {
			break
		}
		b := line(prev)
		if continues.MatchString(line(start)) || goesOn.MatchString(b) {
			start = prev
			// "}).then(" begins where its first bracket opens.
			if n := strings.IndexAny(b, "([{"); strings.ContainsAny(b, ")]}") && (n < 0 || strings.IndexAny(b, ")]}") < n) {
				if i, _ := opener(prev-1, 0); i >= 0 {
					start = i
				}
			}
			continue
		}
		i, j := opener(prev, 0)
		if i < 0 {
			break
		}
		b = line(i)
		if b[j] == '{' && ext != ".py" && !value.MatchString(b[:j]) && !(ext == ".go" && j > 0 && b[j-1] != ' ') {
			break // a block: the statement begins inside it
		}
		start = i
	}
	return start
}
