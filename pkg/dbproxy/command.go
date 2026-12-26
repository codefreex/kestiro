// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package dbproxy

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/guard/engine"
	"github.com/codefreex/kestiro/pkg/guard/policy"
)

// Agents reach databases with psql, mysql and sqlite3 as often as through
// the database proxy. The statements they give those programs on the command
// line are read here and judged by the same rules.

func init() { engine.RegisterCommandSQL(CommandStatements, Layer) }

const (
	maxScript     = 1 << 20 // of a script file that a command runs
	maxCommandSQL = 50
)

// CommandStatements returns the database statements a shell command runs, as
// calls the policy can judge. dir is the folder the command runs in ("" when
// unknown): script files it names are read from there.
func CommandStatements(cmd, dir string) []engine.CommandSQL {
	if !mentionsClient(cmd) {
		return nil
	}
	var out []engine.CommandSQL
	readCommands(cmd, dir, 0, &out)
	if len(out) > maxCommandSQL {
		out = append(out[:maxCommandSQL:maxCommandSQL], unread("", "", "too many statements"))
	}
	return out
}

func mentionsClient(cmd string) bool {
	l := strings.ToLower(cmd)
	for _, p := range []string{"psql", "mysql", "mariadb", "sqlite", "cockroach", "duckdb"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

type dialect int

const (
	asPostgres dialect = iota
	asMySQL
	asSQLite
)

// unread stands for statements that cannot be read from the command line.
func unread(database, host, why string) engine.CommandSQL {
	return engine.CommandSQL{Tool: "sql.dynamic", Kind: policy.KindWrite,
		Args: map[string]any{"statement": "(" + why + ")", "op": "dynamic", "has_where": true, "temporary": false, "database": database, "host": host},
		SQL:  &engine.SQL{Op: "dynamic", Statement: "(" + why + ")"}}
}

func readStatements(q string, d dialect, database, host string, out *[]engine.CommandSQL) {
	var ss []Statement
	if d == asMySQL {
		ss, _ = mySplit(q, myLex{})
	} else {
		ss = Split(q)
	}
	for _, s := range ss {
		if len(*out) > maxCommandSQL {
			return
		}
		kind := policy.KindRead
		if s.Writes() {
			kind = policy.KindWrite
		}
		op := s.Op
		if d == asSQLite && op == "other" {
			// SQLite's own statements that change more than rows.
			switch first := strings.ToLower(strings.Fields(s.Text + " ")[0]); first {
			case "pragma":
				if strings.Contains(s.Text, "=") {
					op, kind = "set", policy.KindWrite
				}
			case "attach", "detach":
				kind = policy.KindWrite
			case "replace":
				op, kind = "insert", policy.KindWrite
			}
		}
		text := shortened(s.shown(), 8192)
		args := map[string]any{"statement": text, "op": op, "has_where": s.HasWhere, "temporary": s.Temporary, "database": database, "host": host}
		if len(s.Tables) > 0 {
			args["tables"], args["table"] = s.Tables, s.Tables[0]
		}
		if len(s.Functions) > 0 {
			args["functions"] = s.Functions
		}
		*out = append(*out, engine.CommandSQL{Tool: "sql." + op, Kind: kind, Args: args, SQL: &engine.SQL{Op: op, Statement: text}})
	}
}

// shellWord is one word of a command. hole is set when part of it is only
// known at run time ($VAR, $(command), `command`).
type shellWord struct {
	text string
	hole bool
}

type simpleCommand struct {
	words []shellWord
	// input is what the command reads: the text of a here-document or
	// here-string, or the file after <.
	input     *shellWord
	inputFile *shellWord
	piped     bool // reads from the command before it
}

func readCommands(cmd, dir string, depth int, out *[]engine.CommandSQL) {
	cs := parseShell(cmd)
	for i := range cs {
		var before *simpleCommand
		if cs[i].piped && i > 0 {
			before = &cs[i-1]
		}
		readClient(cs[i], before, dir, depth, out)
	}
}

func base(w string) string {
	w = strings.ReplaceAll(w, "\\", "/")
	w = w[strings.LastIndexByte(w, '/')+1:]
	return strings.TrimSuffix(strings.ToLower(w), ".exe")
}

// readClient finds the database program in one simple command. It may stand
// behind others: sudo -u postgres psql, docker exec db mysql, kubectl exec
// pod -- psql, ssh host "psql ...", bash -c "psql ...".
func readClient(c simpleCommand, before *simpleCommand, dir string, depth int, out *[]engine.CommandSQL) {
	remote := false
	for i, w := range c.words {
		rest := c.words[i+1:]
		switch b := base(w.text); b {
		case "docker", "podman", "kubectl", "oc", "ssh", "nerdctl", "docker-compose", "vagrant", "heroku", "fly", "flyctl":
			remote = true
		case "psql", "pgcli":
			readPsql(rest, c, before, scriptDir(dir, remote), out)
			return
		case "cockroach":
			if len(rest) > 0 && rest[0].text == "sql" {
				readPsql(rest[1:], c, before, scriptDir(dir, remote), out)
			}
			return
		case "mysql", "mariadb", "mycli":
			readMySQL(rest, c, before, scriptDir(dir, remote), out)
			return
		case "mysqladmin", "mariadb-admin":
			for j, a := range rest {
				if t := strings.ToLower(a.text); (t == "drop" || t == "create") && j+1 < len(rest) {
					readStatements(t+" database `"+strings.ReplaceAll(rest[j+1].text, "`", "")+"`", asMySQL, rest[j+1].text, "", out)
				}
			}
			return
		case "sqlite3", "sqlite", "sqlite-utils", "duckdb":
			readSQLite(rest, c, before, scriptDir(dir, remote), out)
			return
		case "psql.sh":
		default:
			// A command inside one word: bash -c "psql ...", ssh host 'psql ...'.
			if depth < 4 && strings.ContainsAny(w.text, " \t\n") && mentionsClient(w.text) && (i > 0) && runsText(c.words[:i]) {
				readCommands(w.text, scriptDir(dir, remote), depth+1, out)
				return
			}
		}
	}
}

// scriptDir is where script files are, or "-" when the command runs on
// another computer and they cannot be read here.
func scriptDir(dir string, remote bool) string {
	if remote {
		return "-"
	}
	return dir
}

// runsText reports whether the words before one of the arguments are a
// program that runs that argument as a command.
func runsText(ws []shellWord) bool {
	for _, w := range ws {
		switch base(w.text) {
		case "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "ssh", "eval", "su", "cmd", "powershell", "pwsh", "watch", "xargs", "timeout",
			"parallel", "script", "docker", "podman", "kubectl", "oc", "nerdctl":
			return true
		}
	}
	return false
}

// connHost reads the host and database of a connection address.
func connParts(s string) (database, host string, ok bool) {
	if !strings.Contains(s, "://") {
		if strings.Contains(s, "=") && (strings.Contains(s, "host") || strings.Contains(s, "dbname")) {
			for _, f := range strings.Fields(s) {
				k, v, _ := strings.Cut(f, "=")
				switch k {
				case "host", "hostaddr":
					host = v
				case "dbname":
					database = v
				}
			}
			return database, host, true
		}
		return "", "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", true
	}
	return strings.TrimPrefix(u.Path, "/"), u.Hostname(), true
}

func readFile(name, dir string) (string, bool) {
	if dir == "-" || name == "" || name == "-" {
		return "", false
	}
	if !filepath.IsAbs(name) {
		if dir == "" {
			return "", false
		}
		name = filepath.Join(dir, name)
	}
	st, err := os.Stat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxScript {
		return "", false
	}
	b, err := os.ReadFile(name)
	return string(b), err == nil
}

// stdinText returns what a client reads from its standard input. some is
// false when nothing is given to it; known is false when it cannot be read.
func stdinText(c simpleCommand, before *simpleCommand, dir string) (text string, some, known bool) {
	switch {
	case c.input != nil:
		return c.input.text, true, !c.input.hole || strings.TrimSpace(strings.ReplaceAll(c.input.text, "$", "")) != ""
	case c.inputFile != nil:
		if c.inputFile.hole || c.inputFile.text == "/dev/null" {
			return "", c.inputFile.hole, false
		}
		t, ok := readFile(c.inputFile.text, dir)
		return t, true, ok
	case before != nil && len(before.words) > 0:
		switch base(before.words[0].text) {
		case "echo", "printf":
			var b strings.Builder
			hole := false
			for _, w := range before.words[1:] {
				if strings.HasPrefix(w.text, "-") && len(w.text) <= 3 {
					continue
				}
				hole = hole || w.hole && strings.HasPrefix(strings.TrimSpace(w.text), "$")
				b.WriteString(w.text)
				b.WriteByte(' ')
			}
			return strings.NewReplacer(`\n`, "\n", `\t`, "\t").Replace(b.String()), true, !hole
		case "cat", "type", "get-content", "gc":
			var b strings.Builder
			if before.input != nil {
				b.WriteString(before.input.text)
			}
			for _, w := range before.words[1:] {
				if strings.HasPrefix(w.text, "-") {
					continue
				}
				t, ok := readFile(w.text, dir)
				if !ok || w.hole {
					return "", true, false
				}
				b.WriteString(t + "\n")
			}
			return b.String(), true, b.Len() > 0
		}
		return "", true, false
	}
	return "", false, true
}

// flagValue reads the value of an option: -c TEXT, -cTEXT, --command TEXT,
// --command=TEXT. It returns how many further words it used.
func flagValue(ws []shellWord, i int, short byte, long string) (shellWord, int, bool) {
	w := ws[i]
	if long != "" && (w.text == "--"+long || strings.HasPrefix(w.text, "--"+long+"=")) {
		if _, v, ok := strings.Cut(w.text, "="); ok {
			return shellWord{v, w.hole}, 0, true
		}
		if i+1 < len(ws) {
			return ws[i+1], 1, true
		}
		return shellWord{}, 0, true
	}
	if short != 0 && len(w.text) >= 2 && w.text[0] == '-' && w.text[1] != '-' {
		// Short options can be written together: -Atc TEXT.
		if j := strings.IndexByte(w.text[1:], short); j >= 0 && lettersOnly(w.text[1:1+j]) {
			if v := w.text[1+j+1:]; v != "" {
				return shellWord{v, w.hole}, 0, true
			}
			if i+1 < len(ws) {
				return ws[i+1], 1, true
			}
			return shellWord{}, 0, true
		}
	}
	return shellWord{}, 0, false
}

func lettersOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; (c < 'a' || c > 'z') && s[i] != '0' && s[i] != '1' {
			return false
		}
	}
	return true
}

// onlyHole reports whether nothing of the statement can be read: it starts
// with a value that is only known at run time.
func onlyHole(w shellWord) bool {
	t := strings.TrimSpace(w.text)
	return w.hole && (t == "" || t[0] == '$' || t[0] == '`')
}

type script struct {
	text shellWord
	file bool
}

func readPsql(ws []shellWord, c simpleCommand, before *simpleCommand, dir string, out *[]engine.CommandSQL) {
	var scripts []script
	var database, host string
	pos := 0
	for i := 0; i < len(ws); i++ {
		if v, n, ok := longOrShort(ws, i, map[byte]string{'c': "command", 'e': "execute"}, "AabEHLlnqsStVwWxXzZ0"); ok {
			scripts = append(scripts, script{v, false})
			i += n
			continue
		}
		if v, n, ok := longOrShort(ws, i, map[byte]string{'f': "file"}, "AaEHlnqsStwWxXz01"); ok {
			scripts = append(scripts, script{v, true})
			i += n
			continue
		}
		if v, n, ok := longOrShort(ws, i, map[byte]string{'d': "dbname"}, "AaEHlnqsStwWxXz01"); ok {
			if db, h, conn := connParts(v.text); conn {
				database, host = db, firstOf(h, host)
			} else {
				database = v.text
			}
			i += n
			continue
		}
		if v, n, ok := longOrShort(ws, i, map[byte]string{'h': "host"}, "AaEHlnqsStwWxXz01"); ok {
			host = v.text
			i += n
			continue
		}
		t := ws[i].text
		if strings.HasPrefix(t, "-") {
			if len(t) == 2 && strings.ContainsRune("pUvFPRTLoj", rune(t[1])) || t == "--port" || t == "--username" || t == "--set" || t == "--variable" || t == "--output" || t == "--url" {
				i++
			}
			continue
		}
		if pos == 0 {
			if db, h, conn := connParts(t); conn {
				database, host = db, firstOf(h, host)
			} else {
				database = t
			}
		}
		pos++
	}
	if len(scripts) == 0 {
		if t, some, known := stdinText(c, before, dir); some && known {
			scripts = append(scripts, script{shellWord{text: t}, false})
		} else if some {
			*out = append(*out, unread(database, host, "statements from another program or file that Kestiro cannot read"))
		}
	}
	for _, s := range scripts {
		if s.file && !(s.text.text == "-") {
			t, ok := readFile(s.text.text, dir)
			if !ok || s.text.hole {
				*out = append(*out, unread(database, host, "statements from the file "+s.text.text+", which Kestiro cannot read"))
				continue
			}
			s.text = shellWord{text: t}
		} else if s.file {
			t, _, known := stdinText(c, before, dir)
			if !known {
				*out = append(*out, unread(database, host, "statements from another program that Kestiro cannot read"))
				continue
			}
			s.text = shellWord{text: t}
		}
		if onlyHole(s.text) {
			*out = append(*out, unread(database, host, "a statement put together when the command runs"))
			continue
		}
		q := psqlCommands(s.text.text, database, host, dir, out)
		readStatements(q, asPostgres, database, host, out)
	}
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// longOrShort is flagValue for one option that may follow the given options
// without a value in the same word.
func longOrShort(ws []shellWord, i int, names map[byte]string, plain string) (shellWord, int, bool) {
	for short, long := range names {
		if v, n, ok := flagValue(ws, i, 0, long); ok {
			return v, n, true
		}
		t := ws[i].text
		if len(t) < 2 || t[0] != '-' || t[1] == '-' {
			continue
		}
		j := 1
		for j < len(t) && t[j] != short && strings.IndexByte(plain, t[j]) >= 0 {
			j++
		}
		if j < len(t) && t[j] == short {
			if v := t[j+1:]; v != "" {
				return shellWord{v, ws[i].hole}, 0, true
			}
			if i+1 < len(ws) {
				return ws[i+1], 1, true
			}
			return shellWord{}, 0, true
		}
	}
	return shellWord{}, 0, false
}

// psqlCommands takes psql's own backslash commands out of a script. Those
// that run something else are judged; those that only show something are not.
func psqlCommands(q, database, host, dir string, out *[]engine.CommandSQL) string {
	if !strings.Contains(q, `\`) {
		return q
	}
	var b strings.Builder
	for _, line := range strings.SplitAfter(q, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, `\`) {
			// SELECT ... \gexec runs what the query returns.
			if strings.Contains(t, `\gexec`) || strings.Contains(t, `\g |`) {
				*out = append(*out, unread(database, host, "statements that a query returns"))
			}
			b.WriteString(line)
			continue
		}
		f := strings.Fields(t)
		switch f[0] {
		case `\copy`:
			b.WriteString("copy " + strings.TrimSpace(strings.TrimPrefix(t, `\copy`)) + ";\n")
		case `\!`, `\setenv`:
			*out = append(*out, unread(database, host, "a shell command inside psql"))
		case `\i`, `\ir`, `\include`, `\include_relative`:
			if len(f) > 1 {
				if text, ok := readFile(strings.Trim(f[1], `'"`), dir); ok {
					b.WriteString(text + "\n")
					continue
				}
			}
			*out = append(*out, unread(database, host, "statements from a file that Kestiro cannot read"))
		}
	}
	return b.String()
}

func readMySQL(ws []shellWord, c simpleCommand, before *simpleCommand, dir string, out *[]engine.CommandSQL) {
	const plain = "ABbCEfGHiLnNoqrsStvVwX0"
	var scripts []shellWord
	var database, host string
	for i := 0; i < len(ws); i++ {
		if v, n, ok := longOrShort(ws, i, map[byte]string{'e': "execute"}, plain); ok {
			scripts = append(scripts, v)
			i += n
			continue
		}
		if v, n, ok := longOrShort(ws, i, map[byte]string{'D': "database"}, plain); ok {
			database = v.text
			i += n
			continue
		}
		if v, n, ok := longOrShort(ws, i, map[byte]string{'h': "host"}, plain); ok {
			host = v.text
			i += n
			continue
		}
		t := ws[i].text
		if strings.HasPrefix(t, "-") {
			// -p never takes the next word; -u, -P and -S do.
			if len(t) == 2 && strings.ContainsRune("uPS", rune(t[1])) || t == "--user" || t == "--port" || t == "--socket" {
				i++
			}
			continue
		}
		if database == "" {
			database = t
		}
	}
	if len(scripts) == 0 {
		if t, some, known := stdinText(c, before, dir); some && known {
			scripts = append(scripts, shellWord{text: t})
		} else if some {
			*out = append(*out, unread(database, host, "statements from another program or file that Kestiro cannot read"))
		}
	}
	for _, s := range scripts {
		if onlyHole(s) {
			*out = append(*out, unread(database, host, "a statement put together when the command runs"))
			continue
		}
		q := s.text
		for _, line := range strings.Split(q, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			switch strings.ToLower(f[0]) {
			case "source", `\.`:
				if len(f) > 1 {
					if text, ok := readFile(strings.TrimSuffix(f[1], ";"), dir); ok {
						q = strings.Replace(q, line, text, 1)
						continue
					}
				}
				*out = append(*out, unread(database, host, "statements from a file that Kestiro cannot read"))
				q = strings.Replace(q, line, "", 1)
			case "system", `\!`:
				*out = append(*out, unread(database, host, "a shell command inside mysql"))
				q = strings.Replace(q, line, "", 1)
			}
		}
		readStatements(q, asMySQL, database, host, out)
	}
}

func readSQLite(ws []shellWord, c simpleCommand, before *simpleCommand, dir string, out *[]engine.CommandSQL) {
	var scripts []shellWord
	database := ""
	for i := 0; i < len(ws); i++ {
		t := ws[i].text
		if strings.HasPrefix(t, "-") {
			switch strings.TrimLeft(t, "-") {
			case "cmd", "c", "s":
				if i+1 < len(ws) {
					scripts = append(scripts, ws[i+1])
					i++
				}
			case "separator", "newline", "nullvalue", "init", "maxsize", "mmap", "vfs":
				i++
			}
			continue
		}
		if database == "" {
			database = firstOf(t, ":memory:")
			continue
		}
		scripts = append(scripts, ws[i])
	}
	if len(scripts) == 0 {
		if t, some, known := stdinText(c, before, dir); some && known {
			scripts = append(scripts, shellWord{text: t})
		} else if some {
			*out = append(*out, unread(database, "", "statements from another program or file that Kestiro cannot read"))
		}
	}
	for _, s := range scripts {
		if onlyHole(s) {
			*out = append(*out, unread(database, "", "a statement put together when the command runs"))
			continue
		}
		var b strings.Builder
		for _, line := range strings.SplitAfter(s.text, "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || !strings.HasPrefix(f[0], ".") {
				b.WriteString(line)
				continue
			}
			switch f[0] {
			case ".read":
				if len(f) > 1 {
					if text, ok := readFile(strings.Trim(f[1], `'"`), dir); ok {
						b.WriteString(text + "\n")
						continue
					}
				}
				*out = append(*out, unread(database, "", "statements from a file that Kestiro cannot read"))
			case ".shell", ".system", ".restore", ".import", ".clone", ".load":
				*out = append(*out, unread(database, "", "the command "+f[0]+" of sqlite3"))
			}
		}
		readStatements(b.String(), asSQLite, database, "", out)
	}
}

// parseShell splits a command line into simple commands. It understands the
// quoting of POSIX shells, which PowerShell and cmd.exe share closely enough
// for the arguments of database programs.
func parseShell(cmd string) []simpleCommand {
	var out []simpleCommand
	var cur simpleCommand
	var w strings.Builder
	inWord, hole := false, false
	var redir string // the operator the next word belongs to
	type hereDoc struct {
		end   string
		strip bool
		cmd   int
		quote bool
	}
	var docs []hereDoc
	quotedWord := false
	endWord := func() {
		if !inWord {
			return
		}
		sw := shellWord{w.String(), hole}
		q := quotedWord
		w.Reset()
		inWord, hole, quotedWord = false, false, false
		switch redir {
		case "":
			cur.words = append(cur.words, sw)
		case "<":
			cur.inputFile = &sw
		case "<<<":
			cur.input = &sw
		case "<<", "<<-":
			docs = append(docs, hereDoc{end: sw.text, strip: redir == "<<-", cmd: len(out), quote: q})
		}
		redir = ""
	}
	endCmd := func(pipe bool) {
		endWord()
		if len(cur.words) > 0 || cur.input != nil || cur.inputFile != nil {
			out = append(out, cur)
		} else if len(docs) > 0 {
			out = append(out, cur)
		}
		cur = simpleCommand{piped: pipe}
	}
	n := len(cmd)
	for i := 0; i < n; i++ {
		ch := cmd[i]
		switch {
		case ch == '\\' && i+1 < n:
			if cmd[i+1] == '\n' {
				i++
				continue
			}
			inWord = true
			// A backslash before a plain letter is a Windows path or a psql
			// command, not an escape anybody means.
			if c := cmd[i+1] | 0x20; c >= 'a' && c <= 'z' {
				w.WriteByte('\\')
				continue
			}
			w.WriteByte(cmd[i+1])
			i++
		case ch == '\'':
			inWord, quotedWord = true, true
			j := strings.IndexByte(cmd[i+1:], '\'')
			if j < 0 {
				j = n - i - 1
			}
			w.WriteString(cmd[i+1 : i+1+j])
			i += j + 1
		case ch == '"':
			inWord, quotedWord = true, true
			for i++; i < n && cmd[i] != '"'; i++ {
				if cmd[i] == '\\' && i+1 < n && strings.IndexByte("\"\\$`\n", cmd[i+1]) >= 0 {
					i++
				} else if cmd[i] == '`' || cmd[i] == '$' && i+1 < n && isHoleStart(cmd[i+1]) {
					hole = true
				}
				w.WriteByte(cmd[i])
			}
		case ch == '$' && i+1 < n && cmd[i+1] == '(' || ch == '`':
			// A command inside: keep its text, and remember it is not known.
			inWord, hole = true, true
			end := matchSub(cmd, i)
			w.WriteString(cmd[i:end])
			i = end - 1
		case ch == '$' && i+1 < n && isHoleStart(cmd[i+1]):
			inWord, hole = true, true
			w.WriteByte(ch)
		case ch == ' ' || ch == '\t' || ch == '\r':
			endWord()
		case ch == '#' && !inWord:
			for i < n && cmd[i] != '\n' {
				i++
			}
			i--
		case ch == '\n':
			endCmd(false)
			if len(docs) == 0 {
				continue
			}
			// The here-documents of the line that ended start here.
			rest := cmd[i+1:]
			for _, d := range docs {
				var body strings.Builder
				for len(rest) > 0 {
					line, more, _ := strings.Cut(rest, "\n")
					i += min(len(line)+1, len(rest))
					rest = more
					l := strings.TrimSuffix(line, "\r")
					if d.strip {
						l = strings.TrimLeft(l, "\t")
					}
					if strings.TrimSpace(l) == d.end {
						break
					}
					body.WriteString(l + "\n")
				}
				if d.cmd < len(out) {
					out[d.cmd].input = &shellWord{text: body.String(), hole: !d.quote && strings.Contains(body.String(), "$")}
				}
			}
			docs = nil
		case ch == '<':
			endWord()
			switch {
			case strings.HasPrefix(cmd[i:], "<<<"):
				redir, i = "<<<", i+2
			case strings.HasPrefix(cmd[i:], "<<-"):
				redir, i = "<<-", i+2
			case strings.HasPrefix(cmd[i:], "<<"):
				redir, i = "<<", i+1
			case strings.HasPrefix(cmd[i:], "<("):
				redir = "<"
				inWord, hole = true, true
				end := matchSub(cmd, i)
				i = end - 1
			default:
				redir = "<"
			}
		case ch == '>':
			// A digit before > names the stream and is not a word.
			if inWord && len(w.String()) == 1 && w.String()[0] >= '0' && w.String()[0] <= '9' {
				w.Reset()
				inWord = false
			}
			endWord()
			for i+1 < n && (cmd[i+1] == '>' || cmd[i+1] == '|' || cmd[i+1] == '&') {
				i++
			}
			redir = ">"
		case ch == '|':
			if i+1 < n && cmd[i+1] == '|' {
				i++
				endCmd(false)
			} else {
				if i+1 < n && cmd[i+1] == '&' {
					i++
				}
				endCmd(true)
			}
		case ch == ';' || ch == '&' || ch == '(' || ch == ')' || (ch == '{' || ch == '}') && !inWord:
			endCmd(false)
		default:
			inWord = true
			w.WriteByte(ch)
		}
	}
	endCmd(false)
	return out
}

func isHoleStart(c byte) bool {
	return c == '{' || c == '(' || c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '1' && c <= '9' || c == '@'
}

// matchSub returns the end of the $(...), <(...) or `...` that starts at i.
func matchSub(s string, i int) int {
	if s[i] == '`' {
		if j := strings.IndexByte(s[i+1:], '`'); j >= 0 {
			return i + 1 + j + 1
		}
		return len(s)
	}
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}
