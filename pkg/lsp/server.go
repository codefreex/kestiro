// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package lsp is a language server that talks only to the editor on this
// computer (stdio). It checks the text that is in the editor, saved or not,
// with the local scanner and publishes findings as diagnostics. It never
// contacts Kestiro Cloud, never goes online, and never writes or logs the
// text.
package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
)

// Server checks open files the way kestiro scan checks the project they
// belong to.
type Server struct {
	// Settings adds what a normal scan of the project folder root uses, such
	// as its scope. Root is empty for a file outside every project folder.
	Settings func(ctx context.Context, root string, o *scan.Options) error
	// Decide returns the findings that are still open: not those whose risk
	// was accepted or that were marked as not reproduced. text is the text
	// of the file that the findings are in.
	Decide func(ctx context.Context, root, text string, hits []scan.Hit) ([]scan.Hit, error)

	wait time.Duration // tests: how long after the last change a check starts
	slow time.Duration // tests: another value for tooSlow
}

const (
	// settle is how long after the last change a check starts.
	settle = 400 * time.Millisecond
	// othersSettle is how long after a save the other open files are checked
	// again: what was saved can matter to them.
	othersSettle = 2 * time.Second
	// fastEnough is a check of the whole project that needs no quick one
	// before it.
	fastEnough = time.Second
	// tooSlow is a check of the whole project that is not repeated while
	// somebody types, only when a file is opened or saved.
	tooSlow = 5 * time.Second
	// firstResults is how long shutdown waits for files that were just
	// opened, so that a program that pipes messages in gets its answer.
	firstResults = 5 * time.Second
	// maxMessage bounds one message. Lock files can be large.
	maxMessage = 256 << 20
)

// Serve runs a Server without project settings.
func Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	return (&Server{}).Serve(ctx, in, out)
}

// Serve reads Language Server Protocol messages from in and writes answers
// to out until the editor asks to exit or the stream ends.
func (srv *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	s := &session{srv: srv, out: out, docs: map[string]*document{}, told: map[string]bool{}, took: map[string]time.Duration{}, wake: make(chan struct{}, 1)}
	var done sync.WaitGroup
	done.Go(func() { s.work(ctx) })
	defer done.Wait()
	defer cancel()
	r := bufio.NewReader(in)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		msg, err := readMsg(r)
		if err == io.EOF {
			return nil
		}
		var bad *json.SyntaxError
		if errors.As(err, &bad) {
			err = s.write(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "the message is not valid JSON"}})
		} else if err == nil {
			err = s.handle(msg)
		}
		if err != nil {
			return err
		}
		if msg.Method == "exit" {
			return nil
		}
	}
}

type session struct {
	srv *Server

	writing sync.Mutex // one message at a time
	out     io.Writer

	wake chan struct{} // something changed in docs

	// mu guards the rest. Results are published while it is held, so none
	// can come after a newer text or after the file was closed.
	mu      sync.Mutex
	folders []string
	docs    map[string]*document
	closed  bool
	told    map[string]bool          // messages that were shown already
	took    map[string]time.Duration // the last check of a whole project
}

// document is one file that is open in the editor.
type document struct {
	uri, lang string
	text      string
	version   *int64
	changes   int                // results that were worked out for an earlier count are dropped
	due       time.Time          // when to check; zero when there is nothing to do
	whole     bool               // look at the whole project whatever it takes
	stop      context.CancelFunc // of the check that runs now
	wide      bool               // that check was asked to look at the whole project
	shown     bool               // results were published
	problem   string             // why the last check failed
	asked     bool               // the person was told about packages without data
	far       []farHit
	rest      *job     // the look at the whole project that is still to come
	packages  []farHit // what was found in the packages of a package file
	others    bool     // the results on screen hold findings of other checks
}

type rpcMsg struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type folder struct {
	URI string `json:"uri"`
}

func (s *session) handle(msg rpcMsg) error {
	switch msg.Method {
	case "initialize":
		var p struct {
			RootURI  string   `json:"rootUri"`
			RootPath string   `json:"rootPath"`
			Folders  []folder `json:"workspaceFolders"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		if len(p.Folders) == 0 {
			p.Folders = []folder{{URI: p.RootURI}}
		}
		s.mu.Lock()
		s.setFolders(p.Folders, nil)
		if len(s.folders) == 0 && p.RootPath != "" {
			s.folders = []string{p.RootPath}
		}
		s.mu.Unlock()
		return s.reply(msg.ID, map[string]any{
			"capabilities": map[string]any{
				"textDocumentSync": map[string]any{"openClose": true, "change": 1 /* the full text */, "save": map[string]any{"includeText": false}},
				"workspace":        map[string]any{"workspaceFolders": map[string]any{"supported": true, "changeNotifications": true}},
			},
			"serverInfo": map[string]any{"name": "kestiro", "version": core.Version},
		})
	case "shutdown":
		s.finish()
		return s.reply(msg.ID, nil)
	case "workspace/didChangeWorkspaceFolders":
		var p struct {
			Event struct {
				Added   []folder `json:"added"`
				Removed []folder `json:"removed"`
			} `json:"event"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.setFolders(p.Event.Added, p.Event.Removed)
		for _, d := range s.docs {
			s.plan(d, s.settle(), true)
		}
	case "textDocument/didOpen":
		var p struct {
			Doc struct {
				URI     string `json:"uri"`
				Lang    string `json:"languageId"`
				Version *int64 `json:"version"`
				Text    string `json:"text"`
			} `json:"textDocument"`
		}
		if json.Unmarshal(msg.Params, &p) != nil || !isFile(p.Doc.URI) {
			return nil
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if old := s.docs[p.Doc.URI]; old != nil && old.stop != nil {
			old.stop()
		}
		d := &document{uri: p.Doc.URI, lang: p.Doc.Lang, text: p.Doc.Text, version: p.Doc.Version}
		s.docs[d.uri] = d
		s.plan(d, 0, true)
	case "textDocument/didChange":
		var p struct {
			Doc struct {
				URI     string `json:"uri"`
				Version *int64 `json:"version"`
			} `json:"textDocument"`
			Changes []struct {
				Text string `json:"text"`
			} `json:"contentChanges"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		s.mu.Lock()
		defer s.mu.Unlock()
		if d := s.docs[p.Doc.URI]; d != nil && len(p.Changes) > 0 {
			d.text, d.version = p.Changes[len(p.Changes)-1].Text, p.Doc.Version
			s.plan(d, s.settle(), false)
		}
	case "textDocument/didSave":
		s.mu.Lock()
		defer s.mu.Unlock()
		saved := s.docs[docURI(msg.Params)]
		if saved == nil {
			return nil
		}
		for _, d := range s.docs {
			_, rel := s.locate(d.uri, d.lang)
			follows := len(d.far) > 0 || scan.ReadsProject(rel)
			if d == saved {
				s.plan(d, 0, true)
			} else if later := time.Now().Add(othersSettle); d.due.IsZero() || d.due.After(later) {
				s.plan(d, othersSettle, follows)
			} else {
				d.whole = d.whole || follows
			}
		}
	case "textDocument/didClose":
		uri := docURI(msg.Params)
		s.mu.Lock()
		defer s.mu.Unlock()
		d := s.docs[uri]
		if d == nil {
			return nil
		}
		if d.stop != nil {
			d.stop()
		}
		delete(s.docs, uri)
		return s.notify("textDocument/publishDiagnostics", map[string]any{"uri": uri, "diagnostics": []any{}})
	default:
		if msg.ID != nil && msg.Method != "" {
			return s.reply(msg.ID, nil)
		}
	}
	return nil
}

func docURI(params json.RawMessage) string {
	var p struct {
		Doc folder `json:"textDocument"`
	}
	_ = json.Unmarshal(params, &p)
	return p.Doc.URI
}

func (s *session) settle() time.Duration {
	if s.srv.wait > 0 {
		return s.srv.wait
	}
	return settle
}

func (s *session) tooSlow() time.Duration {
	if s.srv.slow > 0 {
		return s.srv.slow
	}
	return tooSlow
}

// plan sets when a document is checked, and stops the check of its older
// text. The caller holds mu.
func (s *session) plan(d *document, in time.Duration, whole bool) {
	if d.stop != nil {
		d.stop()
		whole = whole || d.wide
	}
	if d.rest != nil {
		whole = whole || d.rest.whole
		d.rest = nil
	}
	d.changes++
	d.whole = d.whole || whole
	d.due = time.Now().Add(in)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// finish ends all work. Files that were just opened still get their first
// results, for a few seconds at most.
func (s *session) finish() {
	for end := time.Now().Add(firstResults); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		waiting := false
		for _, d := range s.docs {
			waiting = waiting || !d.shown && d.problem == ""
		}
		s.mu.Unlock()
		if !waiting {
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, d := range s.docs {
		if d.stop != nil {
			d.stop()
		}
	}
	s.docs = map[string]*document{}
}

func (s *session) reply(id json.RawMessage, result any) error {
	return s.write(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *session) notify(method string, params any) error {
	return s.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

func (s *session) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.writing.Lock()
	defer s.writing.Unlock()
	_, err = fmt.Fprintf(s.out, "Content-Length: %d\r\n\r\n%s", len(b), b)
	return err
}

func readMsg(r *bufio.Reader) (rpcMsg, error) {
	n := 0
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return rpcMsg{}, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(k, "Content-Length") {
			n, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	if n <= 0 || n > maxMessage {
		return rpcMsg{}, fmt.Errorf("bad language-server message length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return rpcMsg{}, err
	}
	var msg rpcMsg
	err := json.Unmarshal(buf, &msg)
	return msg, err
}
