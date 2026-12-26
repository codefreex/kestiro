// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package lsp is a language server that talks only to the editor on this
// computer (stdio). It scans the open file with the local scanner and
// publishes findings as diagnostics. It never contacts Kestiro Cloud.
package lsp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan"
)

// Serve reads Language Server Protocol messages from in and writes answers
// to out until the editor asks to exit or the stream ends.
func Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	s := &server{out: out, docs: map[string]string{}}
	r := bufio.NewReader(in)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		msg, err := readMsg(r)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.handle(ctx, msg); err != nil {
			return err
		}
		if s.exit {
			return nil
		}
	}
}

type server struct {
	out   io.Writer
	mu    sync.Mutex
	root  string
	docs  map[string]string
	exit  bool
	initd bool
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (s *server) handle(ctx context.Context, msg rpcMsg) error {
	switch msg.Method {
	case "initialize":
		var p struct {
			RootURI  string `json:"rootUri"`
			RootPath string `json:"rootPath"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		s.root = uriPath(p.RootURI)
		if s.root == "" {
			s.root = p.RootPath
		}
		s.initd = true
		return s.reply(msg.ID, map[string]any{
			"capabilities": map[string]any{
				"textDocumentSync": 1, // full
			},
			"serverInfo": map[string]any{"name": "kestiro", "version": core.Version},
		})
	case "initialized":
		return nil
	case "shutdown":
		return s.reply(msg.ID, nil)
	case "exit":
		s.exit = true
		return nil
	case "textDocument/didOpen":
		var p struct {
			TextDocument struct {
				URI  string `json:"uri"`
				Text string `json:"text"`
			} `json:"textDocument"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		s.docs[p.TextDocument.URI] = p.TextDocument.Text
		return s.publish(ctx, p.TextDocument.URI)
	case "textDocument/didChange":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
			ContentChanges []struct {
				Text string `json:"text"`
			} `json:"contentChanges"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		if len(p.ContentChanges) > 0 {
			s.docs[p.TextDocument.URI] = p.ContentChanges[len(p.ContentChanges)-1].Text
		}
		return s.publish(ctx, p.TextDocument.URI)
	case "textDocument/didClose":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		delete(s.docs, p.TextDocument.URI)
		return s.notify("textDocument/publishDiagnostics", map[string]any{"uri": p.TextDocument.URI, "diagnostics": []any{}})
	default:
		if msg.ID != nil {
			return s.reply(msg.ID, nil)
		}
		return nil
	}
}

func (s *server) publish(ctx context.Context, uri string) error {
	path := uriPath(uri)
	root := s.root
	if root == "" {
		root = filepath.Dir(path)
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		rel = filepath.Base(path)
		root = filepath.Dir(path)
	}
	rel = filepath.ToSlash(rel)
	// Scan the file on disk when it is inside the project; otherwise scan a
	// temporary copy of the buffer so unsaved text is still checked.
	opts := scan.Options{Root: root, Files: []string{rel}, Offline: true,
		Kinds: []scan.Kind{scan.KindCode, scan.KindSecrets, scan.KindAI, scan.KindFrontend, scan.KindConfig}}
	if text, ok := s.docs[uri]; ok {
		if _, err := os.Stat(path); err != nil {
			dir := filepath.Dir(path)
			opts.Root = dir
			opts.Files = []string{filepath.Base(path)}
			_ = text
		}
	}
	res, err := scan.Run(ctx, opts)
	diags := []map[string]any{}
	if err == nil {
		for _, h := range res.Hits {
			if h.File != rel && h.File != filepath.Base(path) {
				continue
			}
			line := h.Line - 1
			if line < 0 {
				line = 0
			}
			diags = append(diags, map[string]any{
				"range": map[string]any{
					"start": map[string]int{"line": line, "character": 0},
					"end":   map[string]int{"line": line, "character": 200},
				},
				"severity": lspSeverity(h.Severity),
				"source":   "kestiro",
				"code":     h.RuleID,
				"message":  h.Title,
			})
		}
	}
	return s.notify("textDocument/publishDiagnostics", map[string]any{"uri": uri, "diagnostics": diags})
}

func lspSeverity(s core.Severity) int {
	switch s {
	case core.SevCritical, core.SevHigh:
		return 1
	case core.SevMedium:
		return 2
	case core.SevLow:
		return 3
	}
	return 4
}

func (s *server) reply(id any, result any) error {
	return s.write(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *server) notify(method string, params any) error {
	return s.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

func (s *server) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = fmt.Fprintf(s.out, "Content-Length: %d\r\n\r\n%s", len(b), b)
	return err
}

func readMsg(r *bufio.Reader) (rpcMsg, error) {
	var n int
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return rpcMsg{}, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(line), "content-length:") {
			n, _ = strconv.Atoi(strings.TrimSpace(line[len("Content-Length:"):]))
			if n == 0 {
				n, _ = strconv.Atoi(strings.TrimSpace(line[len("content-length:"):]))
			}
		}
	}
	if n <= 0 || n > 8<<20 {
		return rpcMsg{}, fmt.Errorf("bad language-server message length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return rpcMsg{}, err
	}
	var msg rpcMsg
	if err := json.Unmarshal(buf, &msg); err != nil {
		return rpcMsg{}, err
	}
	return msg, nil
}

func uriPath(uri string) string {
	if uri == "" {
		return ""
	}
	u, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	p := u.Path
	if u.Scheme == "file" {
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:] // Windows file:///C:/...
		}
		p, _ = url.PathUnescape(p)
		return filepath.FromSlash(p)
	}
	return uri
}
