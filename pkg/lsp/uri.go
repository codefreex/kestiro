// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package lsp

import (
	"net/url"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// isFile reports whether a document is a file or is going to be one. Editors
// also open old versions, output and settings under other names.
func isFile(uri string) bool {
	return strings.HasPrefix(uri, "file:") || strings.HasPrefix(uri, "untitled:")
}

// setFolders changes the project folders. The caller holds mu.
func (s *session) setFolders(add, remove []folder) {
	for _, f := range remove {
		p := filePath(f.URI, runtime.GOOS == "windows")
		s.folders = slices.DeleteFunc(s.folders, func(x string) bool { return x == p })
	}
	for _, f := range add {
		if p := filePath(f.URI, runtime.GOOS == "windows"); p != "" && !slices.Contains(s.folders, p) {
			s.folders = append(s.folders, p)
		}
	}
}

// locate finds the innermost project folder that holds a document and its
// path there. A document outside of all of them has no folder and is checked
// by itself. The caller holds mu.
func (s *session) locate(uri, lang string) (root, rel string) {
	name := uri
	if strings.HasPrefix(uri, "file:") {
		name = filePath(uri, runtime.GOOS == "windows")
	} else if rest, ok := strings.CutPrefix(uri, "untitled:"); ok {
		// Unsaved, but with a place where it will be saved.
		if strings.HasPrefix(rest, "/") {
			name = filePath("file://"+rest, runtime.GOOS == "windows")
		} else {
			name = unescape(rest)
		}
	}
	for _, f := range s.folders {
		if r, err := filepath.Rel(f, name); err == nil && filepath.IsAbs(name) && r != "." && filepath.IsLocal(r) && (root == "" || len(f) > len(root)) {
			root, rel = f, filepath.ToSlash(r)
		}
	}
	if root != "" {
		return root, rel
	}
	name = filepath.Base(filepath.FromSlash(name))
	if strings.HasPrefix(uri, "untitled:") && filepath.Ext(name) == "" {
		if name = fileNames[lang]; name == "" {
			name = "untitled.txt"
		}
	}
	return "", name
}

// fileNames gives an unsaved document without a name the one by which the
// scanner knows its language, by the identifiers of the protocol and of VS
// Code.
var fileNames = map[string]string{
	"javascript": "untitled.js", "javascriptreact": "untitled.jsx", "typescript": "untitled.ts", "typescriptreact": "untitled.tsx",
	"vue": "untitled.vue", "svelte": "untitled.svelte", "python": "untitled.py", "go": "untitled.go", "php": "untitled.php",
	"java": "untitled.java", "jsp": "untitled.jsp", "ruby": "untitled.rb", "erb": "untitled.erb", "csharp": "untitled.cs",
	"aspnetcorerazor": "untitled.cshtml", "razor": "untitled.cshtml", "kotlin": "untitled.kt", "rust": "untitled.rs", "c": "untitled.c",
	"cpp": "untitled.cpp", "liquid": "untitled.liquid", "html": "untitled.html", "yaml": "untitled.yaml", "json": "untitled.json",
	"jsonc": "untitled.json", "terraform": "untitled.tf", "bicep": "untitled.bicep", "shellscript": "untitled.sh", "sql": "untitled.sql",
	"dockerfile": "Dockerfile", "dockercompose": "docker-compose.yml", "helm": "untitled.yaml", "dotenv": ".env", "nginx": "nginx.conf",
	"pip-requirements": "requirements.txt", "go.mod": "go.mod",
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// filePath turns a file URI into a path on this computer. A Windows editor
// can start Kestiro inside WSL and the other way round, so a path of the
// other side is translated.
func filePath(uri string, windows bool) string {
	rest, ok := strings.CutPrefix(uri, "file:")
	if !ok {
		return ""
	}
	host := ""
	if after, ok := strings.CutPrefix(rest, "//"); ok {
		i := strings.IndexByte(after, '/')
		if i < 0 {
			i = len(after)
		}
		host, rest = unescape(after[:i]), after[i:]
	}
	p := unescape(rest)
	if isDrive(host) { // file://C:/x
		host, p = "", "/"+host+p
	}
	host = strings.ToLower(host)
	wsl := host == "wsl.localhost" || host == "wsl$"
	switch {
	case p == "":
		return ""
	case windows:
		if host != "" && host != "localhost" {
			p = "//" + host + p
		} else if len(p) > 2 && isDrive(p[1:3]) {
			if p = p[1:]; len(p) == 2 {
				p += "/"
			}
		} else if d, ok := strings.CutPrefix(p, "/mnt/"); ok && len(d) > 1 && d[1] == '/' {
			p = d[:1] + ":" + d[1:]
		}
		return filepath.Clean(strings.ReplaceAll(p, "/", `\`))
	case wsl: // /Ubuntu/home/me
		_, in, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		p = "/" + in
	case len(p) > 2 && isDrive(p[1:3]) && (len(p) == 3 || p[3] == '/'):
		p = "/mnt/" + strings.ToLower(p[1:2]) + p[3:]
	}
	return path.Clean(p)
}

func isDrive(s string) bool {
	return len(s) == 2 && s[1] == ':' && (s[0]|0x20) >= 'a' && (s[0]|0x20) <= 'z'
}
