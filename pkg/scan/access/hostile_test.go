// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"context"
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A repository may hold files that were made to stop a scan. Reading one ends
// soon and with little memory, whatever is in it.
func TestREQ_DET016_HostileFiles(t *testing.T) {
	texts := map[string]string{
		"open lambdas":  strings.Repeat("a { b(c[", 6000),
		"cut lambdas":   strings.Repeat("a { ( } ", 6000),
		"mixed closers": strings.Repeat("f({ x = [ }) ", 5000),
		"deep":          strings.Repeat("(", 40000) + strings.Repeat(")", 40000),
		"open strings":  strings.Repeat("\"${a(\"", 6000),
	}
	r := rand.New(rand.NewSource(4))
	words := strings.Split("( ) { } [ ] < > ' \" ` $ # @ ; : = , . -> => \n return class def fun fn if else for new in is ${ #{ <?php ?>", " ")
	for _, name := range []string{"words 1", "words 2", "words 3"} {
		var b strings.Builder
		for b.Len() < 60000 {
			b.WriteString(words[r.Intn(len(words))])
			b.WriteString([]string{"", " ", "a", "b "}[r.Intn(4)])
		}
		texts[name] = b.String()
	}
	for _, name := range []string{"letters 1", "letters 2"} {
		const from = "(){}[]<>'\"`$#@;:=,.\n abcdefif return class def func "
		b := make([]byte, 60000)
		for i := range b {
			b[i] = from[r.Intn(len(from))]
		}
		texts[name] = string(b)
	}
	for name, text := range texts {
		for _, ext := range []string{"js", "ts", "py", "php", "java", "cs", "kt", "go", "rb"} {
			src := text
			if ext == "php" {
				src = "<?php " + text
			}
			var was, now runtime.MemStats
			runtime.ReadMemStats(&was)
			start := time.Now()
			parseFile("a."+ext, src)
			took := time.Since(start)
			runtime.ReadMemStats(&now)
			if used := (now.TotalAlloc - was.TotalAlloc) >> 20; used > 500 || took > 20*time.Second {
				t.Errorf("%s as %s: %v and %d MB", name, ext, took.Round(time.Millisecond), used)
			}
		}
	}
}

// A file that is given up is named, and the rest of the project is checked.
func TestREQ_DET016_UnreadFilesAreNamed(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	const from = "(){}[]<>'\"`$#@;:=,.\n abcdefif return class def func "
	b := make([]byte, 60000)
	for i := range b {
		b[i] = from[r.Intn(len(from))]
	}
	res := Analyze(context.Background(), []Input{
		{Path: "odd.kt", Text: string(b)},
		{Path: "app.js", Text: "const app = require('express')()\napp.get('/a', (req, res) => res.json({}))\n"},
	}, Options{})
	if len(res.Unread) != 1 || res.Unread[0] != "odd.kt" {
		t.Errorf("unread files: %v", res.Unread)
	}
	if len(res.Routes) != 1 {
		t.Errorf("%d routes, want the one of app.js", len(res.Routes))
	}
}

// Many routes that all lead through the same web of functions: the scan ends,
// and still sees that the record is anybody's.
func TestREQ_DET016_WebOfCalls(t *testing.T) {
	var b strings.Builder
	b.WriteString("const app = require('express')()\nconst Order = require('mongoose').model('Order')\n")
	for i := range 300 {
		fmt.Fprintf(&b, "async function f%d(x) { return (await f%d(x)) || f%d(x) || Order.findById(x.id) }\n", i, (i+1)%300, (i+7)%300)
	}
	for i := range 300 {
		fmt.Fprintf(&b, "app.get('/r%d/:id', (req, res) => res.json(f%d(req.params)))\n", i, i)
	}
	start := time.Now()
	res := Analyze(context.Background(), []Input{{Path: "web.js", Text: b.String()}}, Options{})
	if len(res.Routes) != 300 || len(res.Routes[0].Reads) != 1 {
		t.Errorf("%d routes, the first is %+v", len(res.Routes), res.Routes[0])
	}
	if took := time.Since(start); took > 60*time.Second {
		t.Errorf("took %v", took.Round(time.Second))
	}
}
