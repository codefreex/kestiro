// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestREQ_DET016_BearerPrefixIsNotASecret: looking for the word "Bearer" in a
// header says nothing about the caller. When it was taken for a shared secret,
// every route behind the most common sign-in check counted as reserved for
// administrators, and nothing was reported for the whole application.
func TestREQ_DET016_BearerPrefixIsNotASecret(t *testing.T) {
	n := 0
	for _, l := range loadCorpus(t) {
		if !strings.HasPrefix(l.name, "check-bearer-") {
			continue
		}
		n++
		res := Analyze(context.Background(), l.flawed, Options{})
		if len(res.Routes) != 2 {
			t.Fatalf("%s: %d routes, want 2", l.name, len(res.Routes))
		}
		for _, r := range res.Routes {
			if !r.SignIn || r.Role {
				t.Errorf("%s: %s: sign-in %v, role %v, want a sign-in and no role", l.name, r.Name(), r.SignIn, r.Role)
			}
		}
	}
	if n != 4 {
		t.Fatalf("%d applications, want 4", n)
	}
	// A key that only the caller and the server know is still one.
	res := Analyze(context.Background(), []Input{{Path: "app.js", Text: `
const app = require('express')()
const { Order } = require('./models')
app.delete('/orders/:id', (req, res, next) => req.headers['x-api-key'] === process.env.API_KEY ? next() : res.sendStatus(401), async (req, res) => {
  await Order.destroy({ where: { id: req.params.id } })
  res.sendStatus(204)
})
`}}, Options{})
	if len(res.Findings) > 0 {
		t.Errorf("a route behind a secret key was reported: %v", rulesOf(res))
	}
	// So is one written after the word.
	for _, check := range []string{
		"if authorization != f\"Bearer {os.environ['EDITOR_KEY']}\":",
		"if authorization != \"Bearer \" + os.environ[\"EDITOR_KEY\"]:",
		"if not hmac.compare_digest(authorization, f\"Bearer {KEY}\"):",
	} {
		res := Analyze(context.Background(), []Input{{Path: "app.py", Text: `
import hmac
import os
from fastapi import Depends, FastAPI, Header, HTTPException
app = FastAPI()
KEY = os.environ["EDITOR_KEY"]

def require_editor(authorization: str = Header()):
    ` + check + `
        raise HTTPException(403)
    return "editor"

@app.delete("/orders/{oid}")
def remove(oid: int, editor=Depends(require_editor)):
    db.execute("DELETE FROM orders WHERE id = ?", (oid,))
`}}, Options{})
		if len(res.Routes) != 1 || !res.Routes[0].SignIn {
			t.Errorf("%s is not seen as a check of the caller", check)
		}
	}
}

// TestREQ_DET016_GoReadsRequestBodies goes through the ways a Go handler reads
// what was sent. The last route reads nothing: a struct filled by one handler
// must not look filled in another.
func TestREQ_DET016_GoReadsRequestBodies(t *testing.T) {
	b, err := os.ReadFile("testdata/gobody.go.txt")
	if err != nil {
		t.Fatal(err)
	}
	p := newProject([]Input{{Path: "main.go", Text: string(b)}})
	p.ctx = context.Background()
	p.find(nil)
	seen := 0
	for _, r := range p.routes {
		for _, o := range r.work() {
			if o.kind != opCreate {
				continue
			}
			seen++
			for _, c := range o.sets {
				if got, want := c.v.request() != nil, r.path != "/nothing"; got != want {
					t.Errorf("%s: %s comes from the request: %v, want %v", r.path, c.field, got, want)
				}
			}
			if len(o.sets) != 2 {
				t.Errorf("%s: %d fields stored, want 2", r.path, len(o.sets))
			}
		}
	}
	if seen != 8 {
		t.Errorf("%d routes store something, want 8", seen)
	}
}

// TestREQ_DET016_ValuesBuiltFromEachOther: a value that is wrapped again in
// every branch doubles the ways down to where it came from. Reading a field of
// it used to follow all of them and ran out of memory on a real project.
func TestREQ_DET016_ValuesBuiltFromEachOther(t *testing.T) {
	var b strings.Builder
	b.WriteString("const app = require('express')()\nconst { wrap, flags } = require('other')\n")
	b.WriteString("app.get('/x', (req, res) => {\n  let v = req.app\n  let w = 1\n")
	for i := range 80 {
		fmt.Fprintf(&b, "  if (flags.a%d) v = wrap(v, flags)\n  if (flags.b%d) w = flags.c ? w : wrap(w, v)\n", i, i)
	}
	b.WriteString("  if (w && v) res.json(v.first.second.third)\n})\n")
	done := make(chan *Result, 1)
	go func() {
		done <- Analyze(context.Background(), []Input{{Path: "app.js", Text: b.String()}}, Options{})
	}()
	select {
	case res := <-done:
		if len(res.Routes) != 1 || res.Failed > 0 {
			t.Errorf("%d routes, %d failed", len(res.Routes), res.Failed)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still running after 20 seconds")
	}
}

// TestREQ_DET016_KeyChecks: a header held against a key of the server says who
// is calling, however the key is kept. A header that is only there, or that
// starts with a word everybody knows, does not.
// Spaces that only look like one, and TypeScript casts, do not hide a function
// from the reader.
func TestREQ_DET016_OddSpacesAndCasts(t *testing.T) {
	for _, sp := range []string{" ", "\u00a0", "\u202f"} {
		for _, verify := range []string{"jws.verify(token, key)", "(jws.verify as (token: string, key: string) => boolean)(token, key)", "<any>jws.verify(token, key)"} {
			res := Analyze(context.Background(), []Input{
				{Path: "src/tokens.ts", Text: "import jws from 'jws'\nconst key = process.env.PUBLIC_KEY\nfunction verify(token: string) { return " + verify + " }\nfunction decode(token: string) { return jws.decode(token)?.payload }\nmodule.exports = {" + sp + "verify, decode };\n"},
				{Path: "src/app.ts", Text: `
const express = require('express')
const { Order } = require('./models')
const { verify, decode } = require('./tokens')
const app = express()
app.delete('/orders/:id', async (req, res) => {
  const token = req.headers.authorization.split(' ')[1]
  if (!verify(token)) return res.sendStatus(401)
  const { sub } = decode(token)
  await Order.destroy({ where: { id: req.params.id, userId: sub } })
  res.sendStatus(204)
})
`}}, Options{})
			if len(res.Routes) != 1 || !res.Routes[0].SignIn || len(res.Findings) > 0 {
				t.Errorf("%q %s: routes %+v, findings %v", sp, verify, res.Routes, rulesOf(res))
			}
		}
	}
}

func TestREQ_DET016_KeyChecks(t *testing.T) {
	const js = `
const express = require('express')
const config = require('./config')
const { Order } = require('./models')
const app = express()
const guard = (req, res, next) => { %s; next() }
app.delete('/orders/:id', guard, async (req, res) => { await Order.destroy({ where: { id: req.params.id } }); res.sendStatus(204) })
`
	const py = `
import os, secrets
from fastapi import Depends, FastAPI, Header, HTTPException, Security
from fastapi.security import APIKeyHeader, HTTPBearer
from .config import settings
app = FastAPI()
scheme = APIKeyHeader(name="X-API-Key")
bearer = HTTPBearer()

%s

@app.delete("/orders/{oid}")
def remove(oid: int, who=Depends(guard)):
    db.execute("DELETE FROM orders WHERE id = ?", (oid,))
`
	const goSrc = `
package main

import (
	"net/http"
	"os"
	"strings"
)

type server struct{ key string }

func (s *server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if %s {
			http.Error(w, "no", 401)
			return
		}
		next(w, r)
	}
}

func (s *server) drop(w http.ResponseWriter, r *http.Request) { db.Exec("DELETE FROM orders WHERE id = $1", r.PathValue("id")) }

func main() {
	s := &server{key: os.Getenv("KEY")}
	http.HandleFunc("DELETE /orders/{id}", s.guard(s.drop))
}
`
	for _, c := range []struct {
		path, frame, check string
		known              bool
	}{
		{"app.js", js, "if (req.get('X-Api-Key') !== config.apiKey) return res.sendStatus(401)", true},
		{"app.js", js, "if (req.headers.authorization !== `Bearer ${process.env.API_KEY}`) return res.sendStatus(401)", true},
		{"app.js", js, "const t = (req.headers.authorization || '').split(' ')[1]; if (!t || t !== config.token) return res.sendStatus(401)", true},
		{"app.js", js, "const [s, t] = (req.headers.authorization || '').split(' '); if (s !== 'Bearer' || !t) return res.sendStatus(401)", false},
		{"app.js", js, "if (!req.get('X-Api-Key')) return res.sendStatus(401)", false},
		{"app.js", js, "const p = (req.headers.authorization || '').split(' '); if (!/^Bearer$/i.test(p[0]) || !p[1]) return res.sendStatus(401)", false},
		{"app.js", js, "if (!/^Bearer\\s+/i.test(req.headers.authorization || '')) return res.sendStatus(401)", false},
		{"app.py", py, "def guard(x_api_key: str = Header(None)):\n    if not x_api_key or x_api_key != settings.api_key:\n        raise HTTPException(401)", true},
		{"app.py", py, "def guard(key: str = Security(scheme)):\n    if key != os.getenv(\"KEY\"):\n        raise HTTPException(401)", true},
		{"app.py", py, "def guard(c=Depends(bearer)):\n    if not secrets.compare_digest(c.credentials, os.getenv(\"KEY\")):\n        raise HTTPException(401)", true},
		{"app.py", py, "def guard(c=Depends(bearer)):\n    if c.credentials != settings.api_key:\n        raise HTTPException(401)", true},
		{"app.py", py, "def guard(x_api_key: str = Header(None)):\n    if x_api_key is None:\n        raise HTTPException(401)", false},
		{"app.py", py, "def guard(authorization: str = Header(None)):\n    scheme, _, token = authorization.partition(\" \")\n    if scheme.lower() != \"bearer\":\n        raise HTTPException(401)", false},
		{"main.go", goSrc, `r.Header.Get("Authorization") != "Bearer "+s.key`, true},
		{"main.go", goSrc, `!strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")`, false},
		{"api.php", "%s\n$pdo = new PDO('mysql:host=localhost;dbname=shop', 'app', getenv('DB'));\n$pdo->prepare('DELETE FROM orders WHERE id = ?')->execute([$_POST['id']]);\n",
			"<?php\nif (($_SERVER['HTTP_AUTHORIZATION'] ?? '') !== 'Bearer ' . getenv('API_KEY')) {\n    http_response_code(401);\n    exit;\n}", true},
	} {
		res := Analyze(context.Background(), []Input{{Path: c.path, Text: strings.Replace(c.frame, "%s", c.check, 1)}}, Options{})
		if len(res.Routes) != 1 {
			t.Errorf("%s: %d routes, want 1", c.check, len(res.Routes))
		} else if res.Routes[0].SignIn != c.known {
			t.Errorf("%s: the caller is known: %v, want %v", c.check, res.Routes[0].SignIn, c.known)
		}
	}
}
