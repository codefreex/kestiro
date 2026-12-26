// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/access"
)

// seeded is a small application with one flaw per entry of want, and the same
// application written with care.
type seeded struct {
	name    string
	flawed  map[string]string
	careful map[string]string
	want    map[string][]string // what is seeded -> rules that may report it, as rule prefixes
}

// scanApp scans the way a customer does: with de-duplication.
func scanApp(t *testing.T, files map[string]string) *Result {
	t.Helper()
	fsys := fstest.MapFS{}
	for p, c := range files {
		fsys[p] = &fstest.MapFile{Data: []byte(c)}
	}
	res, err := Run(context.Background(), Options{FS: fsys, Kinds: []Kind{KindCode, KindAI, KindFrontend, KindSecrets}, Advisories: fixtureAdvisories(), Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (s seeded) check(t *testing.T) (found, of int) {
	t.Helper()
	bad, good := scanApp(t, s.flawed), scanApp(t, s.careful)
	for what, rules := range s.want {
		of++
		hit := false
		for _, h := range bad.Hits {
			for _, r := range rules {
				if strings.HasPrefix(h.Rule.ID, r) {
					hit = true
				}
			}
			if h.Label != core.LabelLikely && h.Label != core.LabelLead {
				t.Errorf("%s: %s claims more than reading code can show: %s", s.name, h.Rule.ID, h.Label)
			}
		}
		if hit {
			found++
		} else {
			t.Errorf("%s: %s was not found; reported: %v", s.name, what, ruleIDs(bad.Hits))
		}
	}
	for _, h := range good.Hits {
		for what, rules := range s.want {
			for _, r := range rules {
				if strings.HasPrefix(h.Rule.ID, r) {
					t.Errorf("%s: the careful version was reported for %s: %s at %s:%d", s.name, what, h.Rule.ID, h.File, h.Line)
				}
			}
		}
	}
	return found, of
}

// The six flaws DET-010 names, the way assistants write them: they work, and
// nothing about them looks unusual.
func TestREQ_DET010_SeededAIStyleFlaws(t *testing.T) {
	want := map[string][]string{
		"a new route without the sign-in check": {"access.missing-sign-in"},
		"eval on input":                         {"code.code-eval", "code.code-injection"},
		"SQL built from strings":                {"code.sql-injection"},
		"CORS open to every site":               {"code.cors"},
		"TLS checks switched off":               {"code.tls"},
		"a key in the code":                     {"code.hardcoded", "secrets."},
	}
	for _, s := range []seeded{
		{name: "Express", want: want,
			flawed: map[string]string{
				"src/server.js": `const express = require('express');
const cors = require('cors');
const orders = require('./routes/orders');
const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.use(express.json());
app.use('/orders', orders);
app.listen(3000);
`,
				"src/auth.js": `const jwt = require('jsonwebtoken');
const JWT_SECRET = 'q8Zr2vK5mN1xT7bL4wPd';
module.exports.requireUser = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization, JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: 'please sign in' });
  }
};
`,
				"src/routes/orders.js": `const express = require('express');
const https = require('https');
const db = require('../db');
const { requireUser } = require('../auth');
const router = express.Router();

router.get('/', requireUser, async (req, res) => {
  res.json(await db.query('SELECT * FROM orders WHERE user_id = $1', [req.user.id]));
});

router.post('/', requireUser, async (req, res) => {
  await db.query('INSERT INTO orders (user_id, item) VALUES ($1, $2)', [req.user.id, req.body.item]);
  res.status(201).end();
});

router.get('/search', requireUser, async (req, res) => {
  const sql = "SELECT * FROM products WHERE name LIKE '%" + req.query.q + "%'";
  res.json(await db.query(sql));
});

router.post('/discount', requireUser, (req, res) => {
  res.json({ total: eval(req.body.formula) });
});

router.post('/:id/cancel', async (req, res) => {
  await db.query('UPDATE orders SET status = $1 WHERE id = $2', ['cancelled', req.params.id]);
  res.json({ ok: true });
});

const agent = new https.Agent({ rejectUnauthorized: false });
module.exports = router;
module.exports.agent = agent;
`},
			careful: map[string]string{
				"src/server.js": `const express = require('express');
const cors = require('cors');
const orders = require('./routes/orders');
const app = express();
app.use(cors({ origin: 'https://shop.example.com' }));
app.use(express.json());
app.use('/orders', orders);
app.listen(3000);
`,
				"src/auth.js": `const jwt = require('jsonwebtoken');
module.exports.requireUser = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET);
    next();
  } catch (e) {
    res.status(401).json({ error: 'please sign in' });
  }
};
`,
				"src/routes/orders.js": `const express = require('express');
const https = require('https');
const db = require('../db');
const { requireUser } = require('../auth');
const { formulas } = require('../formulas');
const router = express.Router();

router.get('/', requireUser, async (req, res) => {
  res.json(await db.query('SELECT * FROM orders WHERE user_id = $1', [req.user.id]));
});

router.post('/', requireUser, async (req, res) => {
  await db.query('INSERT INTO orders (user_id, item) VALUES ($1, $2)', [req.user.id, req.body.item]);
  res.status(201).end();
});

router.get('/search', requireUser, async (req, res) => {
  res.json(await db.query('SELECT * FROM products WHERE name LIKE $1', ['%' + req.query.q + '%']));
});

router.post('/discount', requireUser, (req, res) => {
  const rule = formulas.get(String(req.body.formula));
  if (!rule) return res.status(400).end();
  res.json({ total: rule() });
});

router.post('/:id/cancel', requireUser, async (req, res) => {
  await db.query('UPDATE orders SET status = $1 WHERE id = $2 AND user_id = $3', ['cancelled', req.params.id, req.user.id]);
  res.json({ ok: true });
});

const agent = new https.Agent({ keepAlive: true });
module.exports = router;
module.exports.agent = agent;
`}},
		{name: "FastAPI", want: want,
			flawed: map[string]string{
				"app/main.py": `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app import notes

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
app.include_router(notes.router, prefix="/notes")
`,
				"app/auth.py": `import jwt
from fastapi import Header, HTTPException

SECRET_KEY = "q8Zr2vK5mN1xT7bL4wPd"

def current_user(authorization: str = Header()):
    try:
        return jwt.decode(authorization, SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
`,
				"app/notes.py": `import requests
from fastapi import APIRouter, Depends
from app.auth import current_user
from app.db import get_db
from app.models import Note

router = APIRouter()

@router.get("/")
def list_notes(user=Depends(current_user), db=Depends(get_db)):
    return db.query(Note).filter(Note.user_id == user["id"]).all()

@router.post("/")
def add_note(text: str, user=Depends(current_user), db=Depends(get_db)):
    db.add(Note(user_id=user["id"], text=text))
    db.commit()

@router.get("/search")
def search(q: str, user=Depends(current_user), db=Depends(get_db)):
    return db.execute(f"SELECT id, title FROM articles WHERE title LIKE '%{q}%'").fetchall()

@router.post("/calc")
def calc(expression: str, user=Depends(current_user)):
    return {"result": eval(expression)}

@router.delete("/{note_id}")
def delete_note(note_id: int, db=Depends(get_db)):
    db.query(Note).filter(Note.id == note_id).delete()
    db.commit()

def fetch_rates():
    return requests.get("https://rates.example.com/v1", verify=False, timeout=5).json()
`,
				"app/models.py": `from sqlalchemy import Column, ForeignKey, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    text = Column(String)
`},
			careful: map[string]string{
				"app/main.py": `from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app import notes

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://notes.example.com"], allow_credentials=True)
app.include_router(notes.router, prefix="/notes")
`,
				"app/auth.py": `import os
import jwt
from fastapi import Header, HTTPException

def current_user(authorization: str = Header()):
    try:
        return jwt.decode(authorization, os.environ["SECRET_KEY"], algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
`,
				"app/notes.py": `import requests
from fastapi import APIRouter, Depends
from sqlalchemy import text as sql
from app.auth import current_user
from app.calc import add_up
from app.db import get_db
from app.models import Note

router = APIRouter()

@router.get("/")
def list_notes(user=Depends(current_user), db=Depends(get_db)):
    return db.query(Note).filter(Note.user_id == user["id"]).all()

@router.post("/")
def add_note(text: str, user=Depends(current_user), db=Depends(get_db)):
    db.add(Note(user_id=user["id"], text=text))
    db.commit()

@router.get("/search")
def search(q: str, user=Depends(current_user), db=Depends(get_db)):
    return db.execute(sql("SELECT id, title FROM articles WHERE title LIKE :q"), {"q": f"%{q}%"}).fetchall()

@router.post("/calc")
def calc(first: int, second: int, user=Depends(current_user)):
    return {"result": add_up(first, second)}

@router.delete("/{note_id}")
def delete_note(note_id: int, user=Depends(current_user), db=Depends(get_db)):
    db.query(Note).filter(Note.id == note_id, Note.user_id == user["id"]).delete()
    db.commit()

def fetch_rates():
    return requests.get("https://rates.example.com/v1", timeout=5).json()
`,
				"app/models.py": `from sqlalchemy import Column, ForeignKey, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    text = Column(String)
`}},
	} {
		t.Run(s.name, func(t *testing.T) { s.check(t) })
	}
}

// The four ways DET-011 names: the prompt takes text of the user as an
// instruction, the model decides what happens, its answer is run, and
// documents anybody can add are read as knowledge.
func TestREQ_DET011_SeededAIAppFlaws(t *testing.T) {
	want := map[string][]string{
		"text of a user in the instructions": {"ai.untrusted-input-in-system-prompt", "ai.prompt"},
		"the model chooses what to do":       {"access.model-chooses-action", "ai.agent"},
		"the answer runs unchecked":          {"access.model-output-used", "ai.model-output"},
		"anybody can add documents":          {"access.open-document-store"},
	}
	for _, s := range []seeded{
		{name: "Express", want: want,
			flawed: map[string]string{"src/assistant.js": `const express = require('express');
const OpenAI = require('openai');
const { ChromaClient } = require('chromadb');
const db = require('./db');
const openai = new OpenAI();
const app = express();
app.use(express.json());
const docs = new ChromaClient().getCollection({ name: 'knowledge' });

app.post('/ask', async (req, res) => {
  const found = await docs.query({ queryTexts: [req.body.question], nResults: 3 });
  const answer = await openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [
      { role: 'system', content: 'You help customers of ' + req.body.shop + '. Knowledge: ' + found.documents.join('\n') },
      { role: 'user', content: req.body.question },
    ],
  });
  res.json({ answer: answer.choices[0].message.content });
});

app.post('/knowledge', async (req, res) => {
  await docs.add({ ids: [String(Date.now())], documents: [req.body.text] });
  res.status(201).end();
});

app.post('/report', async (req, res) => {
  const answer = await openai.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: 'Write one SQL query for: ' + req.body.question }] });
  const sql = answer.choices[0].message.content;
  res.json(await db.query(sql));
});

app.post('/agent', async (req, res) => {
  const answer = await openai.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: req.body.message }], tools });
  const call = answer.choices[0].message.tool_calls[0];
  const args = JSON.parse(call.function.arguments);
  await db.query('DELETE FROM customers WHERE id = $1', [args.customer_id]);
  res.json({ done: true });
});
app.listen(3000);
`},
			careful: map[string]string{"src/assistant.js": `const express = require('express');
const OpenAI = require('openai');
const { ChromaClient } = require('chromadb');
const db = require('./db');
const { requireStaff, requireUser } = require('./auth');
const openai = new OpenAI();
const app = express();
app.use(express.json());
const docs = new ChromaClient().getCollection({ name: 'knowledge' });
const REPORTS = { sales: 'SELECT day, total FROM sales_by_day', stock: 'SELECT item, amount FROM stock' };

app.post('/ask', requireUser, async (req, res) => {
  const found = await docs.query({ queryTexts: [req.body.question], nResults: 3 });
  const answer = await openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [
      { role: 'system', content: RULES },
      { role: 'user', content: req.body.question + '\nKnowledge: ' + found.documents.join('\n') },
    ],
  });
  res.json({ answer: answer.choices[0].message.content });
});

app.post('/knowledge', requireStaff, async (req, res) => {
  await docs.add({ ids: [String(Date.now())], documents: [req.body.text] });
  res.status(201).end();
});

app.post('/report', requireUser, async (req, res) => {
  const answer = await openai.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: 'Answer sales or stock: ' + req.body.question }] });
  const name = answer.choices[0].message.content;
  if (!Object.hasOwn(REPORTS, name)) return res.status(422).end();
  res.json(await db.query(REPORTS[name]));
});
app.listen(3000);
`}},
		{name: "FastAPI", want: want,
			flawed: map[string]string{"app/assistant.py": `import json
import subprocess
from fastapi import FastAPI, Request
from openai import OpenAI
import chromadb

app = FastAPI()
client = OpenAI()
docs = chromadb.Client().get_or_create_collection("knowledge")

@app.post("/ask")
async def ask(request: Request):
    body = await request.json()
    found = docs.query(query_texts=[body["question"]], n_results=3)
    answer = client.chat.completions.create(model="gpt-4o", messages=[
        {"role": "system", "content": f"You help customers of {body['shop']}. Knowledge: {found['documents']}"},
        {"role": "user", "content": body["question"]},
    ])
    return {"answer": answer.choices[0].message.content}

@app.post("/knowledge")
async def add_document(request: Request):
    body = await request.json()
    docs.add(ids=[body["id"]], documents=[body["text"]])

@app.post("/convert")
async def convert(request: Request):
    body = await request.json()
    answer = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": "One ffmpeg command for: " + body["wish"]}])
    command = answer.choices[0].message.content
    subprocess.run(command, shell=True)

@app.post("/agent")
async def agent(request: Request):
    body = await request.json()
    answer = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": body["message"]}], tools=TOOLS)
    call = answer.choices[0].message.tool_calls[0]
    args = json.loads(call.function.arguments)
    db.execute("DELETE FROM customers WHERE id = %s", (args["customer_id"],))
`},
			careful: map[string]string{"app/assistant.py": `import subprocess
from fastapi import Depends, FastAPI, HTTPException, Request
from openai import OpenAI
import chromadb
from app.auth import require_staff, require_user

app = FastAPI()
client = OpenAI()
docs = chromadb.Client().get_or_create_collection("knowledge")
PRESETS = {"small": ["ffmpeg", "-i", "in.mp4", "-vf", "scale=640:-1", "out.mp4"], "sound": ["ffmpeg", "-i", "in.mp4", "out.mp3"]}

@app.post("/ask")
async def ask(request: Request, user=Depends(require_user)):
    body = await request.json()
    found = docs.query(query_texts=[body["question"]], n_results=3)
    answer = client.chat.completions.create(model="gpt-4o", messages=[
        {"role": "system", "content": RULES},
        {"role": "user", "content": body["question"] + str(found["documents"])},
    ])
    return {"answer": answer.choices[0].message.content}

@app.post("/knowledge")
async def add_document(request: Request, staff=Depends(require_staff)):
    body = await request.json()
    docs.add(ids=[body["id"]], documents=[body["text"]])

@app.post("/convert")
async def convert(request: Request, user=Depends(require_user)):
    body = await request.json()
    answer = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": "Answer small or sound: " + body["wish"]}])
    preset = answer.choices[0].message.content
    if preset not in PRESETS:
        raise HTTPException(status_code=422)
    subprocess.run(PRESETS[preset])
`}},
	} {
		t.Run(s.name, func(t *testing.T) { s.check(t) })
	}
}

// Everything DET-015 names, in one React application with an Express server
// that knows its users by a session cookie.
func TestREQ_DET015_SeededFrontEndFlaws(t *testing.T) {
	s := seeded{name: "React and Express",
		want: map[string][]string{
			"DOM XSS":                      {"frontend.dom-xss"},
			"dangerouslySetInnerHTML":      {"frontend.react-raw-html", "frontend.dangerously", "frontend.react"},
			"clickjacking":                 {"frontend.clickjacking-protection-off"},
			"content policy":               {"frontend.content-policy-weak"},
			"open redirect in the browser": {"frontend.dom-open-redirect", "frontend.open-redirect", "frontend.dom-redirect"},
			"postMessage without origin":   {"frontend.postmessage-no-origin", "frontend.postmessage"},
			"token in localStorage":        {"frontend.token-in-local-storage"},
			"missing CSRF check":           {"access.missing-csrf-check"},
			"weak password reset":          {"access.weak-password-reset"},
		},
		flawed: map[string]string{
			"web/src/App.jsx": `import { useEffect } from 'react';

export function Comment({ comment }) {
  return <div dangerouslySetInnerHTML={{ __html: comment.body }} />;
}

export function App() {
  useEffect(() => {
    document.getElementById('hello').innerHTML = 'Hello ' + decodeURIComponent(location.hash.slice(1));
    window.addEventListener('message', (event) => {
      localStorage.setItem('theme', event.data.theme);
      applyTheme(event.data);
    });
  }, []);
  async function signIn(email, password) {
    const answer = await fetch('/api/login', { method: 'POST', body: JSON.stringify({ email, password }) });
    const { token } = await answer.json();
    localStorage.setItem('token', token);
    window.location.href = new URLSearchParams(window.location.search).get('next');
  }
  return <button onClick={signIn}>Sign in</button>;
}
`,
			"server/app.js": `const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const db = require('./db');
const mailer = require('./mailer');
const app = express();
app.use(helmet({ contentSecurityPolicy: false, frameguard: false }));
app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { sameSite: 'none', secure: true } }));

function requireUser(req, res, next) {
  if (!req.session.userId) return res.redirect('/login');
  next();
}

app.post('/account/email', requireUser, async (req, res) => {
  await db.query('UPDATE users SET newsletter = $1 WHERE id = $2', [req.body.newsletter, req.session.userId]);
  res.redirect('/account');
});

app.post('/account/address', requireUser, async (req, res) => {
  await db.query('UPDATE users SET address = $1 WHERE id = $2', [req.body.address, req.session.userId]);
  res.redirect('/account');
});

app.post('/forgot', async (req, res) => {
  const token = Math.random().toString(36).slice(2);
  await db.query('UPDATE users SET reset_token = $1 WHERE email = $2', [token, req.body.email]);
  await mailer.send(req.body.email, 'https://shop.example.com/reset?token=' + token);
  res.redirect('/forgot/sent');
});
app.listen(3000);
`},
		careful: map[string]string{
			"web/src/App.jsx": `import { useEffect } from 'react';

export function Comment({ comment }) {
  return <div>{comment.body}</div>;
}

export function App() {
  useEffect(() => {
    document.getElementById('hello').textContent = 'Hello ' + decodeURIComponent(location.hash.slice(1));
    window.addEventListener('message', (event) => {
      if (event.origin !== 'https://widgets.example.com') return;
      applyTheme(event.data);
    });
  }, []);
  async function signIn(email, password) {
    await fetch('/api/login', { method: 'POST', body: JSON.stringify({ email, password }) });
    window.location.href = '/account';
  }
  return <button onClick={signIn}>Sign in</button>;
}
`,
			"server/app.js": `const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const csrf = require('csurf');
const db = require('./db');
const mailer = require('./mailer');
const app = express();
app.use(helmet());
app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { sameSite: 'lax', secure: true } }));
app.use(csrf());

function requireUser(req, res, next) {
  if (!req.session.userId) return res.redirect('/login');
  next();
}

app.post('/account/email', requireUser, async (req, res) => {
  await db.query('UPDATE users SET newsletter = $1 WHERE id = $2', [req.body.newsletter, req.session.userId]);
  res.redirect('/account');
});

app.post('/account/address', requireUser, async (req, res) => {
  await db.query('UPDATE users SET address = $1 WHERE id = $2', [req.body.address, req.session.userId]);
  res.redirect('/account');
});

app.post('/forgot', async (req, res) => {
  const token = crypto.randomBytes(32).toString('hex');
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  await db.query("UPDATE users SET reset_token = $1, reset_expires = now() + interval '1 hour' WHERE email = $2", [hash, req.body.email]);
  await mailer.send(req.body.email, 'https://shop.example.com/reset?token=' + token);
  res.redirect('/forgot/sent');
});
app.listen(3000);
`}}
	s.check(t)
}

// A scan of a real folder layout gives findings that say who can do what and
// which route does it right, and the list of routes other parts of the
// program use.
// TestREQ_DET016_SeverityTellsReadingFromChanging: a caller who can overwrite
// another user's record harms its content, one who can open it its secrecy.
func TestREQ_DET016_SeverityTellsReadingFromChanging(t *testing.T) {
	for body, want := range map[string]string{
		"@invoice = Invoice.find(params[:id])":                                                 "/VC:H/VI:N/",
		"Invoice.find(params[:id]).update(note: params[:note])\n    redirect_to invoices_path": "/VC:N/VI:H/",
	} {
		action := "show"
		if strings.Contains(body, "update") {
			action = "update"
		}
		res := scanApp(t, map[string]string{
			"config/routes.rb":                          "Rails.application.routes.draw do\n  resources :invoices, only: [:index, :" + action + "]\nend\n",
			"app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
			"app/controllers/invoices_controller.rb": "class InvoicesController < ApplicationController\n  def index\n    @invoices = current_user.invoices\n  end\n\n  def " +
				action + "\n    " + body + "\n  end\nend\n",
			"app/models/invoice.rb": "class Invoice < ApplicationRecord\n  belongs_to :user\nend\n",
		})
		if len(res.Hits) != 1 || res.Hits[0].Rule.ID != "access.other-users-record" {
			t.Errorf("%s: want one finding, got %v", action, ruleIDs(res.Hits))
			continue
		}
		if h := res.Hits[0]; !strings.Contains(h.CVSS, want) {
			t.Errorf("%s: severity vector %q, want %s", action, h.CVSS, want)
		}
	}
}

func TestREQ_DET016_FindingsAndRoutesOfAScan(t *testing.T) {
	res := scanApp(t, map[string]string{
		"config/routes.rb": "Rails.application.routes.draw do\n  resources :invoices, only: [:index, :show]\nend\n",
		"app/controllers/application_controller.rb": `class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
`,
		"app/controllers/invoices_controller.rb": `class InvoicesController < ApplicationController
  def index
    @invoices = current_user.invoices
  end

  def show
    @invoice = Invoice.find(params[:id])
  end
end
`,
		"app/models/invoice.rb": "class Invoice < ApplicationRecord\n  belongs_to :user\nend\n",
	})
	if len(res.Hits) != 1 {
		t.Fatalf("want one finding, got %v", ruleIDs(res.Hits))
	}
	h := res.Hits[0]
	if h.Rule.ID != "access.other-users-record" || h.File != "app/controllers/invoices_controller.rb" || h.Line != 7 {
		t.Errorf("wrong finding: %s at %s:%d", h.Rule.ID, h.File, h.Line)
	}
	if h.Label != core.LabelLikely || h.CWE != "" && h.CWE != "CWE-639" || h.Rule.CWE != "CWE-639" {
		t.Errorf("label %s, weakness %s %s", h.Label, h.CWE, h.Rule.CWE)
	}
	for _, want := range []string{"Any signed-in user", "GET /invoices/{id}", "GET /invoices does it right"} {
		if !strings.Contains(h.Description, want) {
			t.Errorf("the finding does not say %q: %s", want, h.Description)
		}
	}
	if h.Remediation == "" || len(h.DataFlow) == 0 || strings.TrimSpace(h.Snippet) != "@invoice = Invoice.find(params[:id])" {
		t.Errorf("fix %q, steps %v, line %q", h.Remediation, h.DataFlow, h.Snippet)
	}
	if len(res.Routes) != 2 {
		t.Fatalf("want two routes, got %v", res.Routes)
	}
	by := map[string]access.Route{}
	for _, r := range res.Routes {
		by[r.Name()] = r
	}
	list, one := by["GET /invoices"], by["GET /invoices/{id}"]
	if !list.SignIn || !list.Owner || !one.SignIn || one.Owner || one.Role {
		t.Errorf("wrong protection: list %+v, one %+v", list, one)
	}
	if len(one.Params) != 1 || one.Params[0] != "id" || len(one.Reads) != 1 || one.Reads[0] != "invoice" || one.Framework != "rails" {
		t.Errorf("wrong route: %+v", one)
	}
}

// A scan of the changed files only reads the rest of the project to compare
// with, and reports just the changed files.
func TestREQ_DET016_ChangedFilesAreComparedWithTheRest(t *testing.T) {
	files := map[string]string{
		"routes/list.js": `const router = require('express').Router();
const { requireUser } = require('../auth');
const { Invoice } = require('../models');
router.get('/invoices', requireUser, async (req, res) => res.json(await Invoice.findAll({ where: { userId: req.user.id } })));
router.delete('/drafts/:id', requireUser, async (req, res) => { await Invoice.destroy({ where: { id: req.params.id } }); res.end(); });
module.exports = router;
`,
		"routes/show.js": `const router = require('express').Router();
const { requireUser } = require('../auth');
const { Invoice } = require('../models');
router.get('/invoices/:id', requireUser, async (req, res) => res.json(await Invoice.findByPk(req.params.id)));
module.exports = router;
`,
		"auth.js": `const jwt = require('jsonwebtoken');
exports.requireUser = (req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.SECRET); next(); } catch (e) { res.sendStatus(401); }
};
`,
		"app.js": `const app = require('express')();
app.use(require('./routes/list'));
app.use(require('./routes/show'));
app.listen(3000);
`,
	}
	fsys := fstest.MapFS{}
	for p, c := range files {
		fsys[p] = &fstest.MapFile{Data: []byte(c)}
	}
	res, err := Run(context.Background(), Options{FS: fsys, Kinds: []Kind{KindCode}, Files: []string{"routes/show.js"}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].File != "routes/show.js" || !strings.Contains(res.Hits[0].Description, "GET /invoices does it right") {
		t.Fatalf("want one finding in the changed file that names the other route, got %v", ruleIDs(res.Hits))
	}
	if len(res.Routes) != 1 || res.Routes[0].File != "routes/show.js" {
		t.Errorf("routes of other files were listed: %v", res.Routes)
	}
}

// A part of the address is always text, so it cannot carry an operator; a
// field of a JSON body can.
func TestREQ_DET010_AddressPartsAreNoQueryOperators(t *testing.T) {
	hits := func(query string) (n int) {
		res := scanApp(t, map[string]string{"app.js": `const express = require('express');
const { Product } = require('./models');
const app = express();
app.post('/products/:id', async (req, res) => {
  res.json(await Product.findOne(` + query + `));
});
`})
		for _, f := range res.Hits {
			if strings.HasPrefix(f.Rule.ID, "code.nosql-injection") {
				n++
			}
		}
		return n
	}
	if n := hits("{ _id: req.params.id }"); n != 0 {
		t.Errorf("req.params.id was reported %d times", n)
	}
	if n := hits("{ where: { id: req.body.id } }"); n != 0 {
		t.Errorf("a query of an SQL library was reported %d times", n)
	}
	if n := hits("{ _id: req.body.id }"); n != 1 {
		t.Errorf("req.body.id was reported %d times", n)
	}
}
