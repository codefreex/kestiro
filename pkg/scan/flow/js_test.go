// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"strings"
	"testing"
	"time"
)

type jsCase struct {
	name  string
	files []string // path, text, path, text...
	want  Sink
}

func runJSCases(t *testing.T, cases []jsCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := run(tc.files...)
			if sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

const jsExpress = "const express = require('express');\nconst app = express();\n"

// one wraps a route body in an Express handler.
func jsRoute(body string) []string {
	return []string{"app.js", jsExpress + "app.get('/x', (req, res) => {\n" + body + "\n});\n"}
}

func TestJSExpress(t *testing.T) {
	runJSCases(t, []jsCase{
		{"xss", jsRoute("  res.send('<p>' + req.query.q + '</p>');"), XSS},
		{"xss escaped", jsRoute("  const esc = require('escape-html');\n  res.send('<p>' + esc(req.query.q) + '</p>');"), 0},
		{"xss as text", jsRoute("  res.type('text').send(req.query.q);"), 0},
		{"json", jsRoute("  res.json({ q: req.query.q });"), 0},
		{"render escapes", jsRoute("  res.render('page', { q: req.query.q });"), 0},
		{"command", jsRoute("  const { exec } = require('child_process');\n  exec('ls ' + req.query.dir);"), Command},
		{"command number", jsRoute("  const cp = require('child_process');\n  cp.exec('kill ' + parseInt(req.query.pid, 10));"), 0},
		{"spawn args", jsRoute("  const cp = require('child_process');\n  cp.spawn('ls', [req.query.dir]);"), 0},
		{"spawn shell", jsRoute("  const cp = require('child_process');\n  cp.spawn('ls', [req.query.dir], { shell: true });"), Command},
		{"spawn sh -c", jsRoute("  const cp = require('child_process');\n  cp.spawn('sh', ['-c', req.body.cmd]);"), Command},
		{"redirect", jsRoute("  res.redirect(req.query.next);"), Redirect},
		{"redirect fixed host", jsRoute("  res.redirect(`https://example.com/${req.query.next}`);"), 0},
		{"redirect header", jsRoute("  res.setHeader('Location', req.query.next);\n  res.statusCode = 302;\n  res.end();"), Redirect},
		{"redirect writeHead", jsRoute("  res.writeHead(302, { Location: req.query.next });\n  res.end();"), Redirect},
		{"path", jsRoute("  const fs = require('fs');\n  fs.readFile('/data/' + req.params.name, (e, d) => res.end());"), Path},
		{"path basename", jsRoute("  const fs = require('fs');\n  const path = require('path');\n  fs.readFile(path.join('/data', path.basename(req.params.name)), () => {});"), 0},
		{"path checked", jsRoute("  const fs = require('fs');\n  const path = require('path');\n  const p = path.resolve('/data', req.params.name);\n  if (!p.startsWith('/data/')) { return res.sendStatus(403); }\n  fs.createReadStream(p);"), 0},
		{"sendFile", jsRoute("  res.sendFile(req.query.f);"), Path},
		{"sendFile root", jsRoute("  res.sendFile(req.query.f, { root: '/srv/files' });"), 0},
		{"ssrf", jsRoute("  const axios = require('axios');\n  axios.get(req.query.url);"), SSRF},
		{"ssrf fixed host", jsRoute("  fetch('https://api.example.com/items/' + req.query.id);"), 0},
		{"ssrf fetch", jsRoute("  fetch(req.body.target).then(r => r.text());"), SSRF},
		{"code", jsRoute("  eval(req.body.expr);"), Code},
		{"code number", jsRoute("  eval(Number(req.body.expr) + 1);"), 0},
		{"new Function", jsRoute("  const f = new Function('a', req.body.src);"), Code},
		{"timeout string", jsRoute("  setTimeout('run(' + req.query.n + ')', 10);"), Code},
		{"timeout function", jsRoute("  setTimeout(() => console.log(req.query.n), 10);"), 0},
		{"template text", jsRoute("  const ejs = require('ejs');\n  res.send(ejs.render(req.body.tpl, {}));"), Code | XSS},
		{"template data", jsRoute("  const ejs = require('ejs');\n  ejs.render('<p><%= q %></p>', { q: req.query.q });"), 0},
		{"allowlist", jsRoute("  const cols = ['name', 'age'];\n  const c = req.query.sort;\n  if (!cols.includes(c)) { return res.end(); }\n  const db = require('mysql').createConnection({});\n  db.query('SELECT * FROM t ORDER BY ' + c);"), 0},
		{"regex check", jsRoute("  const id = req.query.id;\n  if (!/^[0-9]+$/.test(id)) { return; }\n  require('child_process').exec('show ' + id);"), 0},
		{"deserialize", jsRoute("  const s = require('node-serialize');\n  s.unserialize(req.cookies.profile);"), Deserialize},
		{"header source", jsRoute("  require('child_process').execSync(`echo ${req.get('x-name')}`);"), Command},
	})
}

func TestJSSQL(t *testing.T) {
	runJSCases(t, []jsCase{
		{"mysql", jsRoute("  const mysql = require('mysql');\n  const db = mysql.createConnection({});\n  db.query('SELECT * FROM u WHERE id = ' + req.query.id, (e, rows) => res.json(rows));"), SQL},
		{"mysql params", jsRoute("  const mysql = require('mysql');\n  const db = mysql.createConnection({});\n  db.query('SELECT * FROM u WHERE id = ?', [req.query.id]);"), 0},
		{"mysql escape", jsRoute("  const mysql = require('mysql');\n  const db = mysql.createConnection({});\n  db.query('SELECT * FROM u WHERE id = ' + mysql.escape(req.query.id));"), 0},
		{"pg config", jsRoute("  const { Pool } = require('pg');\n  const pool = new Pool();\n  pool.query({ text: `SELECT * FROM u WHERE n = '${req.query.n}'` });"), SQL},
		{"pg config params", jsRoute("  const { Pool } = require('pg');\n  const pool = new Pool();\n  pool.query({ text: 'SELECT * FROM u WHERE n = $1', values: [req.query.n] });"), 0},
		{"knex raw", jsRoute("  const knex = require('knex')({});\n  knex('users').whereRaw('name = ' + req.query.n);"), SQL},
		{"knex bound", jsRoute("  const knex = require('knex')({});\n  knex('users').where('name', req.query.n).whereRaw('age > ?', [req.query.a]);"), 0},
		{"sequelize", jsRoute("  const { Sequelize } = require('sequelize');\n  const s = new Sequelize('x');\n  s.query(`SELECT * FROM u WHERE id = ${req.params.id}`);"), SQL},
		{"prisma unsafe", jsRoute("  const { PrismaClient } = require('@prisma/client');\n  const prisma = new PrismaClient();\n  prisma.$queryRawUnsafe('SELECT * FROM u WHERE id = ' + req.params.id);"), SQL},
		{"prisma tagged", jsRoute("  const { PrismaClient } = require('@prisma/client');\n  const prisma = new PrismaClient();\n  prisma.$queryRaw`SELECT * FROM u WHERE id = ${req.params.id}`;\n  prisma.user.findMany({ where: { name: req.query.n } });"), 0},
		{"sqlite", jsRoute("  const sqlite3 = require('sqlite3');\n  const db = new sqlite3.Database(':memory:');\n  db.all(\"SELECT * FROM u WHERE n = '\" + req.query.n + \"'\", () => {});"), SQL},
		{"sqlite params", jsRoute("  const sqlite3 = require('sqlite3');\n  const db = new sqlite3.Database(':memory:');\n  db.all('SELECT * FROM u WHERE n = ?', [req.query.n], () => {});"), 0},
		{"better-sqlite3", jsRoute("  const Database = require('better-sqlite3');\n  const db = new Database('x.db');\n  db.prepare('SELECT * FROM u WHERE id = ' + req.query.id).get();"), SQL},
		{"better-sqlite3 params", jsRoute("  const Database = require('better-sqlite3');\n  const db = new Database('x.db');\n  db.prepare('SELECT * FROM u WHERE id = ?').get(req.query.id);"), 0},
	})
}

func TestJSFrameworks(t *testing.T) {
	koa := "const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\nconst router = new Router();\n"
	fastify := "const fastify = require('fastify')();\n"
	hapi := "const Hapi = require('@hapi/hapi');\nconst server = Hapi.server({ port: 3000 });\n"
	runJSCases(t, []jsCase{
		{"koa body html", []string{"a.js", koa + "router.get('/x', async (ctx) => {\n  ctx.body = `<h1>${ctx.query.name}</h1>`;\n});\n"}, XSS},
		{"koa body text", []string{"a.js", koa + "router.get('/x', async (ctx) => {\n  ctx.body = ctx.query.name;\n});\n"}, 0},
		{"koa body typed html", []string{"a.js", koa + "app.use(async ctx => {\n  ctx.type = 'html';\n  ctx.body = ctx.request.query.name;\n});\n"}, XSS},
		{"koa redirect", []string{"a.js", koa + "router.get('/x', async (ctx, next) => {\n  ctx.redirect(ctx.query.to);\n});\n"}, Redirect},
		{"koa redirect fixed", []string{"a.js", koa + "router.get('/x', async (ctx, next) => {\n  ctx.redirect('/home?x=' + encodeURIComponent(ctx.query.to));\n});\n"}, 0},
		{"koa cookie", []string{"a.js", koa + "router.get('/x', async ctx => {\n  require('child_process').exec('id ' + ctx.cookies.get('u'));\n});\n"}, Command},
		{"fastify", []string{"a.js", fastify + "fastify.get('/x', async (request, reply) => {\n  const fs = require('fs');\n  return fs.readFileSync(request.query.file);\n});\n"}, Path},
		{"fastify safe", []string{"a.js", fastify + "fastify.get('/x', async (request, reply) => {\n  const fs = require('fs');\n  const path = require('path');\n  return fs.readFileSync(path.basename(request.query.file));\n});\n"}, 0},
		{"fastify html", []string{"a.js", fastify + "fastify.get('/x', (request, reply) => {\n  reply.type('text/html').send('<b>' + request.query.q);\n});\n"}, XSS},
		{"fastify text", []string{"a.js", fastify + "fastify.get('/x', (request, reply) => {\n  reply.send('<b>' + request.query.q);\n});\n"}, 0},
		{"fastify route object", []string{"a.js", fastify + "fastify.route({ method: 'GET', url: '/x', handler: async (req, reply) => {\n  reply.redirect(req.query.u);\n} });\n"}, Redirect},
		{"hapi", []string{"a.js", hapi + "server.route({ method: 'GET', path: '/x', handler: (request, h) => {\n  return h.redirect(request.query.next);\n} });\n"}, Redirect},
		{"hapi safe", []string{"a.js", hapi + "server.route({ method: 'GET', path: '/x', handler: (request, h) => {\n  return h.redirect('/home');\n} });\n"}, 0},
		{"hapi payload", []string{"a.js", hapi + "server.route({ method: 'POST', path: '/x', options: { handler: async (request, h) => {\n  eval(request.payload.code);\n  return 'ok';\n} } });\n"}, Code},
		{"node http", []string{"a.js", "const http = require('http');\nconst url = require('url');\nhttp.createServer((req, res) => {\n  const q = url.parse(req.url, true).query;\n  res.end('<p>' + q.name + '</p>');\n}).listen(80);\n"}, XSS},
		{"node http json", []string{"a.js", "const http = require('http');\nhttp.createServer((req, res) => {\n  res.writeHead(200, { 'Content-Type': 'application/json' });\n  res.end(req.url);\n}).listen(80);\n"}, 0},
		{"pages api", []string{"pages/api/user.ts", "import type { NextApiRequest, NextApiResponse } from 'next';\nexport default async function handler(a: NextApiRequest, b: NextApiResponse) {\n  b.redirect(String(a.query.next));\n}\n"}, Redirect},
		{"pages api safe", []string{"pages/api/user.ts", "import type { NextApiRequest, NextApiResponse } from 'next';\nexport default async function handler(req: NextApiRequest, res: NextApiResponse) {\n  res.status(200).json({ next: req.query.next });\n}\n"}, 0},
	})
}

func TestJSNext(t *testing.T) {
	route := "import { NextRequest, NextResponse } from 'next/server';\nimport { exec } from 'node:child_process';\n"
	runJSCases(t, []jsCase{
		{"route search params", []string{"app/api/ping/route.ts", route + "export async function GET(request: NextRequest) {\n  const host = request.nextUrl.searchParams.get('host');\n  exec('ping -c 1 ' + host);\n  return NextResponse.json({ ok: true });\n}\n"}, Command},
		{"route number", []string{"app/api/ping/route.ts", route + "export async function GET(request: NextRequest) {\n  const n = Number(request.nextUrl.searchParams.get('n'));\n  exec('sleep ' + n);\n  return NextResponse.json({ ok: true });\n}\n"}, 0},
		{"route url", []string{"app/api/go/route.js", "export async function GET(request) {\n  const { searchParams } = new URL(request.url);\n  return Response.redirect(searchParams.get('to'));\n}\n"}, Redirect},
		{"route json body", []string{"app/api/q/route.ts", "import db from '@/lib/db';\nexport async function POST(req: Request) {\n  const { name } = await req.json();\n  const fs = require('fs');\n  fs.writeFileSync('/tmp/' + name, 'x');\n  return new Response('ok');\n}\n"}, Path},
		{"route params", []string{"app/api/u/[id]/route.ts", "import { readFile } from 'fs/promises';\nexport async function GET(req: Request, { params }: { params: { id: string } }) {\n  const data = await readFile(`/srv/${params.id}`);\n  return new Response(data);\n}\n"}, Path},
		{"route html response", []string{"app/api/h/route.ts", "export async function GET(req: Request) {\n  const name = new URL(req.url).searchParams.get('n');\n  return new Response(`<p>${name}</p>`, { headers: { 'Content-Type': 'text/html' } });\n}\n"}, XSS},
		{"route text response", []string{"app/api/h/route.ts", "export async function GET(req: Request) {\n  const name = new URL(req.url).searchParams.get('n');\n  return new Response(`<p>${name}</p>`);\n}\n"}, 0},
		{"server action", []string{"app/actions.ts", "'use server';\nimport { redirect } from 'next/navigation';\nexport async function save(formData: FormData) {\n  const to = formData.get('to') as string;\n  redirect(to);\n}\n"}, Redirect},
		{"server action safe", []string{"app/actions.ts", "'use server';\nimport { redirect } from 'next/navigation';\nexport async function save(formData: FormData) {\n  const id = formData.get('id');\n  redirect('/items/' + encodeURIComponent(String(id)));\n}\n"}, 0},
		{"inline action", []string{"app/form.tsx", "import { exec } from 'child_process';\nexport default function Page() {\n  async function run(data: FormData) {\n    'use server';\n    exec(String(data.get('cmd')));\n  }\n  return <form action={run}><button>Go</button></form>;\n}\n"}, Command},
		{"page props", []string{"app/search/page.tsx", "export default function Page({ searchParams }: { searchParams: { q?: string } }) {\n  return <div dangerouslySetInnerHTML={{ __html: searchParams.q ?? '' }} />;\n}\n"}, XSS},
		{"page props text", []string{"app/search/page.tsx", "export default function Page({ searchParams }: { searchParams: { q?: string } }) {\n  return <div className=\"r\">You searched for {searchParams.q}</div>;\n}\n"}, 0},
		{"next headers", []string{"app/x/route.ts", "import { cookies } from 'next/headers';\nexport async function GET() {\n  const t = cookies().get('theme')?.value;\n  return fetch(`${t}/api`);\n}\n"}, SSRF},
	})
}

func TestJSAcrossFiles(t *testing.T) {
	runJSCases(t, []jsCase{
		{"express route to db module", []string{
			"routes/users.js", jsExpress + "const router = express.Router();\nconst users = require('../db/users');\nrouter.get('/', (req, res) => {\n  users.find(req.query.id).then(r => res.json(r));\n});\nmodule.exports = router;\n",
			"db/users.js", "const mysql = require('mysql');\nconst pool = mysql.createPool({});\nexports.find = function (id) {\n  return pool.query('SELECT * FROM users WHERE id = ' + id);\n};\n"}, SQL},
		{"express route to db module safe", []string{
			"routes/users.js", jsExpress + "const router = express.Router();\nconst users = require('../db/users');\nrouter.get('/', (req, res) => {\n  users.find(req.query.id).then(r => res.json(r));\n});\nmodule.exports = router;\n",
			"db/users.js", "const mysql = require('mysql');\nconst pool = mysql.createPool({});\nexports.find = function (id) {\n  return pool.query('SELECT * FROM users WHERE id = ?', [id]);\n};\n"}, 0},
		{"controller module", []string{
			"routes.js", jsExpress + "const ctrl = require('./controllers/files');\napp.get('/f', ctrl.download);\n",
			"controllers/files.js", "const fs = require('fs');\nmodule.exports = {\n  download(r, s) {\n    fs.createReadStream('/files/' + r.query.name).pipe(s);\n  },\n};\n"}, Path},
		{"esm default import", []string{
			"src/server.ts", "import express from 'express';\nimport run from './run';\nconst app = express();\napp.post('/run', async (req, res) => {\n  await run(req.body.script);\n  res.sendStatus(204);\n});\n",
			"src/run.ts", "import { execSync } from 'child_process';\nexport default function run(script: string) {\n  return execSync(script);\n}\n"}, Command},
		{"esm named import", []string{
			"src/server.ts", "import express from 'express';\nimport { fetchPreview } from './lib/preview';\nconst app = express();\napp.get('/p', async (req, res) => {\n  res.json(await fetchPreview(req.query.u as string));\n});\n",
			"src/lib/preview.ts", "import axios from 'axios';\nexport async function fetchPreview(u: string) {\n  const r = await axios.get(u);\n  return r.data;\n}\n"}, SSRF},
		{"esm named import fixed host", []string{
			"src/server.ts", "import express from 'express';\nimport { fetchPreview } from './lib/preview';\nconst app = express();\napp.get('/p', async (req, res) => {\n  res.json(await fetchPreview(req.query.u as string));\n});\n",
			"src/lib/preview.ts", "import axios from 'axios';\nexport async function fetchPreview(u: string) {\n  const r = await axios.get(`https://api.example.com/preview?u=${encodeURIComponent(u)}`);\n  return r.data;\n}\n"}, 0},
		{"nest controller and service", []string{
			"src/users/users.controller.ts", "import { Controller, Get, Query, Param } from '@nestjs/common';\nimport { UsersService } from './users.service';\n\n@Controller('users')\nexport class UsersController {\n  constructor(private readonly users: UsersService) {}\n\n  @Get()\n  find(@Query('name') name: string) {\n    return this.users.byName(name);\n  }\n}\n",
			"src/users/users.service.ts", "import { Injectable } from '@nestjs/common';\nimport { DataSource } from 'typeorm';\n\n@Injectable()\nexport class UsersService {\n  constructor(private ds: DataSource) {}\n\n  byName(name: string) {\n    return this.ds.query(`SELECT * FROM users WHERE name = '${name}'`);\n  }\n}\n"}, SQL},
		{"nest controller and service safe", []string{
			"src/users/users.controller.ts", "import { Controller, Get, Query, Param, ParseIntPipe } from '@nestjs/common';\nimport { UsersService } from './users.service';\n\n@Controller('users')\nexport class UsersController {\n  constructor(private readonly users: UsersService) {}\n\n  @Get()\n  find(@Query('name') name: string) {\n    return this.users.byName(name);\n  }\n\n  @Get(':id')\n  one(@Param('id', ParseIntPipe) id: number) {\n    return this.users.byId(id);\n  }\n}\n",
			"src/users/users.service.ts", "import { Injectable } from '@nestjs/common';\nimport { DataSource } from 'typeorm';\n\n@Injectable()\nexport class UsersService {\n  constructor(private ds: DataSource) {}\n\n  byName(name: string) {\n    return this.ds.query('SELECT * FROM users WHERE name = $1', [name]);\n  }\n\n  byId(id: number) {\n    return this.ds.query(`SELECT * FROM users WHERE id = ${id}`);\n  }\n}\n"}, 0},
		{"nest body dto", []string{
			"src/a.controller.ts", "import { Body, Controller, Post } from '@nestjs/common';\nimport { RunDto } from './run.dto';\nimport * as cp from 'child_process';\n@Controller()\nexport class A {\n  @Post('run')\n  run(@Body() dto: RunDto) {\n    cp.exec(`convert ${dto.file} out.png`);\n  }\n}\n"}, Command},
		{"next route to lib", []string{
			"app/api/x/route.ts", "import { lookup } from '@/lib/dns';\nexport async function GET(request: Request) {\n  const host = new URL(request.url).searchParams.get('h') ?? '';\n  return Response.json(await lookup(host));\n}\n",
			"src/lib/dns.ts", "import { exec } from 'child_process';\nexport const lookup = (h: string) => new Promise((ok) => exec('nslookup ' + h, (e, out) => ok(out)));\n"}, Command},
	})
}

func TestJSOther(t *testing.T) {
	runJSCases(t, []jsCase{
		{"yaml unsafe", jsRoute("  const yaml = require('js-yaml');\n  yaml.load(req.body.doc, { schema: yaml.DEFAULT_FULL_SCHEMA });"), Deserialize},
		{"yaml safe", jsRoute("  const yaml = require('js-yaml');\n  yaml.load(req.body.doc);"), 0},
		{"xxe", jsRoute("  const libxmljs = require('libxmljs');\n  libxmljs.parseXml(req.body.xml, { noent: true });"), XXE},
		{"xxe off", jsRoute("  const libxmljs = require('libxmljs');\n  libxmljs.parseXml(req.body.xml, { noent: false });"), 0},
		{"vm", jsRoute("  const vm = require('vm');\n  new vm.Script(req.body.code).runInNewContext({});"), Code},
		{"handlebars", jsRoute("  const Handlebars = require('handlebars');\n  Handlebars.compile(req.body.t)({});"), Code},
		{"lodash template", jsRoute("  const _ = require('lodash');\n  _.template(req.query.t)();"), Code},
		{"needle", jsRoute("  const needle = require('needle');\n  needle('get', req.query.u);"), SSRF},
		{"http get", jsRoute("  const https = require('https');\n  https.get({ hostname: req.query.h, path: '/' });"), SSRF},
		{"http get fixed", jsRoute("  const https = require('https');\n  https.get({ hostname: 'api.example.com', path: '/v1/' + req.query.p });"), 0},
		{"axios instance fixed", jsRoute("  const axios = require('axios');\n  const api = axios.create({ baseURL: 'https://api.example.com/' });\n  api.get(req.query.p);"), 0},
		{"write file", jsRoute("  const fs = require('fs');\n  fs.writeFileSync('/tmp/out.txt', req.body.text);"), 0},
		{"rename", jsRoute("  const fs = require('fs');\n  fs.renameSync('/tmp/a', '/srv/' + req.body.to);"), Path},
		{"escape shell", jsRoute("  const { quote } = require('shell-quote');\n  require('child_process').exec('ls ' + quote([req.query.d]));"), 0},
		{"destructure defaults", jsRoute("  const { page = '1', sort: order = 'id' } = req.query;\n  require('child_process').exec('ls ' + order);"), Command},
		{"class handler", []string{"app.js", jsExpress + "class Ctl {\n  async show(req, res) {\n    res.send(`<h1>${req.params.title}</h1>`);\n  }\n}\nconst ctl = new Ctl();\napp.get('/t/:title', ctl.show.bind(ctl));\n"}, XSS},
		{"wrapped handler", []string{"app.js", jsExpress + "const asyncHandler = require('express-async-handler');\napp.get('/x', asyncHandler(async (q, s) => {\n  s.redirect(q.query.back);\n}));\n"}, Redirect},
		{"switch", jsRoute("  let cmd = 'ls';\n  switch (req.query.mode) {\n    case 'a': cmd = 'ls -a'; break;\n    case 'x': cmd = req.query.raw; break;\n    default: cmd = 'ls';\n  }\n  require('child_process').exec(cmd);"), Command},
		{"switch safe", jsRoute("  let cmd = 'ls';\n  const mode = 'a';\n  switch (mode) {\n    case 'a': cmd = 'ls -a'; break;\n    case 'x': cmd = req.query.raw; break;\n  }\n  require('child_process').exec(cmd);"), 0},
		{"helper reads request", []string{"app.js", jsExpress + "function target(req) { return req.query.to; }\napp.get('/x', (req, res) => res.redirect(target(req)));\n"}, Redirect},
	})
}

// A large file in the style of real projects: the parser must read past
// everything modern TypeScript and JSX allow and still find a flow at the
// end of the file.
const jsMessy = `#!/usr/bin/env node
/* eslint-disable */
'use strict'
import React, { useState, type FC } from 'react'
import type { Request as Req } from 'express'
import * as path from 'node:path'
import express, { Router } from 'express'
import { exec } from 'child_process'

export enum Color { Red = 'r', Green = 'g' }
const enum Flags { A = 1 << 0, B = 1 << 1 }
declare global { interface Window { __APP__: unknown } }
declare const VERSION: string
export interface Repo<T extends { id: number }, K = keyof T> extends Base<T> {
  find(id: T['id']): Promise<T | undefined>
  [key: string]: unknown
}
type Mapped<T> = { readonly [P in keyof T]?: T[P] extends Function ? never : T[P] }
type Tpl = ` + "`" + `prefix-${string}` + "`" + `
type Cond<T> = T extends Array<infer U> ? U : T extends (...a: any[]) => infer R ? R : never
namespace Utils {
  export const twice = <T,>(x: T): [T, T] => [x, x]
  export function isStr(x: unknown): x is string { return typeof x === 'string' }
}

function Log(prefix: string) { return (t: any, k?: string) => {} }

@Log('svc')
export abstract class Base<T> {
  static #count = 0
  #secret?: string
  protected readonly items: Map<string, T> = new Map()
  declare tag: string
  static { Base.#count++ }
  constructor(private readonly name: string, public opts?: { verbose: boolean }) {}
  abstract load(id: string): Promise<T>
  get size(): number { return this.items.size }
  set secret(v: string) { this.#secret = v }
  async *stream(): AsyncGenerator<T, void, unknown> {
    for await (const [k, v] of this.items) { yield v }
  }
  @Log('m') protected describe<U extends object = {}>(u?: U): string {
    return ` + "`" + `${this.name}:${this.items.size}:${u ? Object.keys(u).length : 0}` + "`" + `
  }
}

const re1 = /[/\\]+(?<name>[^/]*)$/gi
const re2 = /=>|\/\*|\*\//
const ratio = 10 / 2 / 1
const q = (a?: { b?: { c?: () => number } }) => a?.b?.c?.() ?? 0
let maybe: string | null = null
const forced = maybe!
const conf = { mode: 'x', retries: 3 } as const satisfies Record<string, unknown>
const cast = (window as any) ?? null
const big = 1_000_000n
const hex = 0xff_ff
outer: for (let i = 0; i < 3; i++) {
  for (const j of [1, 2, 3]) { if (j === i) continue outer; if (j > 2) break outer }
}
const tagged = String.raw` + "`" + `C:\\path\\${ratio}` + "`" + `
const nested = ` + "`" + `a ${` + "`" + `b ${` + "`" + `c ${ratio}` + "`" + `}` + "`" + `} d` + "`" + `
const obj = {
  async *gen() { yield 1 },
  get value() { return 1 },
  set value(v) {},
  [Symbol.iterator]: function* () {},
  'quoted-key': 1,
  ...conf,
}
const x = 1
const y = 2
;[x, y].forEach(n => n)
const fnA = async function named<T>(this: unknown, a: T, ...rest: T[]) { return { a, rest } }

export const Card: FC<{ title: string; items?: string[] }> = ({ title, items = [] }) => {
  const [open, setOpen] = useState<boolean>(false)
  const label = open ? 'Hide' : 'Show'
  return (
    <section className="card" data-x={title.length > 3 ? 'long' : 'short'}>
      {/* a comment inside JSX */}
      <h2 onClick={() => setOpen(o => !o)}>{title} - don't {label}</h2>
      <>
        {items.map((it, i) => <li key={i}>{it} &amp; {i < 2 ? <b>{i}</b> : null}</li>)}
      </>
      <input value={title} onChange={e => setOpen(e.target.value !== '')} disabled />
      <Generic<string> />
    </section>
  )
}

function Generic<T>() { return <div>{'<T>'}</div> }

const router = Router()
router.get('/health', (_req, res) => { res.json({ ok: true }) })

const app = express()
app.get('/files/:name', async (req, res) => {
  const name = req.params.name
  const full = path.join('/srv', name)
  exec(` + "`" + `cat ${full}` + "`" + `, (err, out) => res.type('text').send(out))
})
`

func TestJSMessyFile(t *testing.T) {
	got := run("src/messy.tsx", jsMessy)
	if sinks(got) != Command {
		t.Fatalf("sinks %b, want %b: %v", sinks(got), Command, got)
	}
	f := parseJS("src/messy.tsx", jsMessy)
	if f == nil || len(f.Classes) == 0 || f.Classes[0].Name != "Base" {
		t.Fatalf("class not read")
	}
	names := map[string]bool{}
	for _, s := range f.Top {
		if s.K == sDef {
			names[s.Fn.Name] = true
		}
	}
	for _, n := range []string{"Card", "Generic", "fnA", "q", "Log"} {
		if !names[n] {
			t.Errorf("function %s not read; have %v", n, names)
		}
	}
	m := 0
	for _, fn := range f.Classes[0].Fns {
		if fn.Name == "describe" && len(fn.Ann) == 1 && fn.Ann[0].Name == "Log" {
			m++
		}
	}
	if m != 1 {
		t.Errorf("decorated method not read")
	}
}

// Broken or hostile input must neither crash nor run for long.
func TestJSHostileInput(t *testing.T) {
	deep := strings.Repeat("(", 20000)
	cases := map[string]string{
		"a.js": deep, "b.ts": "class A { f( { `unterminated", "c.js": strings.Repeat("`${", 3000), "d.tsx": strings.Repeat("<div>", 5000),
		"e.js": "/* open", "f.js": strings.Repeat("{", 10000), "g.js": "x = " + strings.Repeat("(a = ", 3000) + "1" + strings.Repeat(")", 3000),
		"h.js": jsExpress + "app.get('/x', (req, res) => { let s = req.query.q" + strings.Repeat(" + req.query.q", 100000) + "; res.send(s) })\n",
		"i.js": jsExpress + "app.get('/x', (req, res) => { req" + strings.Repeat(".x()", 100000) + " })\n",
		"j.ts": strings.Repeat("let a: Array<", 3000) + "x", "k.jsx": "const a = <a b={" + strings.Repeat("<a b={", 2000), "l.js": "/re", "m.js": "'\\",
		"n.ts": strings.Repeat("a < b > (c) ;", 2000), "o.js": strings.Repeat("async (x) => ", 3000) + "x",
	}
	for n, src := range cases {
		start := time.Now()
		run(n, src)
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %s", n, d)
		}
	}
}

// A statement the parser cannot read is skipped; the rest of the file is
// still followed.
func TestJSRecovers(t *testing.T) {
	tail := jsExpress + "app.get('/x', (req, res) => res.redirect(req.query.u))\n"
	for _, src := range []string{
		"const a = <a b=c>don't {x}</a>\nconst k = 2\n" + tail,
		"const a = foo(@@@ {\n  bar(\n}\n" + tail,
		"x = y\n/foo/g.test(z)\nconst w = a\n/ 2\n" + tail,
	} {
		if got := run("a.jsx", src); sinks(got) != Redirect {
			t.Errorf("flow after a broken statement not found: %v\n%s", got, src)
		}
	}
	if f := parseJS("types/index.d.ts", "export declare function f(): void;"); f != nil {
		t.Errorf("declaration file read as code")
	}
}

func TestJSMore(t *testing.T) {
	runJSCases(t, []jsCase{
		{"validator check", jsRoute("  const validator = require('validator');\n  const id = req.query.id;\n  if (!validator.isInt(id)) { return res.sendStatus(400); }\n  require('child_process').exec('show ' + id);"), 0},
		{"validator unchecked", jsRoute("  const validator = require('validator');\n  const id = req.query.id;\n  if (validator.isInt(id)) { console.log('number'); }\n  require('child_process').exec('show ' + id);"), Command},
		{"isInteger check", jsRoute("  const n = req.query.n;\n  if (!Number.isInteger(n)) throw new Error('bad');\n  eval('f(' + n + ')');"), 0},
		{"dompurify", jsRoute("  const DOMPurify = require('isomorphic-dompurify');\n  res.send('<div>' + DOMPurify.sanitize(req.body.html) + '</div>');"), 0},
		{"shelljs", jsRoute("  const shell = require('shelljs');\n  shell.exec('git log ' + req.query.ref);"), Command},
		{"execa shell", jsRoute("  const { execa } = require('execa');\n  execa('git', ['log', req.query.ref], { shell: true });"), Command},
		{"execa args", jsRoute("  const { execa } = require('execa');\n  execa('git', ['log', req.query.ref]);"), 0},
		{"typeorm where text", jsRoute("  const { getRepository } = require('typeorm');\n  getRepository('User').createQueryBuilder('u').where(`u.name = '${req.query.n}'`).getMany();"), SQL},
		{"typeorm where bound", jsRoute("  const { getRepository } = require('typeorm');\n  getRepository('User').createQueryBuilder('u').where('u.name = :n', { n: req.query.n }).getMany();"), 0},
		{"hapi html", []string{"a.js", "const Hapi = require('@hapi/hapi');\nconst server = Hapi.server({});\nserver.route({ method: 'GET', path: '/x', handler: (request, h) => h.response('<p>' + request.query.q + '</p>') });\n"}, XSS},
		{"nest req", []string{"src/x.controller.ts", "import { Controller, Get, Req } from '@nestjs/common';\nimport { Request } from 'express';\n@Controller()\nexport class X {\n  @Get()\n  go(@Req() r: Request) {\n    return fetch(String(r.query.url));\n  }\n}\n"}, SSRF},
		{"aliased import", []string{
			"src/routes/a.js", "import express from 'express';\nimport { find as findUser } from '../lib/x';\nconst router = express.Router();\nrouter.get('/', (req, res) => findUser(req.query.id));\nexport default router;\n",
			"src/lib/x.js", "import { Pool } from 'pg';\nconst pool = new Pool();\nexport function find(id) {\n  return pool.query(`SELECT * FROM users WHERE id = ${id}`);\n}\n"}, SQL},
		{"exports object of arrows", []string{
			"app.js", jsExpress + "const svc = require('./svc');\napp.get('/x', (req, res) => svc.load(req.query.f));\n",
			"svc.js", "const fs = require('fs');\nconst load = (name) => fs.readFileSync(name, 'utf8');\nmodule.exports = { load };\n"}, Path},
		{"module exports function", []string{
			"app.js", jsExpress + "const run = require('./run');\napp.get('/x', (req, res) => run(req.query.c));\n",
			"run.js", "module.exports = function (c) {\n  require('child_process').execSync(c);\n};\n"}, Command},
		{"routes function given app", []string{
			"server.js", jsExpress + "require('./routes')(app);\n",
			"routes.js", "module.exports = (app) => {\n  app.get('/x', (req, res) => res.redirect(req.query.to));\n};\n"}, Redirect},
	})
}
