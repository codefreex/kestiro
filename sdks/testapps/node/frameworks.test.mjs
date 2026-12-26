// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Real frameworks and drivers under attack and under ordinary use. Run it
// from an own folder, so that the packages do not land in the repository:
//   cp *.json *.mjs <folder> && cd <folder> && npm install && KESTIRO_SDK=<repo>/sdks/node npm test

import { createRequire } from 'node:module'
import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const require = createRequire(import.meta.url)
const sdk = process.env.KESTIRO_SDK
const { FakeKestiro, until } = require(path.join(sdk, 'test/helpers.js'))
const kestiro = require(sdk)

const fake = await new FakeKestiro().start()
const p = kestiro.protect({ url: fake.url, token: fake.token })
await until('the first settings', () => fake.waiting.size > 0)

// Loaded after the library, and through import, as many apps do.
const { default: pg } = await import('pg')
const { default: ejs } = await import('ejs')
const { default: axios } = await import('axios')
const { default: yaml } = await import('js-yaml')
const pug = require('pug')
const handlebars = require('handlebars')
const nunjucks = require('nunjucks')
const { PGlite } = await import('@electric-sql/pglite')
const { PGLiteSocketServer } = await import('@electric-sql/pglite-socket')

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kestiro-fw-'))
fs.writeFileSync(path.join(dir, 'ok.txt'), 'fine')
const db = await PGlite.create()
await db.exec(`CREATE TABLE items(id INT, name TEXT, secret TEXT); INSERT INTO items VALUES (1,'O''Brien & sons','s1'),(2,'select','s2')`)
const sock = new PGLiteSocketServer({ db, port: 0, host: '127.0.0.1' })
const dbPort = await new Promise((r) => { sock.addEventListener('listening', (e) => r(e.detail.port)); sock.start() })
const client = new pg.Client({ host: '127.0.0.1', port: dbPort, user: 'postgres', database: 'postgres', password: 'x' })
await client.connect()
const inside = http.createServer((q, s) => s.end('internal')).listen(0, '127.0.0.1')

// What a careless app does with a request value.
const work = {
  sql: async (v) => JSON.stringify((await client.query(`SELECT name FROM items WHERE name = '${v}'`)).rows),
  bound: async (v) => JSON.stringify((await client.query('SELECT name FROM items WHERE name = $1', [v])).rows),
  file: async (v) => fs.promises.readFile(path.join(dir, v), 'utf8'),
  web: async (v) => (await axios.get(v)).data,
  ejs: async (v) => ejs.render('Hello ' + v),
  pug: async (v) => pug.render('p ' + v),
  handlebars: async (v) => handlebars.compile('Hello ' + v)({}),
  nunjucks: async (v) => nunjucks.renderString('Hello ' + v, {}),
  yaml: async (v) => JSON.stringify(yaml.load(v)),
}
const attacks = {
  sql: "' UNION SELECT secret FROM items --",
  file: '../../../../../../../../etc/passwd',
  web: () => `http://127.0.0.1:${inside.address().port}/admin`,
  ejs: '<%= process.mainModule.require("child_process") %>',
  pug: '#{global.process.version}',
  handlebars: '{{#with "s" as |string|}}{{lookup string "constructor"}}{{/with}}',
  nunjucks: '{{ range.constructor("return process")() }}',
  yaml: '!!js/function "function(){ return 1 }"',
}
const ordinary = {
  sql: 'select', bound: "O'Brien & sons", file: 'ok.txt', ejs: 'Anna {1} 50%', pug: 'Anna', handlebars: 'Anna', nunjucks: 'Anna { 3 }', yaml: 'name: Anna',
}

const apps = {
  async express() {
    const { default: express } = await import('express')
    const app = express()
    app.use(express.json())
    app.post('/:kind', async (req, res) => res.send(await work[req.params.kind](req.body.v)))
    return http.createServer(app)
  },
  async fastify() {
    const { default: fastify } = await import('fastify')
    const app = fastify()
    await app.register(kestiro.fastify)
    app.post('/:kind', async (req) => work[req.params.kind](req.body.v))
    await app.ready()
    return app.server
  },
  async nest() {
    await import('reflect-metadata')
    const { Module, Controller, Post, Body, Param } = require('@nestjs/common')
    const { NestFactory } = require('@nestjs/core')
    class Work { run(kind, body) { return work[kind](body.v) } }
    Post(':kind')(Work.prototype, 'run', Object.getOwnPropertyDescriptor(Work.prototype, 'run'))
    Param('kind')(Work.prototype, 'run', 0)
    Body()(Work.prototype, 'run', 1)
    Reflect.defineMetadata('design:paramtypes', [String, Object], Work.prototype, 'run')
    Controller()(Work)
    class App {}
    Module({ controllers: [Work] })(App)
    const app = await NestFactory.create(App, { logger: false })
    await app.init()
    return app.getHttpServer()
  },
}

for (const [name, make] of Object.entries(apps)) {
  test(`REQ_MON002 ${name}: attacks stop at the call, ordinary use goes on`, async () => {
    const server = await make()
    if (!server.listening) await new Promise((r) => server.listen(0, '127.0.0.1', r))
    const base = `http://127.0.0.1:${server.address().port}`
    const send = async (kind, v) => {
      const r = await fetch(`${base}/${kind}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ v }) })
      return [r.status, await r.text()]
    }
    const calls = { sql: 'block', file: 'block', web: 'block', template: 'block', deserialize: 'block' }
    const version = fake.config.version
    fake.set({ mode: 'monitor', calls })
    await until('block mode', () => p.config.version > version)
    try {
      for (const [kind, v] of Object.entries(attacks)) {
        const [status, body] = await send(kind, typeof v === 'function' ? v() : v)
        assert.equal(status, 403, `${kind}: ${status} ${body.slice(0, 200)}`)
      }
      for (const [kind, v] of Object.entries(ordinary)) {
        const [status, body] = await send(kind, v)
        assert.ok(status === 200 || status === 201, `${kind} with ordinary use: ${status} ${body.slice(0, 300)}`)
      }
      // Watch only: the same attack reaches the database and is recorded.
      fake.set({ calls: {} })
      await until('watch only', () => !p.config.calls?.sql)
      const [status, body] = await send('sql', attacks.sql)
      assert.ok(status < 300 && body.includes('s1'), `${status} ${body}`)
    } finally {
      server.closeAllConnections?.()
      server.close()
    }
  })
}

test('REQ_MON002 Next.js: attacks stop at the call, ordinary use goes on', { timeout: 280_000 }, async () => {
  const { default: next } = await import('next')
  const site = path.join(import.meta.dirname, 'site')
  fs.rmSync(site, { recursive: true, force: true })
  fs.mkdirSync(path.join(site, 'app/file'), { recursive: true })
  fs.writeFileSync(path.join(site, 'app/layout.js'), 'export default function L({ children }) { return <html><body>{children}</body></html> }')
  fs.writeFileSync(path.join(site, 'app/page.js'), 'export default function P() { return <p>home</p> }')
  fs.writeFileSync(path.join(site, 'app/file/route.js'), `import fs from 'node:fs'
export const dynamic = 'force-dynamic'
export async function POST(req) { const { v } = await req.json(); return new Response(fs.readFileSync(${JSON.stringify(dir)} + '/' + v)) }`)
  process.env.NEXT_TELEMETRY_DISABLED = '1'
  const app = next({ dev: true, dir: site, quiet: true })
  await app.prepare()
  const handle = app.getRequestHandler()
  const server = http.createServer((q, s) => handle(q, s)).listen(0, '127.0.0.1')
  const send = async (v) => (await fetch(`http://127.0.0.1:${server.address().port}/file`, { method: 'POST', body: JSON.stringify({ v }) })).status
  try {
    const version = fake.config.version
    fake.set({ mode: 'monitor', calls: { file: 'block' } })
    await until('block mode', () => p.config.version > version)
    assert.equal(await send('ok.txt'), 200)
    assert.equal(await send(attacks.file), 403)
    assert.equal(await send('ok.txt'), 200)
  } finally {
    server.closeAllConnections()
    server.close()
    await app.close?.()
  }
})

test.after(async () => {
  await client.end().catch(() => {})
  await sock.stop().catch(() => {})
  inside.close()
  fake.stop()
  fs.rmSync(dir, { recursive: true, force: true })
  setTimeout(() => process.exit(), 1000).unref()
})
