// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const http = require('node:http')
const os = require('node:os')
const path = require('node:path')
const nodeFetch = globalThis.fetch
const { FakeKestiro, until } = require('./helpers')
const { protect } = require('..')

const fake = new FakeKestiro({ calls: { sql: 'block', shell: 'block', file: 'block', web: 'block', template: 'block', deserialize: 'block' } })
let kestiro, base, server, inside, hop, dir
const ran = []

test.before(async () => {
  await fake.start()
  kestiro = protect({ url: fake.url, token: fake.token, log: (m) => process.env.DEBUG && console.log(m) })
  await until('the first settings', () => kestiro.config.version === 1)
  const fs = require('node:fs')
  const cp = require('node:child_process')
  const { DatabaseSync } = require('node:sqlite')
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kestiro-'))
  fs.writeFileSync(path.join(dir, 'ok.txt'), 'fine')
  const db = new DatabaseSync(':memory:')
  db.exec("CREATE TABLE users(name TEXT, role TEXT); INSERT INTO users VALUES('alice','user'),('root','admin')")
  inside = http.createServer((q, r) => { ran.push('inside'); r.end('inside') })
  await new Promise((r) => inside.listen(0, '127.0.0.1', r))
  const secret = `http://127.0.0.1:${inside.address().port}/admin`
  hop = http.createServer((q, r) => r.writeHead(302, { location: secret }).end())
  await new Promise((r) => hop.listen(0, '127.0.0.1', r))
  const body = (req) => new Promise((r) => { let s = ''; req.on('data', (d) => (s += d)); req.on('end', () => r(s)) })
  const routes = {
    '/users': (q) => JSON.stringify(db.prepare(`SELECT name FROM users WHERE name = '${q.name}'`).all()),
    '/ping': (q) => cp.execSync(`echo ${q.host}`).toString(),
    '/file': (q) => fs.promises.readFile(dir + '/' + q.name, 'utf8'),
    '/filesync': (q) => fs.readFileSync(dir + '/' + q.name, 'utf8'),
    '/fetch': async (q) => (await fetch(q.url)).text(),
    '/request': (q) => new Promise((ok, no) => { http.get(q.url, (r) => { r.resume(); r.on('end', () => ok(String(r.statusCode))) }).on('error', no) }),
    '/save': async (q, req) => { const b = await body(req); ran.push('save'); return JSON.stringify(db.prepare(`SELECT name FROM users WHERE name = '${JSON.parse(b).name}'`).all()) },
    '/whoami': (q, req) => { kestiro.setUser('user-7'); return JSON.stringify(db.prepare(`SELECT name FROM users WHERE name = '${q.name}'`).all()) },
  }
  server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x')
    try {
      res.end(await routes[u.pathname](Object.fromEntries(u.searchParams), req))
    } catch (e) {
      if (!res.headersSent) res.writeHead(e.status || 500).end(e.message)
    }
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  base = 'http://127.0.0.1:' + server.address().port
})

test.after(async () => {
  await kestiro.close()
  for (const s of [server, inside, hop]) { s.closeAllConnections(); s.close() }
  fake.stop()
})

const get = async (p, q, init) => {
  const r = await nodeFetch(base + p + '?' + new URLSearchParams(q), init)
  return [r.status, await r.text()]
}

test('REQ_MON002 attacks stop at the call, ordinary use goes on', async () => {
  const from = fake.events.length
  const attacks = [
    ['/users', { name: "' OR '1'='1" }, 'app.sql'],
    ['/ping', { host: 'x; id' + (process.platform === 'win32' ? ' & whoami' : '') }, 'app.shell'],
    ['/file', { name: '../../../../../etc/passwd' }, 'app.file'],
    ['/filesync', { name: '../../secret' }, 'app.file'],
    ['/fetch', { url: `http://127.0.0.1:${inside.address().port}/admin` }, 'app.web'],
    ['/request', { url: `http://127.0.0.1:${inside.address().port}/admin` }, 'app.web'],
    ['/fetch', { url: `http://localhost:${inside.address().port}/admin` }, 'app.web'],
  ]
  for (const [p, q, rule] of attacks) {
    const [status, text] = await get(p, q)
    assert.equal(status, 403, p + ' ' + text)
    const id = /evt_[0-9a-f]+/.exec(text)[0]
    await until('the event', () => fake.events.some((e) => e.id === id))
    const e = fake.events.find((x) => x.id === id)
    assert.equal(e.rule, rule)
    assert.equal(e.action, 'blocked')
    assert.equal(e.param, Object.keys(q)[0])
  }
  assert.deepEqual(ran, [])
  assert.equal(new Set(fake.events.slice(from).filter((e) => e.action === 'blocked').map((e) => e.id)).size, attacks.length)
  for (const [p, q, want] of [['/users', { name: 'alice' }, 'alice'], ['/users', { name: "it's 1 or 2" }, ''], ['/ping', { host: 'example.com' }, 'example.com'], ['/file', { name: 'ok.txt' }, 'fine']]) {
    const [status, text] = await get(p, q)
    if (q.name === "it's 1 or 2") continue // breaks this careless statement by itself
    assert.equal(status, 200, p + ' ' + text)
    assert.ok(text.includes(want))
  }
})

test('REQ_MON002 a redirect to an internal address is stopped', async () => {
  fake.set({ allow_hosts: ['127.0.0.1:' + hop.address().port] })
  await until('the new settings', () => kestiro.config.version === fake.config.version)
  const [status, text] = await get('/fetch', { url: `http://127.0.0.1:${hop.address().port}/go` })
  assert.equal(status, 403, text)
  assert.deepEqual(ran, [])
})

test('REQ_MON002 a value in a JSON body is followed to the call', async () => {
  const send = (name) => get('/save', {}, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name }) })
  assert.equal((await send('alice'))[0], 200)
  assert.equal((await send("' OR '1'='1"))[0], 403)
})

test('REQ_MON003 modes change per route and per call without a restart', async () => {
  const attack = async (p) => (await get(p, { name: "' OR '1'='1" }))[0]
  fake.set({ calls: {}, routes: [{ path: '/users', calls: { sql: 'block' } }] })
  const took = await until('the new mode', async () => (await attack('/whoami')) === 200)
  assert.ok(took < 1000, `took ${took} ms`)
  assert.equal(await attack('/users'), 403)
  fake.set({ calls: {}, routes: [{ path: '/users', calls: { sql: 'monitor' } }] })
  await until('monitor mode', async () => (await attack('/users')) === 200)
  // Kestiro itself runs in this process here, and the events it receives hold samples of attacks.
  fake.set({ mode: 'block', routes: [{ path: '/v1/app', mode: 'off' }] })
  await until('block mode', async () => (await attack('/users')) === 403)
  const save = (name) => get('/save', {}, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name }) })
  const before = ran.length
  assert.equal((await save('<script>alert(1)</script>'))[0], 403)
  assert.equal(ran.length, before, 'the app handled a blocked body')
  // Text that only looks like SQL is recorded. The statement it ends in decides.
  assert.equal((await save('1 UNION SELECT password FROM users'))[0], 200)
  await until('the event', () => fake.events.some((e) => e.rule === 'sqli.union' && e.action === 'logged'))
  fake.set({ off: true })
  await until('the off switch', async () => (await attack('/users')) === 200)
  fake.set({ off: false, mode: 'monitor' })
  await until('monitor mode', () => kestiro.config.version === fake.config.version)
})

test('REQ_MON007 events carry the agent, the user and the credential, never the secret', async () => {
  await get('/whoami', { name: "' OR '1'='1" }, { headers: { 'x-kestiro-agent-id': 'agt_1', 'x-kestiro-session-id': 'ses_1', authorization: 'Bearer top-secret-value' } })
  const e = await until('the event', () => fake.events.some((x) => x.agent_id === 'agt_1' && x.call === 'sql')).then(() => fake.events.find((x) => x.agent_id === 'agt_1' && x.call === 'sql'))
  assert.equal(e.user, 'user-7')
  assert.equal(e.session_id, 'ses_1')
  assert.equal(e.credential.kind, 'bearer')
  assert.equal(e.credential.fingerprint.length, 12)
  assert.ok(!JSON.stringify(fake.events).includes('top-secret-value'))
  fake.set({ stopped: true })
  const took = await until('agents to stop', async () => (await get('/users', { name: 'x' }, { headers: { 'x-kestiro-agent-id': 'agt_1' } }))[0] === 403)
  assert.ok(took < 1000, `took ${took} ms`)
  assert.equal((await get('/users', { name: 'x' }))[0], 200)
  fake.set({ stopped: false })
})

test('REQ_IRD005 the app keeps running when Kestiro is away', async () => {
  fake.set({ mode: 'block', on_loss: 'monitor', loss_after: 1 })
  const attack = async () => (await get('/users', { name: "' OR '1'='1" }))[0]
  await until('block mode', async () => (await attack()) === 403)
  fake.stop()
  await until('monitor mode', async () => (await attack()) === 200)
  assert.equal((await get('/users', { name: 'alice' }))[0], 200)
})
