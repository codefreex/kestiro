// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const http = require('node:http')
const path = require('node:path')
const { spawn } = require('node:child_process')
const { FakeKestiro, until } = require('./helpers')

// An app that catches nothing. Without care, one refused request would end
// it, and the library would be a way to take the app down.
const app = `
const fs = require('node:fs'), http = require('node:http')
const read = (q) => fs.readFileSync(__dirname + '/' + q.get('f'))
http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x'), q = u.searchParams
  if (u.pathname === '/sync') { read(q); res.end('ok') }
  if (u.pathname === '/timer') setTimeout(() => { read(q); res.end('ok') }, 5)
  if (u.pathname === '/promise') Promise.resolve().then(() => { read(q); res.end('ok') })
  if (u.pathname === '/wrapped') Promise.resolve().then(() => { try { read(q) } catch (e) { throw new Error('driver', { cause: e }) } res.end('ok') })
  if (u.pathname === '/half') { res.write('half'); setTimeout(() => { read(q); res.end('ok') }, 5) }
  if (u.pathname === '/own') { try { read(q); res.end('ok') } catch { res.writeHead(500, { 'content-length': 5 }); res.write('oh'); res.end('no!') } }
  if (u.pathname === '/late') { try { read(q); res.end('ok') } catch { res.statusCode = 500; res.setHeader('content-length', 5); res.end('oh no') } }
  if (u.pathname === '/bug') setTimeout(() => { throw new Error('the app has a bug') }, 5)
}).listen(process.env.PORT, '127.0.0.1')
`

const port = () => new Promise((r) => { const s = http.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)) }) })

test('REQ_MON002 a refused request never takes the app down', async () => {
  const fake = await new FakeKestiro({ calls: { file: 'block' } }).start()
  const p = await port()
  const child = spawn(process.execPath, ['--require', path.join(__dirname, '..', 'register.js'), '-e', app], {
    env: { ...process.env, PORT: p, KESTIRO_APP_URL: fake.url, KESTIRO_APP_TOKEN: fake.token }, stdio: ['ignore', 'ignore', 'pipe'], cwd: path.join(__dirname, '..'),
  })
  let out = ''
  let code
  child.stderr.on('data', (d) => (out += d))
  child.on('exit', (c) => (code = c))
  const get = (u) => new Promise((r) => http.get(`http://127.0.0.1:${p}${u}`, (m) => { let b = ''; m.on('data', (d) => (b += d)); m.on('end', () => r(m.statusCode)); m.on('error', () => r('cut off')) }).on('error', () => r(0)))
  const attack = encodeURIComponent('../../../../../../etc/hosts')
  try {
    await until('the settings', () => fake.waiting.size > 0)
    await until('the app', async () => (await get('/sync?f=package.json')) === 200)
    for (const route of ['/sync', '/timer', '/promise', '/wrapped', '/own', '/late']) {
      assert.equal(await get(`${route}?f=${attack}`), 403, route)
      assert.equal(await get(`${route}?f=package.json`), 200, route + ' with ordinary use')
    }
    assert.equal(await get(`/half?f=${attack}`), 'cut off')
    assert.equal(await get('/sync?f=package.json'), 200)
    assert.equal(code, undefined)
  } finally {
    child.kill()
    fake.stop()
  }
  assert.equal(out.includes('KestiroBlocked'), false, out)
})

test("REQ_MON002 an app's own errors still behave as without the library", async () => {
  const p = await port()
  const child = spawn(process.execPath, ['--require', path.join(__dirname, '..', 'register.js'), '-e', app], { env: { ...process.env, PORT: p }, stdio: ['ignore', 'ignore', 'pipe'] })
  let out = ''
  child.stderr.on('data', (d) => (out += d))
  const ended = new Promise((r) => child.on('exit', r))
  await until('the app', () => new Promise((r) => http.get(`http://127.0.0.1:${p}/none`, () => r(true)).on('error', () => r(false)).setTimeout(200, function () { this.destroy(); r(true) })))
  http.get(`http://127.0.0.1:${p}/bug`).on('error', () => {})
  assert.equal(await ended, 1)
  assert.match(out, /the app has a bug/)
})
