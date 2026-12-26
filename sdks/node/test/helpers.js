// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const http = require('node:http')
const crypto = require('node:crypto')

// FakeKestiro answers like the receiver in the Kestiro program.
class FakeKestiro {
  constructor(config = {}) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519')
    this.key = privateKey
    this.pub = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32)
    this.config = { format: 'kestiro-app-config/1', version: 1, app: 'app_test', mode: 'monitor', ...config }
    this.events = []
    this.waiting = new Set()
    this.token = `kapp1.app_test.s3.${this.pub.toString('hex')}`
  }

  seal(purpose, doc) {
    const b = Buffer.from(JSON.stringify(doc))
    return { payload: b.toString('base64'), key: 'test', sig: crypto.sign(null, Buffer.concat([Buffer.from(purpose + '\n'), b]), this.key).toString('base64') }
  }

  async start() {
    this.server = http.createServer((req, res) => {
      if (req.headers.authorization !== 'Bearer app_test.s3') return res.writeHead(401).end()
      const u = new URL(req.url, 'http://x')
      if (u.pathname === '/v1/app/events') {
        let s = ''
        req.on('data', (d) => (s += d))
        req.on('end', () => {
          this.events.push(...JSON.parse(s).events)
          res.end()
        })
        return
      }
      const answer = () => {
        this.waiting.delete(answer)
        if (!res.writableEnded) res.end(JSON.stringify({ config: this.seal('kestiro-app-config/1', this.config), rules: this.rules }))
      }
      if (u.searchParams.get('wait') === '0' || Number(u.searchParams.get('after')) < this.config.version) answer()
      else this.waiting.add(answer)
    })
    await new Promise((r) => this.server.listen(0, '127.0.0.1', r))
    this.url = 'http://127.0.0.1:' + this.server.address().port
    return this
  }

  set(change) {
    this.config = { ...this.config, ...change, version: this.config.version + 1 }
    for (const a of [...this.waiting]) a()
  }

  stop() {
    this.server.closeAllConnections()
    this.server.close()
  }
}

async function until(what, ok, ms = 5000) {
  const start = Date.now()
  while (!(await ok())) {
    if (Date.now() - start > ms) throw new Error('timed out waiting for ' + what)
    await new Promise((r) => setTimeout(r, 10))
  }
  return Date.now() - start
}

module.exports = { FakeKestiro, until }
