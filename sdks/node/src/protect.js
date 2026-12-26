// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const { AsyncLocalStorage } = require('node:async_hooks')
const crypto = require('node:crypto')
const fs = require('node:fs')
const http = require('node:http')
const https = require('node:https')
const path = require('node:path')
const { Rules, lower, clip, hostFrom } = require('./rules')
const { Config, CONFIG_FORMAT, openConfig, openRules, parseToken } = require('./config')

const VERSION = require('../package.json').version

// Only Kestiro can sign rule updates.
const RELEASE_KEY = 'gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4='

const HIDDEN = ['pass', 'secret', 'token', 'key', 'auth', 'card', 'cvv', 'ssn', 'pin']

// The library talks to Kestiro with the functions as they were before the
// hooks were added.
const real = { httpRequest: http.request, httpsRequest: https.request, readFileSync: fs.readFileSync, writeFileSync: fs.writeFileSync, renameSync: fs.renameSync, mkdirSync: fs.mkdirSync }

// KestiroBlocked is thrown by a dangerous call that must not happen. Web
// frameworks read its status and answer 403.
class KestiroBlocked extends Error {
  constructor(event) {
    super('This request was blocked. Reference: ' + event.id)
    this.name = 'KestiroBlocked'
    this.code = 'KESTIRO_BLOCKED'
    this.status = this.statusCode = 403
    this.expose = true
    Object.defineProperty(this, 'event', { value: event, enumerable: false })
  }
}

const fingerprint = (s) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 12)

function parseCookies(header) {
  const out = []
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out.push([part.slice(0, i).trim(), part.slice(i + 1).trim().replace(/^"|"$/g, '')])
  }
  return out
}

// credentialOf says which credential a request used, never the credential.
function credentialOf(headers, cookies) {
  const a = headers.authorization
  if (a) {
    const i = a.indexOf(' ')
    const kind = lower(i < 0 ? a : a.slice(0, i))
    const v = i < 0 ? '' : a.slice(i + 1).trim()
    if (kind === 'bearer') {
      const c = { kind, fingerprint: fingerprint(v) }
      const p = v.split('.')
      if (p.length === 3) {
        try {
          const sub = JSON.parse(Buffer.from(p[1], 'base64url').toString('utf8')).sub
          if (typeof sub === 'string') c.subject = clip(sub, 100)
        } catch {
          // Not a readable token: the fingerprint is enough.
        }
      }
      return c
    }
    if (kind === 'basic') return { kind, subject: clip(Buffer.from(v, 'base64').toString('utf8').split(':')[0], 100) }
    return { kind: clip(kind, 20), fingerprint: fingerprint(a) }
  }
  for (const h of ['x-api-key', 'api-key', 'x-auth-token']) if (headers[h]) return { kind: 'api_key', fingerprint: fingerprint(String(headers[h])) }
  for (const [name, v] of cookies) {
    const n = lower(name)
    if (n.includes('sess') || n.includes('auth') || n.includes('token') || n === 'sid' || n.endsWith('.sid')) return { kind: 'session', fingerprint: fingerprint(v) }
  }
  return undefined
}

function walkJSON(v, name, depth, add) {
  if (depth > 32) return
  if (typeof v === 'string') add('json', name, v)
  else if (Array.isArray(v)) for (const x of v) walkJSON(x, name, depth + 1, add)
  else if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) {
      add('query_name', k, k)
      walkJSON(x, name ? name + '.' + k : k, depth + 1, add)
    }
  }
}

function formInputs(where, s, add) {
  for (const [k, v] of new URLSearchParams(s)) {
    add('query_name', k, k)
    add(where, k, v)
  }
}

function multipartInputs(body, boundary, add) {
  const text = body.toString('latin1')
  const utf8 = (s) => Buffer.from(s, 'latin1').toString('utf8')
  for (const part of text.split('--' + boundary).slice(1, 201)) {
    const i = part.indexOf('\r\n\r\n')
    if (i < 0) continue
    const head = part.slice(0, i)
    const name = utf8(/[;\s]name="([^"]*)"/i.exec(head)?.[1] || '')
    const file = /filename="((?:[^"\\]|\\.)*)"/i.exec(head) || /filename\*=(?:utf-8'')?([^;\r\n]+)/i.exec(head)
    if (file) add('multipart_filename', name, utf8(file[1]))
    else add('multipart', name, utf8(part.slice(i + 4, i + 4 + 65536).replace(/\r\n$/, '')))
  }
}

function bodyInputs(headers, body, add) {
  if (!body.length) return
  const type = String(headers['content-type'] || '')
  const ct = lower(type.split(';')[0].trim())
  const json = (s) => {
    try {
      walkJSON(JSON.parse(s), '', 0, add)
      return true
    } catch {
      return false
    }
  }
  if (ct === 'application/x-www-form-urlencoded') formInputs('form', body.toString('utf8'), add)
  else if (ct === 'application/json' || ct.endsWith('+json')) {
    const s = body.toString('utf8')
    if (!json(s)) add('body', '', s)
  } else if (ct.startsWith('multipart/')) {
    const b = /boundary="?([^";]+)"?/i.exec(type)
    if (b) multipartInputs(body, b[1], add)
  } else if (!body.includes(0)) {
    const s = body.toString('utf8')
    if (!(/^\s*[[{]/.test(s) && json(s))) add('body', '', s)
  }
}

class Protector {
  constructor(o = {}) {
    const env = process.env
    this.o = {
      url: (o.url || env.KESTIRO_APP_URL || '').replace(/\/+$/, ''),
      token: o.token || env.KESTIRO_APP_TOKEN || '',
      mode: o.mode || env.KESTIRO_APP_MODE || 'monitor',
      cacheFile: o.cacheFile || env.KESTIRO_APP_CACHE || '',
      log: o.log || (() => {}),
      onEvent: o.onEvent,
    }
    this.keys = (o.ruleKeys || [RELEASE_KEY]).map((k) => (Buffer.isBuffer(k) ? k : Buffer.from(k, 'base64')))
    this.off = lower(env.KESTIRO_APP_PROTECT || '') === 'off'
    this.rules = new Rules(require('./rules.json'))
    this.config = new Config({ format: CONFIG_FORMAT, mode: this.o.mode })
    this.requests = new AsyncLocalStorage()
    this.queue = []
    this.counts = { requests: 0, calls: 0, blocked: 0, micros: 0, dropped: 0 }
    this.lastOK = Date.now()
    this.closed = false
    if (this.off || !this.o.token) return
    this.token = parseToken(this.o.token)
    if (!this.o.url) throw new Error('set KESTIRO_APP_URL to the address Kestiro listens on')
    this.loadCache()
    this.requests.exit(() => {
      this.following = this.follow()
      this.timer = setInterval(() => this.flush(), 500)
      this.timer.unref()
    })
  }

  // close sends what is left and stops the background work.
  async close() {
    this.closed = true
    clearInterval(this.timer)
    clearTimeout(this.retry)
    this.waiting?.destroy()
    if (this.token) await this.flush(true)
  }

  loadCache() {
    if (!this.o.cacheFile) return
    let a
    try {
      a = JSON.parse(real.readFileSync(this.o.cacheFile, 'utf8'))
    } catch {
      return // nothing saved yet
    }
    try {
      this.apply(a)
      this.kept = a
    } catch (e) {
      this.o.log('kestiro: the saved settings were not used: ' + e.message)
    }
  }

  // apply checks and takes over new settings and rules. An older version is
  // never accepted.
  apply(a) {
    const rules = a.rules && openRules(a.rules, this.keys)
    const config = a.config && openConfig(a.config, this.token.key)
    if (config && config.app && config.app !== this.token.id) throw new Error('the settings are for another app')
    if (rules && rules.version > this.rules.version) this.rules = rules
    if (config && config.version >= this.config.version) this.config = config
  }

  send(method, target, body, timeout) {
    return new Promise((resolve, reject) => {
      const u = new URL(this.o.url + target)
      const headers = { authorization: `Bearer ${this.token.id}.${this.token.secret}`, 'kestiro-library': 'node/' + VERSION }
      if (body) Object.assign(headers, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
      const req = (u.protocol === 'https:' ? real.httpsRequest : real.httpRequest)(u, { method, headers, agent: false, timeout }, (res) => {
        const parts = []
        res.on('data', (d) => parts.push(d))
        res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(parts).toString('utf8') }))
        res.on('error', reject)
      })
      req.on('timeout', () => req.destroy(new Error('no answer in time')))
      req.on('error', reject)
      // Waiting for settings must not keep a finished program running.
      if (method === 'GET') {
        req.on('socket', (s) => s.unref())
        this.waiting = req
      }
      req.end(body)
    })
  }

  // follow keeps one waiting request open to Kestiro, so a new mode or Stop
  // agents arrives at once.
  async follow() {
    let wait = 1000
    let first = true
    const kept = this.kept || {}
    while (!this.closed) {
      try {
        const q = first ? 'after=0&wait=0' : `after=${this.config.version}&wait=25`
        const r = await this.send('GET', `/v1/app/config?${q}&rules_after=${this.rules.version}`, null, 40000)
        if (r.status === 200) {
          const a = JSON.parse(r.text)
          this.apply(a)
          if (a.config) kept.config = a.config
          if (a.rules) kept.rules = a.rules
          this.saveCache(kept)
        } else if (r.status !== 204) throw new Error('answer ' + r.status)
        first = false
        wait = 1000
        this.lastOK = Date.now()
      } catch (e) {
        if (this.closed) return
        this.o.log('kestiro: could not read the settings: ' + e.message)
        await new Promise((done) => {
          this.retry = setTimeout(done, wait)
          this.retry.unref()
        })
        wait = Math.min(2 * wait, 15000)
      }
    }
  }

  saveCache(a) {
    if (!this.o.cacheFile) return
    try {
      real.mkdirSync(path.dirname(this.o.cacheFile), { recursive: true, mode: 0o700 })
      real.writeFileSync(this.o.cacheFile + '.new', JSON.stringify(a), { mode: 0o600 })
      real.renameSync(this.o.cacheFile + '.new', this.o.cacheFile)
    } catch (e) {
      this.o.log('kestiro: the settings could not be saved: ' + e.message)
    }
  }

  // flush posts events in small batches. Events wait in memory while Kestiro
  // is away; when the queue is full, new ones are counted and dropped.
  async flush(last) {
    if (this.sending && !last) return
    const stats = last || Date.now() - (this.lastStats || 0) > 15000
    if (!this.queue.length && !stats) return
    this.sending = true
    const events = this.queue.slice(0, 200)
    const { counts: c } = this
    const body = JSON.stringify({ library: 'node/' + VERSION, pid: process.pid, program: path.basename(process.argv[1] || process.title), dropped: c.dropped, requests: c.requests, calls: c.calls, blocked: c.blocked, micros: Math.round(c.micros), events })
    try {
      const r = await this.requests.exit(() => this.send('POST', '/v1/app/events', body, 5000))
      if (r.status < 500) {
        this.queue.splice(0, events.length)
        this.lastStats = Date.now()
      }
    } catch {
      // Kestiro is away: try again on the next turn.
    }
    this.sending = false
  }

  // lost reports that blocking falls back to monitoring because Kestiro has
  // been away longer than the customer allows.
  lost() {
    return !!this.token && this.config.on_loss === 'monitor' && Date.now() - this.lastOK > (this.config.loss_after > 0 ? this.config.loss_after : 60) * 1000
  }

  stopped() {
    return this.config.stopped
  }

  // decide records hits and returns the event of the first one that blocks.
  decide(rq, call, hits) {
    let stop = null
    const lost = this.lost()
    for (const h of hits) {
      const mode = h.tempRule ? (this.config.off ? 'off' : h.monitorOnly ? 'monitor' : 'block') : this.config.modeFor(rq.method, rq.path, call, h.rule, h.category)
      if (mode === 'off') continue
      const block = mode === 'block' && !h.monitorOnly && !lost
      const hidden = HIDDEN.some((s) => lower(h.name).includes(s))
      const e = {
        id: 'evt_' + crypto.randomBytes(9).toString('hex'), at: new Date().toISOString(), rule: h.rule, category: h.category, severity: h.severity, title: h.title,
        action: block ? 'blocked' : 'logged', mode, call: call || undefined, method: rq.method, host: rq.host, path: rq.path, where: h.where, param: h.name,
        sample: hidden ? '[hidden]' : h.sample, client_ip: rq.clientIP, user_agent: rq.userAgent, agent_id: rq.agentID, session_id: rq.sessionID,
        user: rq.user, credential: rq.credential, request_id: rq.id, temp_rule: h.tempRule,
      }
      if (block) stop ||= e
      // One request often opens the same file or sends the same statement
      // twice. That is one event.
      const same = [h.rule, h.where, h.name, h.sample].join('\n')
      if (rq.seen.has(same)) {
        if (block && stop === e) stop = rq.seen.get(same)
        continue
      }
      rq.seen.set(same, e)
      if (block) this.counts.blocked++
      this.o.onEvent?.(e)
      if (this.token) {
        if (this.queue.length < 1000) this.queue.push(e)
        else this.counts.dropped++
        if (block) setImmediate(() => this.flush())
      }
    }
    return stop
  }

  // check looks at one dangerous call made while a request is handled. It
  // throws KestiroBlocked when the call must not happen. A call that belongs
  // to no request is not checked.
  check(call) {
    const rq = this.requests.getStore()
    if (!rq || this.off || this.config.off) return
    const start = process.hrtime.bigint()
    let stop = null
    try {
      const h = this.rules.checkCall(rq.all(), { ...call, allow_hosts: this.config.allow_hosts })
      if (h) stop = this.decide(rq, call.kind, [h])
    } catch (e) {
      // A fault in this library must never break the app.
      this.o.log('kestiro: a check failed: ' + e.message)
    }
    this.counts.calls++
    this.counts.micros += Number(process.hrtime.bigint() - start) / 1000
    if (stop) {
      if (rq.res) answerFor(rq, stop)
      const err = new KestiroBlocked(stop)
      // Lets the last safety net answer when the app does not catch it.
      Object.defineProperty(err, 'refuse', { value: () => writeBlocked(rq.req, rq.res, stop), enumerable: false })
      throw err
    }
  }

  // chosen reports whether a request value named the host.
  chosen(host) {
    const rq = this.requests.getStore()
    return !!rq && rq.all().some((x) => hostFrom(lower(x.value), lower(host)))
  }

  setUser(user) {
    const rq = this.requests.getStore()
    if (rq) rq.user = clip(String(user), 200)
  }

  // handle checks one request of a Node web server and calls next inside the
  // request's own context, which every later call can see.
  handle(req, res, next) {
    if (this.off || this.config.off || req.kestiro) return next()
    const start = process.hrtime.bigint()
    let rq
    let stop = null
    try {
      rq = this.open(req)
      if (rq.agentID && (this.config.stopped || this.config.stopped_agents.includes(rq.agentID))) {
        res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', connection: 'close' })
        res.end('Stop agents is on. This agent\'s request was not run.')
        return undefined
      }
      stop = this.scan(rq, rq.inputs)
    } catch (e) {
      this.o.log('kestiro: a check failed: ' + e.message)
      return next()
    }
    this.counts.requests++
    this.counts.micros += Number(process.hrtime.bigint() - start) / 1000
    if (stop) return writeBlocked(req, res, stop)
    this.tapBody(req, res, rq)
    rq.req = req
    rq.res = res
    return this.requests.run(rq, next)
  }

  scan(rq, inputs) {
    return this.decide(rq, '', [...this.config.matchTemp(this.rules, rq.method, rq.path, inputs), ...this.rules.scanRequest(inputs)])
  }

  open(req) {
    const h = req.headers
    const target = req.url || '/'
    const i = target.indexOf('?')
    const rawPath = (i < 0 ? target : target.slice(0, i)).replace(/^[a-z]+:\/\/[^/]*/i, '') || '/'
    let p = rawPath
    try {
      p = decodeURIComponent(rawPath)
    } catch {
      // Keep the path as sent.
    }
    const cookies = parseCookies(h.cookie)
    const inputs = []
    const add = (where, name, value) => {
      if (value && inputs.length < 2000) inputs.push({ where, name, value: String(value) })
    }
    add('path', '', rawPath)
    if (i >= 0) formInputs('query', target.slice(i + 1), add)
    for (const [k, v] of cookies) add('cookie', k, v)
    for (const [k, v] of Object.entries(h)) {
      if (k === 'cookie' || k === 'authorization' || k === 'proxy-authorization') continue
      for (const x of Array.isArray(v) ? v : [v]) add('header', k, x)
    }
    const rq = {
      id: h['x-request-id'] || '', method: req.method || 'GET', host: h.host || h[':authority'] || '', path: p, clientIP: req.socket?.remoteAddress || '',
      userAgent: clip(h['user-agent'] || '', 300), agentID: h['x-kestiro-agent-id'] || '', sessionID: h['x-kestiro-session-id'] || '',
      credential: credentialOf(h, cookies), inputs, seen: new Map(), extra: [], parts: [], size: 0, headers: h,
      // all returns the inputs, with those of the body that arrived so far.
      all() {
        if (this.parts.length && this.read !== this.size) {
          this.read = this.size
          this.bodyInputs = []
          bodyInputs(this.headers, Buffer.concat(this.parts), (where, name, value) => {
            if (value && this.bodyInputs.length < 2000) this.bodyInputs.push({ where, name, value })
          })
        }
        return this.bodyInputs || this.extra.length ? this.inputs.concat(this.bodyInputs || [], this.extra) : this.inputs
      },
    }
    Object.defineProperty(req, 'kestiro', { value: rq, enumerable: false })
    return rq
  }

  // tapBody keeps a copy of the first part of the body as it arrives. When
  // the last part is in, the request rules read it before the app sees the
  // end of the body, so the app never handles a request that is blocked.
  tapBody(req, res, rq) {
    if (typeof req.push !== 'function' || req.complete && !req.readableLength && !req.headers['transfer-encoding'] && !(req.headers['content-length'] > 0)) return
    const max = this.config.max_body > 0 ? this.config.max_body : 1 << 20
    const push = req.push
    let done = false
    req.push = (chunk, encoding) => {
      if (done) return push.call(req, chunk, encoding)
      if (chunk !== null) {
        if (rq.size < max) {
          const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding)
          rq.parts.push(Buffer.from(b.subarray(0, max - rq.size)))
          rq.size += Math.min(b.length, max - rq.size)
        }
        return push.call(req, chunk, encoding)
      }
      done = true
      let stop = null
      try {
        rq.all()
        if (rq.bodyInputs) stop = this.scan(rq, rq.bodyInputs)
      } catch (e) {
        this.o.log('kestiro: a check failed: ' + e.message)
      }
      if (!stop) return push.call(req, null)
      // The app is still waiting for the end of the body. It gets the end of
      // the connection instead, after the answer is out.
      res.once('finish', () => req.destroy())
      writeBlocked(req, res, stop)
      return false
    }
  }
}

function writeBlocked(req, res, e) {
  if (res.headersSent) {
    // Part of the normal answer is out already. It must not look complete.
    if (!res.writableEnded) res.destroy?.()
    return
  }
  // The app may have prepared an answer of its own by now.
  for (const name of ['content-length', 'content-encoding', 'transfer-encoding', 'etag', 'last-modified']) res.removeHeader(name)
  const html = String(req.headers.accept || '').includes('text/html')
  const headers = { 'cache-control': 'no-store', 'content-type': html ? 'text/html; charset=utf-8' : 'application/json' }
  if (req.httpVersionMajor < 2) headers.connection = 'close'
  res.writeHead(403, headers)
  res.end(html
    ? `<!doctype html><title>Request blocked</title><h1>Request blocked</h1><p>This request looked like an attack, so it was stopped. Reference: ${e.id}</p>`
    : JSON.stringify({ error: 'This request was blocked.', reference: e.id }))
}

// answerFor makes sure the visitor learns that the request was blocked. A
// framework that does not know the refusal answers "server error", which
// would look like a fault of the app.
function answerFor(rq, stop) {
  if (rq.answering) return
  rq.answering = true
  const { req, res } = rq
  let state = ''
  for (const name of ['writeHead', 'write', 'end']) {
    const was = res[name]
    res[name] = function (...args) {
      if (state === 'done') {
        const cb = args.find((a) => typeof a === 'function')
        if (cb) process.nextTick(cb)
        return name === 'write' ? true : res
      }
      const status = name === 'writeHead' ? args[0] : res.statusCode
      if (state || res.headersSent || !(status >= 500 || (status === 403 && bareError(res)))) return was.apply(res, args)
      state = 'ours'
      writeBlocked(req, res, stop)
      state = 'done'
      return name === 'write' ? true : res
    }
  }
}

// bareError recognises the page that Express and Connect write when the app
// has no error page of its own.
function bareError(res) {
  return res.getHeader('content-security-policy') === "default-src 'none'" && res.getHeader('x-content-type-options') === 'nosniff'
}

// blockedBy finds the refusal behind an error that a driver or framework may
// have wrapped.
function blockedBy(e) {
  for (let i = 0; e && typeof e === 'object' && i < 5; i++, e = e.cause) if (e instanceof KestiroBlocked) return e
  return null
}

module.exports = { Protector, blockedBy, KestiroBlocked, writeBlocked, VERSION }
