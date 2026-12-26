// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

// The hooks sit in front of the calls an attacker wants to reach: database
// drivers, child_process, fs, outgoing requests, template engines and
// deserialisers. Each one asks Protector.check first.

const Module = require('node:module')
const path = require('node:path')
const { fileURLToPath } = require('node:url')
const { lower } = require('./rules')
const { blockedBy } = require('./protect')

const done = Symbol('kestiro')

// wrap replaces target[name] once and keeps its properties and name.
function wrap(target, name, make) {
  const fn = target?.[name]
  if (typeof fn !== 'function' || fn[done]) return
  const w = make(fn)
  Object.defineProperties(w, { name: { value: fn.name, configurable: true }, length: { value: fn.length, configurable: true } })
  for (const k of Reflect.ownKeys(fn)) {
    if (!['name', 'length', 'prototype', 'arguments', 'caller'].includes(k)) Object.defineProperty(w, k, Object.getOwnPropertyDescriptor(fn, k))
  }
  if (fn.prototype) w.prototype = fn.prototype
  w[done] = true
  try {
    target[name] = w
  } catch {
    Object.defineProperty(target, name, { value: w, configurable: true, writable: true, enumerable: true })
  }
}

module.exports = function install(p) {
  // One call may use another inside (exec uses execFile uses spawn). Only
  // the outer one is checked.
  let depth = 0
  const outer = (fn, self, args) => {
    depth++
    try {
      return fn.apply(self, args)
    } finally {
      depth--
    }
  }
  const active = () => depth === 0 && p.requests.getStore() !== undefined

  // An app that does not expect a refusal must not go down because of it.
  // The request gets its 403, and everything else is left as it was: other
  // errors still reach the app's own listeners, or end the process as Node
  // does without them.
  const caught = (fn) => {
    try {
      return fn()
    } catch (e) {
      const b = blockedBy(e)
      if (!b?.refuse) throw e
      b.refuse()
    }
  }
  if (!process.emit[done]) {
    const emit = process.emit
    const patched = function (event, reason) {
      if (event === 'uncaughtException' || event === 'unhandledRejection') {
        const b = blockedBy(reason)
        if (b?.refuse) {
          b.refuse()
          return true
        }
      }
      return emit.apply(this, arguments)
    }
    patched[done] = true
    process.emit = patched
  }

  // ------------------------------------------------------------ web server
  for (const m of [require('node:http'), require('node:https')]) {
    const emit = m.Server.prototype.emit
    if (emit[done]) continue
    const patched = function (event, req, res) {
      if (event !== 'request' || !req || !res) return emit.apply(this, arguments)
      let answered = false
      caught(() => p.handle(req, res, () => {
        answered = emit.apply(this, arguments)
      }))
      return answered || true
    }
    patched[done] = true
    m.Server.prototype.emit = patched
  }
  const http2 = require('node:http2')
  for (const name of ['createServer', 'createSecureServer']) {
    wrap(http2, name, (fn) => function (...args) {
      const s = fn.apply(this, args)
      const emit = s.emit
      s.emit = function (event, req, res) {
        if (event !== 'request' || !req || !res) return emit.apply(this, arguments)
        caught(() => p.handle(req, res, () => emit.apply(this, arguments)))
        return true
      }
      return s
    })
  }

  // ----------------------------------------------------------------- shell
  const cp = require('node:child_process')
  const program = (args) => {
    const [file, list, options] = [String(args[0]), Array.isArray(args[1]) ? args[1].map(String) : [], Array.isArray(args[1]) ? args[2] : args[1]]
    if (options && typeof options === 'object' && options.shell) {
      const sh = typeof options.shell === 'string' ? lower(options.shell) : ''
      p.check({ kind: 'shell', text: [file, ...list].join(' '), platform: process.platform === 'win32' && !/sh(\.exe)?$/.test(sh) ? 'windows' : '' })
    } else p.check({ kind: 'shell', args: [file, ...list] })
  }
  for (const name of ['exec', 'execSync']) {
    wrap(cp, name, (fn) => function (...args) {
      if (active()) p.check({ kind: 'shell', text: String(args[0]), platform: process.platform === 'win32' ? 'windows' : '' })
      return outer(fn, this, args)
    })
  }
  for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
    wrap(cp, name, (fn) => function (...args) {
      if (active()) program(args)
      return outer(fn, this, args)
    })
  }

  // ----------------------------------------------------------------- files
  const pathOf = (x) => (typeof x === 'string' ? x : Buffer.isBuffer(x) ? x.toString('utf8') : x instanceof URL && x.protocol === 'file:' ? fileURLToPath(x) : '')
  const fs = require('node:fs')
  const one = ['readFile', 'writeFile', 'appendFile', 'open', 'unlink', 'rm', 'rmdir', 'readdir', 'mkdir', 'truncate', 'opendir', 'chmod']
  const two = ['copyFile', 'rename', 'link', 'symlink', 'cp']
  const file = (count) => (fn) => function (...args) {
    if (active()) for (let i = 0; i < count; i++) {
      const t = pathOf(args[i])
      if (t) p.check({ kind: 'file', text: t })
    }
    return outer(fn, this, args)
  }
  // The promise functions refuse with a rejected promise, as fs does.
  const later = (count) => (fn) => {
    const w = file(count)(fn)
    return function (...args) {
      try {
        return w.apply(this, args)
      } catch (e) {
        if (e.code === 'KESTIRO_BLOCKED') return Promise.reject(e)
        throw e
      }
    }
  }
  for (const [list, count] of [[one, 1], [two, 2]]) {
    for (const name of list) {
      wrap(fs, name, file(count))
      wrap(fs, name + 'Sync', file(count))
      wrap(fs.promises, name, later(count))
    }
  }
  wrap(fs, 'createReadStream', file(1))
  wrap(fs, 'createWriteStream', file(1))

  // -------------------------------------------------------- outgoing web
  const target = (secure, a, b) => {
    if (typeof a === 'string') return a
    if (a instanceof URL) return a.href
    const o = { ...(a || {}), ...(b && typeof b === 'object' ? b : {}) }
    let host = String(o.hostname || o.host || 'localhost')
    if (host.includes(':') && !host.startsWith('[') && host.split(':').length > 2) host = `[${host}]`
    const port = o.port && !/:\d+$/.test(host) ? ':' + o.port : ''
    return `${o.protocol || (secure ? 'https:' : 'http:')}//${host}${port}${o.path || '/'}`
  }
  // redirected remembers where the server a request value chose sends us.
  const redirected = (from, location) => {
    const rq = p.requests.getStore()
    if (!rq || !location) return
    try {
      const u = new URL(from)
      if (p.chosen(u.hostname)) rq.extra.push({ where: 'redirect', name: 'location', value: new URL(location, u).href })
    } catch {
      // Not an address we can read.
    }
  }
  for (const [name, secure] of [['node:http', false], ['node:https', true]]) {
    const m = require(name)
    for (const fnName of ['request', 'get']) {
      wrap(m, fnName, (fn) => function (...args) {
        if (!active()) return fn.apply(this, args)
        const u = target(secure, args[0], args[1])
        p.check({ kind: 'web', text: u })
        const req = outer(fn, this, args)
        const emit = req.emit
        req.emit = function (event, res) {
          if (event === 'response' && res.statusCode >= 300 && res.statusCode < 400) redirected(u, res.headers.location)
          return emit.apply(this, arguments)
        }
        return req
      })
    }
  }
  // Every client in Node looks names up here, so a public name that points
  // inside is seen, whatever library made the request.
  const dns = require('node:dns')
  wrap(dns, 'lookup', (fn) => function (host, options, callback) {
    if (typeof options === 'function') [options, callback] = [{}, options]
    if (typeof callback !== 'function' || p.requests.getStore() === undefined) return fn.apply(this, arguments)
    return fn.call(this, host, options, function (err, address, family) {
      if (!err) {
        try {
          p.check({ kind: 'web', text: `http://${host}/`, resolved: Array.isArray(address) ? address.map((a) => a.address) : [address] })
        } catch (e) {
          return callback(e)
        }
      }
      return callback(err, address, family)
    })
  })
  if (typeof globalThis.fetch === 'function') {
    wrap(globalThis, 'fetch', (fn) => async function (input, init) {
      if (p.requests.getStore() === undefined) return fn(input, init)
      let u = typeof input === 'string' ? input : input instanceof URL ? input.href : input?.url || String(input)
      p.check({ kind: 'web', text: u })
      const mode = init?.redirect || (input instanceof Request ? input.redirect : 'follow')
      let host = ''
      try {
        host = new URL(u).hostname
      } catch {
        // fetch itself reports a bad address.
      }
      if (mode !== 'follow' || !host || !p.chosen(host)) return fn(input, init)
      // The request chose this server, so each step it sends us to is
      // checked before we go there.
      let res = await fn(input, { ...init, redirect: 'manual' })
      for (let i = 0; [301, 302, 303, 307, 308].includes(res.status) && res.headers.get('location'); i++) {
        if (i === 20) throw new TypeError('fetch failed: too many redirects')
        const next = new URL(res.headers.get('location'), u).href
        redirected(u, next)
        const method = (init?.method || (input instanceof Request ? input.method : 'GET')).toUpperCase()
        const keep = { ...init, redirect: 'manual', method }
        if (res.status === 303 ? method !== 'HEAD' : res.status < 303 && method === 'POST') {
          keep.method = 'GET'
          delete keep.body
        }
        if (new URL(next).origin !== new URL(u).origin && keep.headers) {
          keep.headers = new Headers(keep.headers)
          for (const h of ['authorization', 'cookie', 'proxy-authorization']) keep.headers.delete(h)
        }
        u = next
        p.check({ kind: 'web', text: u })
        res = await fn(u, keep)
        Object.defineProperty(res, 'redirected', { value: true })
      }
      return res
    })
  }

  // ------------------------------------------- packages, when they load
  const sql = (dialect, text) => (fn) => function (...args) {
    const q = text(args)
    if (active() && typeof q === 'string') p.check({ kind: 'sql', text: q, dialect })
    return fn.apply(this, args)
  }
  const first = (a) => (typeof a[0] === 'string' ? a[0] : a[0]?.text ?? a[0]?.sql)
  const each = (proto, names, make) => {
    if (proto) for (const n of names) wrap(proto, n, make)
  }
  const source = (fn) => function (...args) {
    if (active() && typeof args[0] === 'string') p.check({ kind: 'template', text: args[0] })
    return fn.apply(this, args)
  }
  const data = (format) => (fn) => function (...args) {
    if (active() && args[0] != null) p.check({ kind: 'deserialize', format, text: String(args[0]) })
    return fn.apply(this, args)
  }
  const inner = (parent, id) => {
    try {
      return Module.createRequire(parent.filename || __filename)(id)
    } catch {
      return undefined
    }
  }
  const packages = {
    pg: (m) => {
      each(m.Client?.prototype, ['query'], sql('postgres', first))
    },
    postgres: (m) => {
      // Tagged queries bind their values. Only unsafe() takes plain text.
      const w = (...a) => {
        const s = m(...a)
        wrap(s, 'unsafe', sql('postgres', first))
        return s
      }
      return typeof m === 'function' ? Object.assign(w, m) : undefined
    },
    mysql2: (m) => each(m.Connection?.prototype, ['query', 'execute', 'prepare'], sql('mysql', first)),
    'mysql2/promise': (m, parent) => packages.mysql2(inner(parent, 'mysql2') || {}),
    mysql: (m, parent) => each(inner(parent, 'mysql/lib/Connection')?.prototype, ['query'], sql('mysql', first)),
    sqlite3: (m) => each(m.Database?.prototype, ['run', 'get', 'all', 'each', 'exec', 'prepare'], sql('sqlite', first)),
    'better-sqlite3': (m) => each(m.prototype, ['prepare', 'exec'], sql('sqlite', first)),
    'node:sqlite': (m) => each(m.DatabaseSync?.prototype, ['prepare', 'exec'], sql('sqlite', first)),
    tedious: (m) => each(m.Connection?.prototype, ['execSql', 'execSqlBatch', 'prepare'], sql('mssql', (a) => a[0]?.sqlTextOrProcedure)),
    oracledb: (m) => each(m.Connection?.prototype, ['execute', 'executeMany'], sql('', first)),
    ejs: (m) => each(m, ['compile'], source),
    pug: (m) => each(m, ['compile', 'compileClient'], source),
    handlebars: (m) => each(m, ['compile', 'precompile'], source),
    nunjucks: (m) => each(m.Environment?.prototype, ['renderString'], source),
    lodash: (m) => each(m, ['template'], source),
    'node-serialize': (m) => each(m, ['unserialize'], data('node')),
    'js-yaml': (m) => each(m, ['load', 'loadAll'], data('yaml')),
  }
  const seen = new WeakMap()
  const load = Module._load
  if (load[done]) return
  Module._load = function (request, parent) {
    const m = load.apply(this, arguments)
    // An import of a package arrives with the path of its file.
    const name = typeof request === 'string' && path.isAbsolute(request) ? /[\\/]node_modules[\\/]((?:@[^\\/]+[\\/])?[^\\/]+)(?!.*[\\/]node_modules[\\/])/.exec(request)?.[1] : request
    const hook = Object.hasOwn(packages, name) ? packages[name] : undefined
    if (!hook || !m || (typeof m !== 'object' && typeof m !== 'function')) return m
    if (!seen.has(m)) {
      seen.set(m, m)
      try {
        const other = hook(m, parent || {})
        if (typeof other === 'function') seen.set(m, other)
      } catch (e) {
        p.o.log(`kestiro: ${request} is not watched: ${e.message}`)
      }
    }
    return seen.get(m)
  }
  Module._load[done] = true
  // Built-in database: it does not pass through the loader of packages when
  // it is imported.
  if (Module.builtinModules.includes('node:sqlite') || Module.builtinModules.includes('sqlite')) {
    try {
      const warn = process.emitWarning
      process.emitWarning = () => {}
      try {
        packages['node:sqlite'](load('node:sqlite', module))
      } finally {
        process.emitWarning = warn
      }
    } catch {
      // This version of Node has no built-in database.
    }
  }
  // import { exec } from 'node:child_process' sees the hooks too.
  Module.syncBuiltinESMExports()
}
