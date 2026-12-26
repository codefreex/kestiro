// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const crypto = require('node:crypto')
const { Rules, FORMAT: RULES_FORMAT, lower, clip } = require('./rules')

const CONFIG_FORMAT = 'kestiro-app-config/1'

const covers = (route, path) => {
  const r = route.replace(/\/$/, '')
  return r === '' || route === path || path === r || path.startsWith(r + '/')
}

const namesParam = (name, param) => {
  const n = lower(name || '')
  const p = lower(param)
  return n === p || n.endsWith('.' + p)
}

// Config is the signed set of choices a customer made in Kestiro.
class Config {
  constructor(d) {
    if (d.format !== CONFIG_FORMAT) throw new Error('read settings: unknown format')
    Object.assign(this, { version: 0, app: '', calls: {}, routes: [], rules: {}, temp_rules: [], allow_hosts: [], stopped: false, stopped_agents: [], off: false }, d)
    if (this.mode !== 'block' && this.mode !== 'off') this.mode = 'monitor'
    for (const k of ['calls', 'rules']) this[k] ||= {}
    for (const k of ['routes', 'temp_rules', 'allow_hosts']) this[k] ||= []
    this.temp = this.temp_rules.map((t) => ({ ...t, allow: t.allow_pattern && new RegExp('^(?:' + t.allow_pattern + ')$'), until: t.expires_at && Date.parse(t.expires_at) }))
  }

  // modeFor returns the mode for a rule on a route. call is empty for a check
  // of the request itself. The most specific choice wins: this kind of call
  // on this route, the route, this kind of call, the rule, its category,
  // then the default. Turning a kind of call off applies everywhere except
  // where a route says otherwise for that same kind.
  modeFor(method, path, call, rule, category) {
    if (this.off) return 'off'
    let mode
    let forCall
    let bestMode = -1
    let bestCall = -1
    for (const r of this.routes) {
      if ((r.method && r.method.toUpperCase() !== String(method).toUpperCase()) || !covers(r.path, path)) continue
      if (r.mode && r.path.length > bestMode) [mode, bestMode] = [r.mode, r.path.length]
      const m = call && r.calls?.[call]
      if (m && r.path.length > bestCall) [forCall, bestCall] = [m, r.path.length]
    }
    if (forCall) return forCall
    const m = call ? this.calls[call] : undefined
    if (m === 'off') return 'off'
    return mode || m || this.rules[rule] || this.rules[category] || this.mode
  }

  // matchTemp returns the temporary block rules the request breaks.
  matchTemp(rules, method, path, inputs, now = Date.now()) {
    const out = []
    for (const t of this.temp) {
      if (t.mode === 'off' || (t.until && now >= t.until) || (t.method && t.method.toUpperCase() !== method.toUpperCase())) continue
      if (t.path_match === 'exact' ? path !== t.path && path !== t.path.replace(/\/$/, '') : !covers(t.path, path)) continue
      const h = { rule: 'temporary:' + t.id, category: 'temporary_rule', severity: 'high', title: t.title, tempRule: t.id, monitorOnly: t.mode !== 'block', where: 'path', name: '', sample: '' }
      if (t.attack === 'all') {
        out.push(h)
        continue
      }
      if (!t.param) {
        const m = rules.scanRequest(inputs).find((x) => x.category === t.attack)
        if (m) out.push({ ...h, where: m.where, name: m.name, sample: m.sample })
        continue
      }
      for (const x of inputs) {
        if (['header', 'path', 'query_name', 'body'].includes(x.where) || !namesParam(x.name, t.param)) continue
        let bad = !!t.allow && !t.allow.test(x.value)
        if (!bad) {
          const n = rules.normalize(x.value)
          const s = rules.strict[t.attack]
          if (s) bad = s.re.test(n[s.form]) || (t.attack === 'path_traversal' && n.hadNUL)
          else if (t.attack === 'server_side_request_forgery') bad = rules.addressIn(x.name || '', n.decoded)[0] !== ''
        }
        if (bad) {
          out.push({ ...h, where: x.where, name: x.name || '', sample: clip(x.value, 200) })
          break
        }
      }
    }
    return out
  }
}

const publicKey = (raw) => crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki' })

// open checks the signature and returns the signed bytes. The purpose is
// part of what is signed, so rules can never be passed off as settings.
function open(envelope, purpose, key) {
  const b = Buffer.from(String(envelope.payload), 'base64')
  if (!crypto.verify(null, Buffer.concat([Buffer.from(purpose + '\n'), b]), publicKey(key), Buffer.from(String(envelope.sig), 'base64'))) {
    throw new Error('read signed file: the signature does not match')
  }
  return JSON.parse(b.toString('utf8'))
}

const openConfig = (envelope, key) => new Config(open(envelope, CONFIG_FORMAT, key))

function openRules(envelope, keys) {
  let err = new Error('read signed file: no key')
  for (const k of keys) {
    let doc
    try {
      doc = open(envelope, RULES_FORMAT, k)
    } catch (e) {
      err = e
      continue
    }
    return new Rules(doc)
  }
  throw err
}

// parseToken reads kapp1.<id>.<secret>.<public key>.
function parseToken(s) {
  const p = String(s).trim().split('.')
  if (p.length !== 4 || p[0] !== 'kapp1' || !p[1] || !p[2] || !/^[0-9a-f]{64}$/i.test(p[3])) throw new Error('the Kestiro app token is not complete')
  return { id: p[1], secret: p[2], key: Buffer.from(p[3], 'hex') }
}

module.exports = { Config, CONFIG_FORMAT, openConfig, openRules, parseToken }
