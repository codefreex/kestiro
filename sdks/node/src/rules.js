// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

// The checks every Kestiro library shares. The rules come from
// sdks/spec/rules.json, and the shared cases in sdks/spec prove that every
// language gives the same answers.

const net = require('node:net')

const FORMAT = 'kestiro-app-rules/1'

const lower = (s) => s.replace(/[A-Z]+/g, (m) => m.toLowerCase())
const isPlain = (s) => /^[A-Za-z0-9_-]*$/.test(s)
const clip = (s, n) => (s.length <= n ? s : s.slice(0, n))

function percentDecode(s) {
  if (!s.includes('%')) return s
  let out = ''
  const b = Buffer.from(s, 'utf8').toString('latin1')
  for (let i = 0; i < b.length; i++) {
    if (b[i] === '%') {
      const u = /^[uU]([0-9a-fA-F]{4})/.exec(b.slice(i + 1, i + 6))
      if (u) {
        out += Buffer.from(String.fromCharCode(parseInt(u[1], 16)), 'utf8').toString('latin1')
        i += 5
        continue
      }
      const h = b.slice(i + 1, i + 3)
      if (/^[0-9a-fA-F]{2}$/.test(h)) {
        out += String.fromCharCode(parseInt(h, 16))
        i += 2
        continue
      }
    }
    out += b[i]
  }
  // Old path decoders accepted these long forms of . / and \.
  out = out.replace(/\xc0\xae|\xe0\x80\xae/g, '.').replace(/\xc0\xaf|\xe0\x80\xaf/g, '/').replace(/\xc1\x9c/g, '\\')
  return Buffer.from(out, 'latin1').toString('utf8')
}

const wide = { '\uff0e': '.', '\uff0f': '/', '\uff3c': '\\', '\u2215': '/', '\u2216': '\\' }
const foldWide = (s) => s.replace(/[\uff0e\uff0f\uff3c\u2215\u2216]/g, (c) => wide[c])

const collapse = (s) => s.replace(/[ \t-\r\u00a0]+/g, ' ').replace(/^ | $/g, '')
const compact = (s) => s.replace(/[\0- \x7f\u00a0]+/g, '')

function stripSQLComments(s) {
  let out = ''
  for (;;) {
    const i = s.indexOf('/*')
    if (i < 0) return out + s
    out += s.slice(0, i) + ' '
    const j = s.indexOf('*/', i + 2)
    const body = j < 0 ? s.slice(i + 2) : s.slice(i + 2, j)
    if (body[0] === '!') out += body.slice(1).replace(/^\d+/, '') + ' '
    if (j < 0) return out
    s = s.slice(j + 2)
  }
}

const METADATA_HOSTS = new Set(['metadata', 'metadata.google.internal', 'metadata.goog', 'instance-data', 'instance-data.ec2.internal'])
const METADATA_ADDRS = ['169.254.169.254', '169.254.170.2', '169.254.170.23', '100.100.100.200', 'fd00:ec2::254', 'fd00:ec2::23']
const INTERNAL_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '198.18.0.0/15', '127.0.0.0/8',
  '169.254.0.0/16', '0.0.0.0/8', '192.0.0.0/24', '224.0.0.0/3', '::1/128', '::/128', 'fc00::/7', 'fe80::/10', 'ff00::/8']

// ipBytes returns the 4 or 16 bytes of an address, or null.
function ipBytes(h) {
  const v = net.isIP(h)
  if (v === 4) return h.split('.').map(Number)
  if (v !== 6) return null
  h = h.split('%')[0]
  const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(h)
  if (v4) {
    const p = v4[2].split('.').map(Number)
    h = v4[1] + ((p[0] << 8) | p[1]).toString(16) + ':' + ((p[2] << 8) | p[3]).toString(16)
  }
  const [a, b] = h.split('::')
  const left = a ? a.split(':') : []
  const right = b ? b.split(':') : []
  const fill = b === undefined ? 0 : 8 - left.length - right.length
  const out = []
  for (const g of [...left, ...Array(fill).fill('0'), ...right]) {
    const n = parseInt(g, 16)
    out.push(n >> 8, n & 255)
  }
  // ::ffff:1.2.3.4 is the IPv4 address it holds.
  if (out.slice(0, 10).every((x) => x === 0) && out[10] === 255 && out[11] === 255) return out.slice(12)
  return out
}

// looseIPv4 reads the forms inet_aton accepts: 2130706433, 0x7f000001,
// 0177.0.0.1 and 127.1.
function looseIPv4(h) {
  const parts = h.split('.')
  if (parts.length > 4) return null
  let out = 0
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]
    let v
    if (/^0x[0-9a-f]+$/.test(p)) v = parseInt(p, 16)
    else if (/^0[0-7]+$/.test(p)) v = parseInt(p, 8)
    else if (/^(0|[1-9]\d*)$/.test(p)) v = parseInt(p, 10)
    else return null
    const last = i === parts.length - 1
    if (v > (last ? 2 ** (32 - 8 * i) - 1 : 255)) return null
    out += last ? v : v * 2 ** (24 - 8 * i)
  }
  return [Math.floor(out / 2 ** 24) & 255, Math.floor(out / 65536) & 255, Math.floor(out / 256) & 255, out & 255]
}

const nets = INTERNAL_NETS.map((n) => {
  const [a, bits] = n.split('/')
  return [ipBytes(a), Number(bits)]
})
const metadata = new Set(METADATA_ADDRS.map((a) => ipBytes(a).join('.')))

function inNet(b, [n, bits]) {
  if (b.length !== n.length) return false
  for (let i = 0; bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 255 : (0xff00 >> bits) & 255
    if ((b[i] & mask) !== (n[i] & mask)) return false
  }
  return true
}

function addressClass(b) {
  if (metadata.has(b.join('.'))) return 'metadata'
  if (b.length === 16) {
    let v4
    if (b[0] === 0 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b) v4 = b.slice(12)
    else if (b[0] === 0x20 && b[1] === 2) v4 = b.slice(2, 6)
    const c = v4 && addressClass(v4)
    if (c) return c
  }
  return nets.some((n) => inNet(b, n)) ? 'internal' : ''
}

const reScheme = /^([a-z][a-z0-9+.\-]{1,15}):/
const reHostish = /^(?:\[[0-9a-f:.]+\]|[a-z0-9.\-]+)(?::\d{1,5})?(?:[/?#]|$)/

// hostOf returns the host of an address that names its scheme.
function hostOf(address) {
  let s = address
  const c = s.indexOf(':')
  if (c >= 0) s = s.slice(c + 1)
  s = s.replace(/\\/g, '/').replace(/^\/+/, '').split(/[/?#]/)[0]
  s = s.slice(s.lastIndexOf('@') + 1)
  if (s[0] === '[' && s.indexOf(']') > 0) return lower(s.slice(1, s.indexOf(']')))
  s = s.split(':')[0]
  try {
    s = decodeURIComponent(s)
  } catch {
    // Not percent-encoded: keep it as sent.
  }
  return lower(s).replace(/\.$/, '')
}

function hostPort(u) {
  const i = u.indexOf('://')
  if (i >= 0) u = u.slice(i + 3)
  u = u.split(/[/?#\\]/)[0]
  return u.slice(u.lastIndexOf('@') + 1)
}

const reIPv4ish = /^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$/
const reFileExt = /\.[a-z0-9]{1,5}$/
const reDomainish = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?$/
const reDigits = /^[+-]?\d+$/
const reNumber = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/

function commandWord(w) {
  w = w.replace(/^["']+|["']+$/g, '')
  w = w.slice(Math.max(w.lastIndexOf('/'), w.lastIndexOf('\\')) + 1)
  return w.endsWith('.exe') ? w.slice(0, -4) : w
}

function splitWord(s) {
  s = s.replace(/^[ \t]+/, '')
  const i = s.search(/[ \t;|&`\n\r)$<>]/)
  return i < 0 ? [s, ''] : [s.slice(0, i), s.slice(i)]
}

const reBase64 = /^[A-Za-z0-9+/_-]{8,}={0,2}$/

// variants lists the forms in which an app may use a request value.
function variants(v) {
  const out = [v]
  const add = (s) => {
    if (s.length >= 2 && !out.includes(s)) out.push(s)
  }
  add(v.trim())
  if (v.includes('%')) add(percentDecode(v))
  if (v.includes('+')) add(percentDecode(v.replace(/\+/g, ' ')))
  if (reBase64.test(v)) {
    const t = v.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/')
    if (t.length % 4 !== 1) {
      const s = Buffer.from(t, 'base64').toString('utf8')
      if (!/[\0-\x08\x0b\x0c\x0e-\x1f\x7f\ufffd]/.test(s)) add(s)
    }
  }
  return out
}

const wordChar = (c) => /[a-zA-Z0-9_$@\u0080-\uffff]/.test(c)

function sqlTokens(s, dialect) {
  const out = []
  const mysql = dialect === 'mysql'
  const n = s.length
  let i = 0
  const quoted = (q, escape) => {
    let j = i + 1
    while (j < n) {
      if (escape && s[j] === '\\') {
        j += 2
        continue
      }
      if (s[j] === q) {
        if (s[j + 1] === q) {
          j += 2
          continue
        }
        return j + 1
      }
      j++
    }
    return n + 1 // not closed
  }
  while (i < n) {
    const c = s[i]
    if (c === ' ' || (c >= '\t' && c <= '\r')) {
      i++
      continue
    }
    const start = i
    let kind = 'p'
    let tag
    if (c === "'") {
      const p = out[out.length - 1]
      const esc = mysql || (p && p.kind === 'w' && p.end === i && p.end - p.start === 1 && (s[i - 1] === 'e' || s[i - 1] === 'E'))
      kind = 's'
      i = quoted("'", esc)
    } else if (c === '"') {
      kind = mysql ? 's' : 'q'
      i = quoted('"', mysql)
    } else if (c === '`') {
      kind = 'q'
      i = quoted('`', false)
    } else if (c === '[' && dialect === 'mssql') {
      kind = 'q'
      const j = s.indexOf(']', i)
      i = j < 0 ? n + 1 : j + 1
    } else if ((c === '-' && s[i + 1] === '-') || (c === '#' && mysql)) {
      kind = 'c'
      const j = s.indexOf('\n', i)
      i = j < 0 ? n : j
    } else if (c === '/' && s[i + 1] === '*') {
      kind = 'c'
      const j = s.indexOf('*/', i + 2)
      i = j < 0 ? n : j + 2
    } else if (c === '$' && dialect === 'postgres' && (tag = /^\$[A-Za-z_]{0,30}\$/.exec(s.slice(i, i + 33)))) {
      kind = 's'
      const j = s.indexOf(tag[0], i + tag[0].length)
      i = j < 0 ? n + 1 : j + tag[0].length
    } else if (c >= '0' && c <= '9') {
      kind = 'n'
      while (i < n && (wordChar(s[i]) || s[i] === '.')) i++
    } else if (wordChar(c)) {
      kind = 'w'
      while (i < n && wordChar(s[i])) i++
    } else {
      i++
    }
    out.push({ start, end: i, kind })
  }
  return out
}

const STATEMENT = new Set(['union', 'select', 'insert', 'update', 'delete', 'drop', 'alter', 'create', 'truncate', 'exec', 'execute', 'or', 'and', 'xor', 'into'])

// climb resolves the segments of a path. The second value reports that ..
// left the starting folder; the first is what remains after it.
function climb(p) {
  const stack = []
  let out = false
  for (const s of p.split('/')) {
    if (s === '' || s === '.') continue
    if (s === '..') {
      if (stack.length === 0) out = true
      else stack.pop()
    } else stack.push(s)
  }
  return [stack.join('/'), out]
}

const reSafeShell = /^[A-Za-z0-9_@%+=:,./]+$/
const reAssignment = /^[A-Za-z_][A-Za-z0-9_]*=/
const reNestedCmd = /(?:^|[\s"\\/])cmd(?:\.exe)?"?\s+(?:\/[a-z:]+\s+)*\/[ck]\s+"/i
const reNested = /(?:^|[\s;|&/])(?:ba|da|z|k|a)?sh\s+-[a-z]*c\s+(['"])/

// startsCommand reports whether text after a separator starts a command.
// "a=1&b=2" ends in an assignment, which runs nothing.
function startsCommand(s) {
  s = s.replace(/^[ \t\r\n;|&]+/, '')
  if (!s) return false
  const i = s.search(/[ \t\r\n;|&]/)
  const w = i < 0 ? s : s.slice(0, i)
  const rest = i < 0 ? '' : s.slice(i).replace(/^[ \t]+/, '')
  if (reAssignment.test(w)) return (rest !== '' && !'\r\n;|&'.includes(rest[0])) || /[`(]/.test(w)
  return true
}

const hostChar = (c) => c !== undefined && /[a-z0-9\-._]/.test(c)

// hostFrom reports whether the value chose the host: it holds the host as a
// whole name, or an address that means the same one.
function hostFrom(v, host) {
  if (!host) return false
  for (let from = 0; ; ) {
    const a = v.indexOf(host, from)
    if (a < 0) break
    if (!hostChar(v[a - 1]) && !hostChar(v[a + host.length])) return true
    from = a + 1
  }
  const parse = (h) => {
    h = h.replace(/^[[\]]+|[[\]]+$/g, '')
    return ipBytes(h) || looseIPv4(h)
  }
  const want = parse(host)
  if (!want) return false
  const i = v.indexOf('//')
  const got = parse(hostOf(i >= 0 ? v.slice(i) : 'http://' + v))
  return !!got && got.join('.') === want.join('.')
}

class Rules {
  constructor(doc) {
    if (!doc || doc.format !== FORMAT) throw new Error('read rules: unknown format')
    if (!doc.request?.length || !doc.calls?.length || !(doc.limits?.value > 0) || !(doc.limits?.total > 0)) throw new Error('read rules: the file is not complete')
    this.version = doc.version
    this.limits = doc.limits
    this.entities = new Map(Object.entries(doc.entities))
    this.request = doc.request.map((q) => ({
      ...q,
      in: new Set(q.in),
      headers: new Set(q.headers || []),
      re: (q.re || []).map((p) => new RegExp(p)),
      also: q.also && new RegExp(q.also),
    }))
    this.calls = new Map(doc.calls.map((c) => [c.id, c]))
    this.lists = doc.lists
    this.sets = Object.fromEntries(Object.entries(doc.lists).map(([k, l]) => [k, new Set(l)]))
    this.pat = Object.fromEntries(Object.entries(doc.patterns).map(([k, p]) => [k, new RegExp(p, 'g')]))
    this.strict = Object.fromEntries(Object.entries(doc.strict).map(([k, s]) => [k, { form: s.form, re: new RegExp(s.re) }]))
    this.sensitive = this.request.find((q) => q.id === 'traversal.sensitive_file')
    // Browsers send the same headers with every request. Header values that
    // matched nothing are remembered, so they are checked once.
    this.clean = new Set()
  }

  test(name, s) {
    const re = this.pat[name]
    re.lastIndex = 0
    return re.test(s)
  }

  all(name, s, max) {
    const out = []
    const re = this.pat[name]
    re.lastIndex = 0
    for (let m; out.length < max && (m = re.exec(s)); ) {
      out.push(m)
      if (m[0] === '') re.lastIndex++
    }
    return out
  }

  normalize(s) {
    s = clip(s, this.limits.value)
    let d = s
    for (let i = 0; i < 3; i++) {
      const next = this.entity(foldWide(percentDecode(d)))
      if (next === d) break
      d = next
    }
    const n = { hadNUL: false }
    if (d.includes('\0') || s.includes('%00')) {
      n.hadNUL = true
      d = d.replace(/\0/g, '')
    }
    const low = lower(d)
    n.decoded = d
    n.lower = collapse(low)
    n.sql = n.lower.includes('/*') ? collapse(stripSQLComments(n.lower)) : n.lower
    n.compact = compact(low)
    n.path = low.replace(/\\/g, '/')
    return n
  }

  entity(s) {
    if (!s.includes('&')) return s
    return s.replace(/&(?:#(\d{1,7});?|#[xX]([0-9a-fA-F]{1,6});?|([A-Za-z]{2,8});)/g, (m, d, h, name) => {
      if (name) return this.entities.get(lower(name)) ?? m
      const v = d ? parseInt(d, 10) : parseInt(h, 16)
      return v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff) ? m : String.fromCodePoint(v)
    })
  }

  scanRequest(inputs) {
    const hits = []
    let total = 0
    for (let i = 0; i < inputs.length && i < this.limits.inputs && total < this.limits.total; i++) {
      const x = inputs[i]
      if (!x.value || isPlain(x.value)) continue
      total += Math.min(x.value.length, this.limits.value)
      const key = x.where === 'header' && x.value.length < 512 ? x.name + ':' + x.value : ''
      if (key && this.clean.has(key)) continue
      const before = hits.length
      let n
      for (const q of this.request) {
        if (x.where === 'header' ? !(q.headers.has('*') || q.headers.has(x.name)) : !q.in.has(x.where)) continue
        n ||= this.normalize(x.value)
        const m = this.matchRequest(q, x, n)
        if (m !== null) hits.push({ rule: q.id, category: q.category, severity: q.severity, title: q.title, where: x.where, name: x.name || '', sample: clip(m, 200), monitorOnly: !!q.monitor_only })
      }
      if (key && hits.length === before) {
        if (this.clean.size >= 2000) this.clean.clear()
        this.clean.add(key)
      }
    }
    return hits
  }

  matchRequest(q, x, n) {
    if (q.needs) {
      // Most values hold none of the text a rule needs, so this short test
      // saves the pattern.
      const text = n[q.form] ?? n.lower
      if (!q.needs.some((s) => text.includes(s))) return null
    }
    switch (q.check) {
      case undefined: {
        const text = n[q.form] ?? n.lower
        for (const re of q.re) {
          const m = re.exec(text)
          if (m) return !q.also || q.also.test(text) ? m[0] : null
        }
        return null
      }
      case 'sql_tautology':
        return this.sqlTautology(n.sql)
      case 'null_byte':
        return n.hadNUL ? '%00' : null
      case 'command_chain':
        return this.commandChain(n.decoded)
      case 'command_substitution':
        return this.commandSubstitution(n.decoded)
      case 'scanner_agent':
        return this.lists.scanner_agents.find((s) => n.lower.includes(s)) ?? null
      case 'address_metadata':
      case 'address_scheme':
      case 'address_internal': {
        n.address ||= this.addressIn(x.name || '', n.decoded)
        return n.address[0] && 'address_' + n.address[0] === q.check ? n.address[1] : null
      }
    }
    return null
  }

  sqlTautology(s) {
    const quoted = (t) => t[0] === "'" || t[0] === '"'
    const unquote = (t) => (t.length >= 2 && quoted(t) ? t.slice(1, -1) : t)
    for (const m of this.all('sql_comparison', s, 8)) {
      const l = unquote(m[1])
      const x = unquote(m[3])
      const ll = quoted(m[1]) || reNumber.test(m[1])
      const xl = quoted(m[3]) || reNumber.test(m[3])
      const op = m[2]
      if (op === '=' || op === 'like') {
        if (l === x && ll === xl) return m[0]
      } else if (op === '<>' || op === '!=') {
        if (ll && xl && l !== x) return m[0]
      } else if (reNumber.test(l) && reNumber.test(x)) {
        const a = Number(l)
        const b = Number(x)
        if ((op === '>' && a > b) || (op === '<' && a < b) || (op === '>=' && a >= b) || (op === '<=' && a <= b)) return m[0]
      }
    }
    return null
  }

  looksArgument(cmd, arg) {
    if (!arg) return false
    if ('-/~$\\%><`'.includes(arg[0]) || arg.includes('/') || reIPv4ish.test(arg)) return true
    return (this.sets.number_commands.has(cmd) && reDigits.test(arg)) || (this.sets.file_commands.has(cmd) && reFileExt.test(arg)) ||
      (this.sets.net_commands.has(cmd) && reDomainish.test(arg))
  }

  commandChain(decoded) {
    const s = lower(decoded).replace(/\r/g, '\n').replace(/\t/g, ' ')
    for (let i = 0; i < s.length; i++) {
      if (!';|&\n`'.includes(s[i])) continue
      let j = i + 1
      while (j < s.length && '|&;'.includes(s[j])) j++
      let rest = s.slice(j).replace(/^ +/, '')
      if (rest.startsWith('sudo ')) rest = rest.slice(5).replace(/^ +/, '')
      const [w, after] = splitWord(rest)
      const tok = commandWord(w)
      if (!tok) continue
      if (this.sets.no_arg_commands.has(tok)) {
        const a = after.replace(/^ +/, '')
        if (a === '' || ';|&#`\n)-'.includes(a[0])) return clip(s.slice(i), 60)
      }
      if (this.sets.arg_commands.has(tok) && this.looksArgument(tok, splitWord(after)[0])) return clip(s.slice(i), 60)
    }
    return null
  }

  commandSubstitution(decoded) {
    for (const m of this.all('shell_substitution', lower(decoded), 4)) {
      const tok = m[1] || m[2]
      if (!tok) return m[0]
      const t = commandWord(tok)
      if (this.sets.no_arg_commands.has(t) || this.sets.arg_commands.has(t) || tok[0] === '/') return m[0]
    }
    return null
  }

  hostClass(host) {
    let h = lower(host.trim()).replace(/\.$/, '').replace(/^\[/, '').replace(/\]$/, '').split('%')[0]
    if (!h) return ''
    if (METADATA_HOSTS.has(h)) return 'metadata'
    if (this.lists.loopback_names.some((n) => h === n || h.endsWith('.' + n))) return 'internal'
    for (const d of this.lists.wildcard_dns) {
      if (h.endsWith('.' + d)) {
        const p = h.slice(0, -d.length - 1).split(/[.-]/).filter(Boolean)
        if (p.length >= 4) h = p.slice(-4).join('.')
      }
    }
    const b = ipBytes(h) || looseIPv4(h)
    if (b) return addressClass(b)
    return this.lists.internal_suffixes.some((s) => h.endsWith(s)) ? 'internal' : ''
  }

  fetchName(name) {
    const n = lower(name)
    if (n.endsWith('url') || n.endsWith('uri')) return true
    return this.lists.fetch_names.some((f) => n === f || n.endsWith('_' + f) || n.endsWith('-' + f) || n.endsWith('.' + f) || n.startsWith(f + '_'))
  }

  // addressIn looks for an internal address in a request value.
  addressIn(name, decoded) {
    const v = decoded.trim()
    if (!v || v.length > 4096) return ['', '']
    const lv = lower(v.replace(/\\/g, '/'))
    let m = reScheme.exec(lv)
    if (m && !this.sets.dangerous_schemes.has(m[1]) && !this.sets.web_schemes.has(m[1])) {
      if (!/^\d/.test(lv.slice(m[0].length))) return ['', '']
      m = null // host:port, not a scheme
    }
    let host
    if (m && this.sets.dangerous_schemes.has(m[1])) return ['scheme', clip(v, 80)]
    if (m) host = hostOf(lv)
    else if (lv.startsWith('//')) host = hostOf('http:' + lv)
    else if (this.fetchName(name) && reHostish.test(lv) && /[.:[]/.test(lv)) host = hostOf('http://' + lv)
    else return ['', '']
    const c = this.hostClass(host)
    if (c === 'metadata') return ['metadata', clip(v, 80)]
    if (c === 'internal' && !this.sets.redirect_names.has(lower(name))) return ['internal', clip(v, 80)]
    return ['', '']
  }

  // ------------------------------------------------------ dangerous calls

  hit(rule, call, x, sample, monitor) {
    const c = this.calls.get(rule)
    return c && { rule, category: c.category, severity: c.severity, title: c.title, call, where: x.where || '', name: x.name || '', sample: clip(sample, 200), monitorOnly: !!(monitor || c.monitor_only) }
  }

  // checkCall reports whether a request value changed the meaning of a
  // dangerous call. It returns null or a hit.
  checkCall(inputs, c) {
    if (c.kind === 'deserialize' && this.badClass(c)) return this.hit('app.deserialize', c.kind, {}, c.text)
    let weak = null
    for (let i = 0; i < inputs.length && i < this.limits.inputs; i++) {
      const x = inputs[i]
      const s = x.value
      if (!s || s.length < 2 || s.length > 1 << 20) continue
      if (c.kind !== 'shell' && c.kind !== 'web' && isPlain(s) && !reBase64.test(s)) continue
      for (const v of variants(s)) {
        const f = this.checkValue(v, c)
        const h = f && this.hit(f[0], c.kind, x, v, f[1])
        if (!h) continue
        if (!h.monitorOnly) return h
        weak ||= h
      }
    }
    return weak
  }

  checkValue(v, c) {
    switch (c.kind) {
      case 'sql':
        return this.checkSQL(v, c.text, c.dialect || '')
      case 'shell':
        return c.args?.length ? this.checkProgram(v, c.args) : this.checkShell(v, c.text, c.platform)
      case 'file':
        return this.checkFile(v, c.text)
      case 'web':
        return this.checkWeb(v, c)
      case 'deserialize':
        return this.checkData(v, c)
      case 'template':
        return c.text.includes(v) && this.test('template_code', v) ? ['app.template'] : null
    }
    return null
  }

  // checkSQL finds where the value sits in the statement. A value inside one
  // string, name or number is data. A value that spans several tokens became
  // part of the statement.
  checkSQL(v, sql, dialect) {
    const lv = lower(v)
    const ls = lower(sql)
    if (!ls.includes(lv)) return null
    const whole = lv.trim() === ls.trim()
    const toks = sqlTokens(sql, dialect)
    let weak = null
    for (let k = 0, from = 0; k < 16; k++) {
      const a = ls.indexOf(lv, from)
      if (a < 0) break
      from = a + 1
      const r = this.sqlSpan(ls, toks, a, a + lv.length)
      if (r === 2) return ['app.sql', whole]
      if (r === 1) weak = ['app.sql', true]
    }
    return weak
  }

  // sqlSpan rates a part of a statement: 0 data, 1 unusual, 2 attack.
  sqlSpan(s, toks, a, b) {
    const t = toks.filter((x) => x.start < b && x.end > a)
    if (t.length === 0) return 0
    if (t.length === 1) return t[0].kind === 'c' && a <= t[0].start ? 2 : 0
    let crossing, comment, semi, word, statement, call, compare, logic, value, left, right
    let words = 0
    const text = (x) => s.slice(x.start, x.end)
    t.forEach((x, i) => {
      const next = t[i + 1]
      const inside = x.start >= a && x.end <= b
      if (x.kind === 's' || x.kind === 'q') {
        if (!inside) crossing = true
        else if (x.kind === 's') value = true
      } else if (x.kind === 'c') {
        if (x.start >= a) comment = true
        else crossing = true
      } else if (x.kind === 'n') {
        value = true
      } else if (x.kind === 'w') {
        words++
        const w = text(x)
        if (this.sets.sql_words.has(w)) {
          word = true
          if (STATEMENT.has(w)) statement = true
        }
        if (next && s[next.start] === '(' && next.start < b) call = true
      } else {
        const c = text(x)
        if (c === ';') semi ||= !!next
        else if (c === '=' || c === '<' || c === '>') {
          compare = true
          if (i > 0 && next) [left, right] = [text(t[i - 1]), text(next)]
        } else if (c === '|' || c === '&') logic ||= !!next && next.start === x.start + 1 && s[next.start] === c
        else if ('+*/%-^!~'.includes(c) && crossing) compare = true
      }
    })
    if (crossing) return comment || semi || word || call || compare || logic ? 2 : 1
    if (comment || semi || logic) return 2
    if (word && words === t.length) return t.length <= 2 ? 0 : statement ? 2 : 1
    if (word) return 2
    if (compare && (value || (left && left === right))) return 2
    return compare || call ? 1 : 0
  }

  dangerousOption(v) {
    return lower(v).split(/\s+/).some((w) => w[0] === '-' && this.lists.dangerous_options.some((o) =>
      w === o || w.startsWith(o + '=') || ((o.endsWith('.') || o.startsWith('-o')) && w.startsWith(o))))
  }

  // checkShell finds where the value sits in a shell command and whether it
  // could start another command there.
  checkShell(v, cmd, platform) {
    if (!v || !cmd.includes(v)) return null
    const lead = cmd.length - cmd.replace(/^[ \t\r\n]+/, '').length
    const first = cmd.startsWith(v, lead)
    if (reSafeShell.test(v)) {
      const next = cmd[lead + v.length]
      return first && (next === undefined || ' \t\r\n'.includes(next)) ? ['app.shell_whole'] : null
    }
    const windows = platform === 'windows' || platform === 'win32'
    const outer = windows && reNestedCmd.exec(cmd)
    if (outer) {
      // cmd /c "...": the outer quotes only hold the command together.
      const inner = cmd.slice(outer.index + outer[0].length)
      const end = inner.lastIndexOf('"')
      return this.checkShell(v, end >= 0 ? inner.slice(0, end) : inner, platform)
    }
    const nested = !windows && reNested.exec(cmd)
    if (nested) {
      // sh -c '...': the quoted part is a command of its own.
      let inner = cmd.slice(nested.index + nested[0].length)
      const end = inner.lastIndexOf(nested[1])
      if (end >= 0) inner = inner.slice(0, end)
      const f = this.checkShell(v, inner, platform)
      if (f && f[0] === 'app.shell') return f
    }
    // state[i] is the quoting before character i: 0 none, 1 in '', 2 in "".
    const state = new Uint8Array(cmd.length)
    const escaped = new Uint8Array(cmd.length)
    for (let i = 0, q = 0; i < cmd.length; i++) {
      state[i] = q
      const c = cmd[i]
      if (windows) {
        if (c === '"') q = 2 - q
      } else if (q === 1) {
        if (c === "'") q = 0
      } else if (c === '\\') {
        if (i + 1 < cmd.length) {
          i++
          state[i] = q
          escaped[i] = 1
        }
      } else if (q === 2) {
        if (c === '"') q = 0
      } else if (c === "'") q = 1
      else if (c === '"') q = 2
    }
    let weak = null
    for (let k = 0, from = 0; k < 16; k++) {
      const a = cmd.indexOf(v, from)
      if (a < 0) break
      from = a + 1
      let crossed = false
      let bad = false
      for (let j = a; j < a + v.length && !bad; j++) {
        if (escaped[j]) continue
        const c = cmd[j]
        const sub = !windows && (c === '`' || (c === '$' && (cmd[j + 1] === '(' || cmd[j + 1] === '{')))
        if (state[j] === 1) crossed ||= c === "'"
        else if (state[j] === 2) {
          crossed ||= c === '"'
          bad = sub
        } else if ((c === ';' && !windows) || c === '|' || c === '&' || c === '\n') bad = startsCommand(cmd.slice(j + 1))
        else bad = c === '<' || c === '>' || sub
      }
      if (bad) return ['app.shell']
      if (state[a] === 0 && this.dangerousOption(v)) return ['app.program_option']
      if (crossed) weak = ['app.shell', true]
    }
    return weak || (first ? ['app.shell_whole'] : null)
  }

  // checkProgram checks a program started with a list of arguments.
  checkProgram(v, args) {
    const prog = commandWord(lower(args[0]))
    if (this.sets.shells.has(prog)) {
      for (let i = 1; i + 1 < args.length; i++) {
        const f = lower(args[i])
        if (prog === 'cmd' ? f === '/c' || f === '/k' : /^-[^-]/.test(f) && f.indexOf('c') > 0) {
          return this.checkShell(v, args.slice(i + 1).join(' '), prog === 'cmd' ? 'windows' : '')
        }
      }
    }
    if (v.length > 1 && args[0].trim() === v) return ['app.shell_whole']
    return args.slice(1).some((a) => a.length > 1 && a[0] === '-' && a.startsWith(v) && this.dangerousOption(a)) ? ['app.program_option'] : null
  }

  checkFile(v, path) {
    const clean = (p) => {
      p = p.replace(/\\/g, '/')
      return lower(p.slice(0, 7)) === 'file://' ? p.slice(7) : p
    }
    const vn = clean(v)
    const pn = clean(path)
    if (vn.length < 2 || !pn) return null
    if (vn.includes('\0') && pn.includes(vn)) return ['app.file']
    const endsWith = (t) => pn === t || pn.endsWith('/' + t)
    const [tail, out] = climb(vn)
    if (out && (pn.includes(vn) || (tail && endsWith(tail)))) return ['app.file']
    const rel = vn.replace(/^\/+/, '')
    return rel && endsWith(rel) && this.sensitive?.re[0].test(lower('/' + rel)) ? ['app.file_sensitive'] : null
  }

  checkWeb(v, c) {
    const u = lower(c.text).trim()
    const lv = lower(v).trim()
    if (lv.length < 2) return null
    const m = reScheme.exec(u)
    if (m && this.sets.dangerous_schemes.has(m[1])) return lv.startsWith(m[0]) ? ['app.web_scheme'] : null
    const host = hostOf(u)
    if (!host) return null
    if ((c.allow_hosts || []).some((a) => lower(a) === host || lower(a) === hostPort(u))) return null
    let cls = this.hostClass(host)
    for (const ip of c.resolved || []) {
      if (cls) break
      const b = ipBytes(ip)
      if (b) cls = addressClass(b)
    }
    return cls && hostFrom(lv, host) ? ['app.web'] : null
  }

  // badClass checks a class a deserialiser is about to create.
  badClass(c) {
    const listed = (l, dot) => l.some((g) => c.text === g || (g.endsWith(dot) && c.text.startsWith(g.slice(0, g.length - dot.length + 1))))
    if (c.format === 'pickle') return listed(this.lists.pickle_globals, '.*')
    if (c.format === 'java') return listed(this.lists.java_classes, '.')
    if (c.format === 'ruby') return (this.lists.ruby_classes || []).some((g) => c.text === g || (g.endsWith('::') && c.text.startsWith(g)))
    return c.format === 'dotnet' && this.dotnetType(c.text)
  }

  dotnetType(name) {
    const n = lower(name).trim()
    return this.lists.dotnet_types.some((g) => n.startsWith(g))
  }

  checkData(v, c) {
    if (v.length < 4 || !(c.text.includes(v) || v.includes(c.text))) return null
    let hit = false
    if (c.format === 'php') hit = this.test('php_object', c.text)
    else if (c.format === 'yaml') hit = this.test('yaml_object', lower(c.text))
    else if (c.format === 'node') hit = this.test('node_function', c.text)
    else if (c.format === 'json') hit = this.all('json_type', c.text, 50).some((m) => this.dotnetType(m[1]))
    return hit ? ['app.deserialize'] : null
  }
}

module.exports = { Rules, FORMAT, lower, clip, hostFrom, hostOf }
