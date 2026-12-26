// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const next = require('../src/next')

test('REQ_MON002 every watched package stays outside the Next.js build', () => {
  const src = fs.readFileSync(path.join(__dirname, '../src/hooks.js'), 'utf8')
  const table = /const packages = \{([\s\S]*?)\n  \}\n/.exec(src)[1]
  const names = [...table.matchAll(/^    '?([\w@/:-]+)'?: \(m/gm)].map((m) => m[1].split('/')[0]).filter((n) => !n.startsWith('node:'))
  assert.ok(names.length > 10)
  assert.deepEqual(names.filter((n) => !next.PACKAGES.includes(n)), [])
})

test('the settings of the app are kept', async () => {
  const c = next.add({ reactStrictMode: true, serverExternalPackages: ['mine', 'pg'], transpilePackages: ['lodash'] }, 15)
  assert.equal(c.reactStrictMode, true)
  assert.equal(c.serverExternalPackages[0], 'mine')
  assert.equal(c.serverExternalPackages.filter((x) => x === 'pg').length, 1)
  assert.ok(!c.serverExternalPackages.includes('lodash')) // Next.js refuses a package that is in both lists
  assert.ok(next.add({ experimental: { x: 1 } }, 14).experimental.serverComponentsExternalPackages.includes('ejs'))
  assert.ok((await next(() => ({ a: 1 }))()).a)
})
