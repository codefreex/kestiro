// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { Rules } = require('../src/rules')

const spec = path.join(__dirname, '..', '..', 'spec')
const read = (f) => JSON.parse(fs.readFileSync(path.join(spec, f), 'utf8'))
const rules = new Rules(require('../src/rules.json'))

test('the rules are the shared file', () => {
  assert.equal(fs.readFileSync(path.join(__dirname, '..', 'src', 'rules.json'), 'utf8'), fs.readFileSync(path.join(spec, 'rules.json'), 'utf8'))
})

test('shared request cases', () => {
  for (const c of read('vectors.json').request) {
    assert.deepEqual(rules.scanRequest([c.input]).map((h) => h.rule).sort(), c.rules, c.input.value)
  }
})

test('REQ_MON002 shared cases for dangerous calls', () => {
  for (const c of read('vectors.json').calls) {
    const h = rules.checkCall(c.inputs, c.call)
    assert.deepEqual([h?.rule || '', !!h?.monitorOnly], [c.want, !!c.monitor_only], c.note + ' ' + JSON.stringify([c.call, c.inputs]))
  }
})
