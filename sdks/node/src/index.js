// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

const { Protector, KestiroBlocked, writeBlocked, VERSION } = require('./protect')
const install = require('./hooks')

let current

// protect starts the library once and returns it. Load it before the rest of
// the app: node --require @kestiro/protect/register app.js
function protect(options) {
  if (!current) {
    current = new Protector(options)
    if (!current.off) install(current)
  }
  return current
}

// express works for Express, Connect, NestJS (app.use) and any framework
// that takes (req, res, next).
const express = (options) => {
  const p = protect(options)
  return (req, res, next) => p.handle(req, res, next)
}

// fastify is a plugin: app.register(require('@kestiro/protect').fastify)
async function fastify(app, options) {
  const p = protect(options)
  app.addHook('onRequest', (req, reply, next) => {
    p.handle(req.raw, reply.raw, next)
  })
}
fastify[Symbol.for('skip-override')] = true
fastify[Symbol.for('fastify.display-name')] = '@kestiro/protect'

// next wraps a Next.js route handler, so a blocked call answers 403.
const next = (handler) => {
  protect()
  return async function (...args) {
    try {
      return await handler.apply(this, args)
    } catch (e) {
      if (e?.code !== 'KESTIRO_BLOCKED') throw e
      const res = args[1]
      if (res && typeof res.setHeader === 'function') return writeBlocked(args[0], res, e.event)
      return Response.json({ error: 'This request was blocked.', reference: e.event.id }, { status: 403, headers: { 'cache-control': 'no-store' } })
    }
  }
}

module.exports = {
  protect, express, fastify, next, KestiroBlocked, VERSION,
  setUser: (user) => current?.setUser(user),
  stopped: () => !!current?.stopped(),
}
