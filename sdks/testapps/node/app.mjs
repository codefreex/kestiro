// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// A careless shop in Express, Fastify or NestJS: node --require @kestiro/protect/register app.mjs
// Every language has the same shop, and prove.py attacks all of them.

import { exec } from 'node:child_process'
import { createRequire } from 'node:module'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { promisify } from 'node:util'
import pg from 'pg'
import ejs from 'ejs'
import yaml from 'js-yaml'
import axios from 'axios'

const require = createRequire(import.meta.url)
const run = promisify(exec)
const db = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 4 })

export const shop = {
  hello: async (q) => `Hello ${q.name}`,
  items: async (q) => (await db.query(`SELECT name FROM items WHERE id = ${q.id}`)).rows.map((r) => r.name).join('\n'),
  find: async (q) => (await db.query('SELECT name FROM items WHERE name = $1', [q.name])).rows.map((r) => r.name).join('\n'),
  ping: async (q) => (await run('echo pinging ' + q.host)).stdout,
  file: async (q) => fs.promises.readFile(path.join(process.env.DOCS, q.name), 'utf8'),
  fetch: async (q) => (await axios.get(q.url)).data,
  partners: async () => (await fetch(process.env.INSIDE + '/partners')).text(),
  greet: async (q) => ejs.render('Hello ' + q.name),
  load: async (q) => JSON.stringify(yaml.load(q.data)),
  note: async (q) => 'saved ' + q.text.length,
}

const make = {
  express() {
    const express = require('express')
    const app = express()
    app.use(express.json(), express.urlencoded({ extended: false }))
    app.all('/:what', async (req, res) => res.type('text').send(await shop[req.params.what]({ ...req.query, ...req.body })))
    return http.createServer(app)
  },
  async fastify() {
    const app = require('fastify')()
    app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_, s, done) => done(null, Object.fromEntries(new URLSearchParams(s))))
    app.all('/:what', async (req) => shop[req.params.what]({ ...req.query, ...req.body }))
    await app.ready()
    return app.server
  },
  async nest() {
    require('reflect-metadata')
    const { Module, Controller, All, Req, Param } = require('@nestjs/common')
    const { NestFactory } = require('@nestjs/core')
    class Shop {
      run(what, req) {
        return shop[what]({ ...req.query, ...req.body })
      }
    }
    All(':what')(Shop.prototype, 'run', Object.getOwnPropertyDescriptor(Shop.prototype, 'run'))
    Param('what')(Shop.prototype, 'run', 0)
    Req()(Shop.prototype, 'run', 1)
    Controller()(Shop)
    class App {}
    Module({ controllers: [Shop] })(App)
    const app = await NestFactory.create(App, { logger: false })
    await app.init()
    return app.getHttpServer()
  },
}

;(await make[process.env.FRAMEWORK]()).listen(8000, '0.0.0.0')
