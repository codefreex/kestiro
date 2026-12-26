// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// The same shop as app.mjs, as Next.js route handlers in a production build.

import { exec } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { promisify } from 'node:util'
import pg from 'pg'
import ejs from 'ejs'
import yaml from 'js-yaml'

export const dynamic = 'force-dynamic'
let pool
const db = () => (pool ||= new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 4 }))

const shop = {
  hello: async (q) => `Hello ${q.name}`,
  items: async (q) => (await db().query(`SELECT name FROM items WHERE id = ${q.id}`)).rows.map((r) => r.name).join('\n'),
  find: async (q) => (await db().query('SELECT name FROM items WHERE name = $1', [q.name])).rows.map((r) => r.name).join('\n'),
  ping: async (q) => (await promisify(exec)('echo pinging ' + q.host)).stdout,
  file: async (q) => fs.promises.readFile(path.join(process.env.DOCS, q.name), 'utf8'),
  fetch: async (q) => (await fetch(q.url, { cache: 'no-store' })).text(),
  partners: async () => (await fetch(process.env.INSIDE + '/partners', { cache: 'no-store' })).text(),
  greet: async (q) => ejs.render('Hello ' + q.name),
  load: async (q) => JSON.stringify(yaml.load(q.data)),
  note: async (q) => 'saved ' + q.text.length,
}

async function answer(req, { params }) {
  const { what } = await params
  const q = Object.fromEntries(new URL(req.url).searchParams)
  if (req.method === 'POST') {
    const text = await req.text()
    Object.assign(q, req.headers.get('content-type')?.includes('json') ? JSON.parse(text) : Object.fromEntries(new URLSearchParams(text)))
  }
  return new Response(await shop[what](q))
}

export { answer as GET, answer as POST }
