// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
'use strict'

// Next.js copies packages into its own build, where nobody can watch them.
// In next.config.js:
//   module.exports = require('@kestiro/protect/next')({ ...your settings })
// The packages below then load from node_modules as in any other app.

const path = require('node:path')
const { createRequire } = require('node:module')

const PACKAGES = ['pg', 'postgres', 'mysql2', 'mysql', 'sqlite3', 'better-sqlite3', 'tedious', 'mssql', 'oracledb', 'sequelize', 'knex', 'typeorm',
  'ejs', 'pug', 'handlebars', 'nunjucks', 'lodash', 'node-serialize', 'js-yaml', '@kestiro/protect']

function version() {
  try {
    return parseInt(createRequire(path.join(process.cwd(), 'package.json'))('next/package.json').version, 10)
  } catch {
    return 15
  }
}

function add(config = {}, next = version()) {
  const out = { ...config }
  const joined = (list) => [...new Set([...(list || []), ...PACKAGES])].filter((p) => !(config.transpilePackages || []).includes(p))
  if (next >= 15) out.serverExternalPackages = joined(config.serverExternalPackages)
  else out.experimental = { ...config.experimental, serverComponentsExternalPackages: joined(config.experimental?.serverComponentsExternalPackages) }
  return out
}

module.exports = (config) => (typeof config === 'function' ? async (...args) => add(await config(...args)) : add(config))
module.exports.add = add
module.exports.PACKAGES = PACKAGES
