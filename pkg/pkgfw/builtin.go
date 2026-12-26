// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import "strings"

// builtinMalicious is a small offline list of well-documented malicious
// package releases, so the firewall refuses them even before the full OSV
// malicious-package list is downloaded with `kestiro packages update`.
func builtinMalicious() []*OSV {
	all := func() []OSVRange {
		return []OSVRange{{Type: "SEMVER", Events: []OSVEvent{{Introduced: "0"}}}}
	}
	allPy := func() []OSVRange {
		return []OSVRange{{Type: "ECOSYSTEM", Events: []OSVEvent{{Introduced: "0"}}}}
	}
	return []*OSV{
		{ID: "BUILTIN-MAL-npm-event-stream", Summary: "event-stream 3.3.6 pulled in flatmap-stream, which stole cryptocurrency wallet keys (2018)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: NPM, Name: "event-stream"}, Versions: []string{"3.3.6"}}}},
		{ID: "BUILTIN-MAL-npm-flatmap-stream", Summary: "flatmap-stream carried code that stole cryptocurrency wallet keys (2018)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: NPM, Name: "flatmap-stream"}, Ranges: all()}}},
		{ID: "BUILTIN-MAL-npm-ua-parser-js", Summary: "Hijacked ua-parser-js releases installed a crypto-miner and a password stealer (2021)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: NPM, Name: "ua-parser-js"}, Versions: []string{"0.7.29", "0.8.0", "1.0.0"}}}},
		{ID: "BUILTIN-MAL-npm-coa", Summary: "Hijacked coa releases ran a password-stealing install script (2021)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: NPM, Name: "coa"}, Versions: []string{"2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3"}}}},
		{ID: "BUILTIN-MAL-npm-rc", Summary: "Hijacked rc releases ran a password-stealing install script (2021)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: NPM, Name: "rc"}, Versions: []string{"1.2.9", "1.3.9", "2.3.9"}}}},
		{ID: "BUILTIN-MAL-npm-crossenv", Summary: "crossenv imitated cross-env and sent environment variables to an attacker (2017)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: NPM, Name: "crossenv"}, Ranges: all()}}},
		{ID: "BUILTIN-MAL-pypi-jeilyfish", Summary: "jeIlyfish imitated jellyfish and stole SSH and GPG keys (2019)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: PyPI, Name: "jeIlyfish"}, Ranges: allPy()}}},
		{ID: "BUILTIN-MAL-pypi-python3-dateutil", Summary: "python3-dateutil imitated python-dateutil and pulled in a key stealer (2019)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: PyPI, Name: "python3-dateutil"}, Ranges: allPy()}}},
		{ID: "BUILTIN-MAL-pypi-colourama", Summary: "colourama imitated colorama and swapped cryptocurrency addresses on the clipboard (2018)",
			Affected: []OSVAffected{{Package: OSVPackage{Ecosystem: PyPI, Name: "colourama"}, Ranges: allPy()}}},
	}
}

// LoadBuiltin adds the built-in malicious list to d.
func (d *DB) LoadBuiltin() {
	for _, o := range builtinMalicious() {
		d.Add(o)
	}
}

// Popular package names, used to spot look-alike (typosquatted) names.
var popular = map[string][]string{
	NPM: {"react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "debug", "moment", "request",
		"vue", "typescript", "webpack", "eslint", "prettier", "jest", "mocha", "uuid", "yargs", "async", "bluebird",
		"underscore", "jquery", "color", "colour", "classnames", "prop-types", "dotenv", "cross-env", "rimraf", "mkdirp", "glob",
		"minimist", "semver", "fs-extra", "body-parser", "cors", "morgan", "mongoose", "mysql", "mysql2", "redis",
		"socket.io", "next", "nuxt", "rxjs", "tslib", "core-js", "colors", "inquirer", "node-fetch", "cheerio",
		"puppeteer", "sharp", "bcrypt", "bcryptjs", "jsonwebtoken", "passport", "nodemon", "concurrently", "husky",
		"lint-staged", "styled-components", "redux", "react-redux", "react-router", "react-router-dom", "graphql",
		"sequelize", "knex", "handlebars", "marked", "cookie-parser", "helmet", "multer", "nodemailer", "aws-sdk",
		"firebase", "electron", "vite", "rollup", "esbuild", "postcss", "tailwindcss", "autoprefixer", "chart.js",
		"date-fns", "dayjs", "luxon", "ramda", "immutable", "jsdom", "supertest", "sinon", "karma", "cypress",
		"playwright", "winston", "bunyan", "http-proxy", "express-session", "validator", "xml2js", "js-yaml",
		"iconv-lite", "path-to-regexp", "ua-parser-js", "event-stream", "babel-core", "webpack-cli", "nanoid",
		"openai", "zod", "prisma", "typeorm", "nestjs", "socket.io-client", "qs", "superagent", "formidable"},
	PyPI: {"requests", "urllib3", "numpy", "pandas", "boto3", "botocore", "setuptools", "six", "python-dateutil",
		"pyyaml", "certifi", "idna", "charset-normalizer", "typing-extensions", "s3transfer", "wheel", "cryptography",
		"jmespath", "packaging", "pyasn1", "attrs", "pytz", "protobuf", "jinja2", "markupsafe", "click", "flask",
		"django", "werkzeug", "colorama", "pydantic", "sqlalchemy", "psycopg2", "psycopg2-binary", "pillow", "scipy",
		"matplotlib", "scikit-learn", "tensorflow", "torch", "keras", "beautifulsoup4", "lxml", "selenium", "pytest",
		"tqdm", "aiohttp", "httpx", "fastapi", "uvicorn", "gunicorn", "celery", "redis", "pymongo", "paramiko",
		"docutils", "pygments", "tornado", "jellyfish", "simplejson", "chardet", "pyopenssl", "cffi", "pycparser",
		"decorator", "filelock", "platformdirs", "virtualenv", "toml", "tomli", "black", "flake8", "mypy", "isort",
		"pylint", "coverage", "mock", "openai", "anthropic", "langchain", "transformers", "huggingface-hub",
		"opencv-python", "sympy", "networkx", "seaborn", "plotly", "streamlit", "python-dotenv", "pyjwt", "bcrypt",
		"rich", "typer", "httplib2", "google-auth", "grpcio", "openpyxl", "xlrd", "pyarrow", "dask", "numba"},
}

// damerau is the optimal string alignment distance, capped at max+1.
func damerau(a, b string, max int) int {
	if d := len(a) - len(b); d > max || -d > max {
		return max + 1
	}
	ra, rb := []rune(a), []rune(b)
	prev2 := make([]int, len(rb)+1)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		best := cur[0]
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
			best = min(best, cur[j])
		}
		if best > max {
			return max + 1
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(rb)]
}

// LookAlike returns the popular package a name imitates, or "". Names that
// are themselves popular, scoped npm names and short names are skipped.
func LookAlike(eco, name string) string {
	n := NormalizeName(eco, name)
	if len(n) < 5 || strings.HasPrefix(n, "@") {
		return ""
	}
	list := popular[eco]
	for _, p := range list {
		if NormalizeName(eco, p) == n {
			return ""
		}
	}
	// Look-alike letters (rn/m, l/I already folded by lower case).
	folded := strings.NewReplacer("rn", "m", "0", "o", "1", "l", "vv", "w").Replace(n)
	for _, p := range list {
		pn := NormalizeName(eco, p)
		if len(pn) < 5 {
			continue
		}
		if folded == pn || damerau(n, pn, 1) <= 1 {
			return p
		}
		// Separator games: cross_env, crossenv, cross.env against cross-env.
		strip := func(s string) string { return strings.NewReplacer("-", "", "_", "", ".", "").Replace(s) }
		if strip(n) == strip(pn) {
			return p
		}
	}
	return ""
}
