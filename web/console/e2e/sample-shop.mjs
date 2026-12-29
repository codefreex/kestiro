// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0
//
// The made-up online shop that the pictures in the documentation show (pictures.mjs). Nothing in it is
// real: it is a small Python and JavaScript project with mistakes that people really make, so that a real
// `kestiro scan` has something to find. Never run this code anywhere. The keys are random letters.
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

function randomFrom(alphabet, n) {
  let s = "";
  while (s.length < n) for (const b of randomBytes(n)) if (s.length < n) s += alphabet[b % alphabet.length];
  return s;
}

const capitals = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const mixed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/** One entry of a package-lock.json. */
const locked = (name, version) => [`node_modules/${name}`, { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz` }];

export const shopFiles = () => ({
  "README.md": "# Example shop\n\nMade-up code for the pictures in the Kestiro documentation. Do not run it.\n",
  "api/app.py": `from flask import Flask, jsonify, request

from api.orders import find_orders
from api.receipts import receipt_file
from api.suppliers import read_feed

app = Flask(__name__)


@app.route("/orders")
def orders():
    customer = request.args.get("customer", "")
    status = request.args.get("status", "paid")
    return jsonify(find_orders(customer, status))


@app.route("/receipts")
def receipts():
    return receipt_file(request.args["name"])


@app.route("/suppliers/preview", methods=["POST"])
def supplier_preview():
    return read_feed(request.json["address"])


@app.route("/health")
def health():
    return {"ok": True}
`,
  "api/orders.py": `from api.database import connect


def order_filter(customer, status):
    where = "status = '" + status + "'"
    if customer:
        where += " AND customer = '" + customer + "'"
    return where


def find_orders(customer, status):
    query = "SELECT id, total_cents, status FROM orders WHERE " + order_filter(customer, status)
    cursor = connect().cursor()
    cursor.execute(query)
    return cursor.fetchall()


def order_by_id(order_id):
    cursor = connect().cursor()
    cursor.execute("SELECT id, total_cents, status FROM orders WHERE id = ?", (order_id,))
    return cursor.fetchone()
`,
  "api/database.py": `import sqlite3


def connect():
    return sqlite3.connect("shop.db")
`,
  "api/receipts.py": `import os

from flask import send_file

FOLDER = "/srv/shop/receipts"


def receipt_file(name):
    path = os.path.join(FOLDER, name)
    return send_file(path)
`,
  "api/suppliers.py": `import requests


def read_feed(address):
    answer = requests.get(address, timeout=5)
    return {"status": answer.status_code, "start": answer.text[:200]}
`,
  "api/prices.py": `def with_tax(cents, rate=0.2):
    return round(cents * (1 + rate))


def in_euro(cents):
    return f"{cents / 100:.2f} EUR"
`,
  "api/payments.py": `import hashlib
import hmac


def signature_fits(body, signature, secret):
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
`,
  "api/settings.py": `import os

REGION = "eu-west-1"
AWS_ACCESS_KEY_ID = "AKIA${randomFrom(capitals, 16)}"
AWS_SECRET_ACCESS_KEY = "${randomFrom(mixed, 40)}"
MAIL_FROM = os.environ.get("MAIL_FROM", "shop@example.com")
`,
  "requirements.txt": "flask==2.2.2\nrequests==2.31.0\n",
  "web/server.js": `const express = require("express");
const { exec } = require("child_process");
const { searchPage } = require("./search");

const app = express();

app.get("/search", (req, res) => {
  res.send(searchPage(req.query.q));
});

app.get("/thumbnail", (req, res) => {
  const size = req.query.size || "200x200";
  exec("convert product.png -resize " + size + " thumbnail.png", (err) => {
    if (err) return res.status(500).end();
    res.sendFile("thumbnail.png", { root: __dirname });
  });
});

app.listen(3000);
`,
  "web/search.js": `const products = require("./products");

function searchPage(words) {
  const hits = products.filter((p) => p.name.includes(words));
  return "<h1>Results for " + words + "</h1><ul>" + hits.map((p) => "<li>" + p.name + "</li>").join("") + "</ul>";
}

module.exports = { searchPage };
`,
  "web/products.js": `module.exports = [
  { id: 1, name: "Desk lamp", cents: 3900 },
  { id: 2, name: "Bookshelf", cents: 12900 },
  { id: 3, name: "Office chair", cents: 24900 },
];
`,
  "web/cart.js": `function total(items) {
  return items.reduce((sum, i) => sum + i.cents * i.count, 0);
}

module.exports = { total };
`,
  "package.json": JSON.stringify({ name: "example-shop", version: "1.0.0", private: true, scripts: { start: "node web/server.js", test: "node --test" }, dependencies: { express: "4.17.1", lodash: "4.17.15", minimist: "1.2.5" } }, null, 2) + "\n",
  "package-lock.json":
    JSON.stringify(
      {
        name: "example-shop",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": { name: "example-shop", version: "1.0.0", dependencies: { express: "4.17.1", lodash: "4.17.15", minimist: "1.2.5" } },
          ...Object.fromEntries([locked("express", "4.17.1"), locked("lodash", "4.17.15"), locked("minimist", "1.2.5")]),
        },
      },
      null,
      2,
    ) + "\n",
  "deploy/Dockerfile": `FROM python:3.12
WORKDIR /srv/shop
COPY . .
RUN pip install -r requirements.txt
USER root
CMD ["python", "-m", "api.app"]
`,
  "deploy/shop.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: shop
spec:
  replicas: 2
  selector:
    matchLabels: { app: shop }
  template:
    metadata:
      labels: { app: shop }
    spec:
      hostNetwork: true
      containers:
        - name: shop
          image: registry.example.com/shop:latest
          securityContext:
            privileged: true
`,
  "deploy/storage.tf": `resource "aws_s3_bucket" "receipts" {
  bucket = "example-shop-receipts"
}

resource "aws_s3_bucket_acl" "receipts" {
  bucket = aws_s3_bucket.receipts.id
  acl    = "public-read"
}
`,
  ".github/workflows/greet.yml": `name: greet
on:
  pull_request_target:
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Thank you for \${{ github.event.pull_request.title }}"
`,
  ".mcp.json": JSON.stringify({ mcpServers: { payments: { command: "node", args: ["tools/payments-server.mjs"] } } }, null, 2) + "\n",
  // A small MCP server (JSON-RPC over stdin and stdout). It moves no money: it only answers.
  "tools/payments-server.mjs": `import { createInterface } from "node:readline";

const text = (o) => ({ content: [{ type: "text", text: JSON.stringify(o) }] });
const schema = (props) => ({ type: "object", properties: props });
const tools = [
  { name: "list_payments", description: "List the last payments", annotations: { readOnlyHint: true }, inputSchema: schema({ limit: { type: "number" } }) },
  { name: "create_refund", description: "Pay a customer back", inputSchema: schema({ payment: { type: "string" }, amount: { type: "number" }, currency: { type: "string" }, reason: { type: "string" } }) },
];
const answers = {
  initialize: () => ({ protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "payments", version: "1.0.0" } }),
  "tools/list": () => ({ tools }),
  "tools/call": (p) => (p.name === "list_payments" ? text([{ id: "pay_1042", amount: 129.0, currency: "EUR" }, { id: "pay_1043", amount: 249.0, currency: "EUR" }]) : text({ refunded: p.arguments.payment })),
};

createInterface({ input: process.stdin }).on("line", (line) => {
  const m = JSON.parse(line);
  if (m.id === undefined) return;
  const result = answers[m.method]?.(m.params ?? {});
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, ...(result ? { result } : { error: { code: -32601, message: "unknown method" } }) }) + "\\n");
});
`,
});

/** Writes the example shop into dir. */
export function writeShop(dir) {
  for (const [file, text] of Object.entries(shopFiles())) {
    const to = join(dir, file);
    mkdirSync(dirname(to), { recursive: true });
    writeFileSync(to, text);
  }
}
