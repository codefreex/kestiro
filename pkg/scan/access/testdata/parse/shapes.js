import express, { Router as R } from 'express';
const { auth: { check = always } } = require('./auth');
const total = items?.map(({ price, qty = 1 }) => price * qty) ?? [];
const text = `Hello ${user.name}, you owe ${total}`;
const re = /[/\]]+/g.test(path) ? 'a' : "b";
async function* list(a, ...rest) {
  for await (const x of rest) yield x;
  label: for (let i = 0; i < 3; i++) { if (i) continue label; else break; }
  do { a--; } while (a > 0)
  switch (a) { case 1: case 2: return a; default: throw new Error('no') }
}
class Box extends Base {
  #secret = 1;
  static of(x) { return new Box(x) }
  get size() { return this.#secret }
  save = async () => { try { await this.put() } catch { return null } finally { done() } };
}
const el = <Row key={id} {...props} onClick={() => go(id)}>{name && <b>{name}</b>} text</Row>;
export default { get: list, async post(req) { return req.body }, ['x' + 1]: 2 }
