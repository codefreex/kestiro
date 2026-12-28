// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/access"
)

// Who may do what (DET-010, DET-011, DET-015, DET-016): package access works
// out the routes of the project, the checks in front of them and what they do
// with stored records, and reports where one user reaches the data or the
// rights of another. Here its findings become hits, one rule for each kind of
// flaw. Reading code never proves one of them, so they are likely or leads.

const (
	cvssUserHigh   = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
	cvssUserWrite  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
	cvssUserChange = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"
	cvssUserMedium = "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"
	cvssCrossSite  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"
)

// accessRule adds one rule of the access checks. The fixture is a small file
// with the flaw and its twin without it.
func accessRule(name string, kind Kind, cwe string, sev core.Severity, cvss, title, desc, fix, file, bad, good string) {
	langs := []Lang{LangJS, LangPython, LangPHP, LangJava, LangKotlin, LangCSharp, LangGo, LangRuby}
	register(&Rule{ID: "access." + name, Kind: kind, CWE: cwe, Severity: sev, Title: title, Description: desc, Remediation: fix, CVSS: cvss,
		Languages: langs, Fixture: &Fixture{Path: file, Positive: bad, Negative: good}})
}

const (
	expressApp = `const express = require('express')
const session = require('express-session')
const { Order, User, Coupon, Account } = require('./models')
const app = express()
app.use(express.json())
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { sameSite: 'lax' } }))
const signedIn = (req, res, next) => req.session.userId ? next() : res.status(401).end()
app.post('/login', async (req, res) => {
  const user = await User.findOne({ where: { email: req.body.email } })
  if (!user || !await bcrypt.compare(req.body.password, user.passwordHash)) return res.status(401).end()
  req.session.userId = user.id
  req.session.role = user.role
  res.end()
})
`
	flaskApp = `from flask import Flask, request, session, jsonify, abort, redirect
from flask_login import login_required, current_user
from models import db, Order, User
app = Flask(__name__)

`
)

func init() {
	accessRule(access.RuleOtherUser, KindCode, "CWE-639", core.SevHigh, cvssUserHigh,
		"One user can reach another user's records",
		"The record is chosen by an id from the request, and nothing compares its owner with the signed-in user. By trying other ids, a user opens or changes what belongs to somebody else.",
		"Look the record up by its id and by the signed-in user in one query, and answer 404 when nothing is found.",
		"src/orders.js",
		expressApp+`app.get('/orders/:id', signedIn, async (req, res) => {
  const order = await Order.findOne({ where: { id: req.params.id } })
  res.json(order)
})
app.delete('/orders/:id', signedIn, async (req, res) => {
  await Order.destroy({ where: { id: req.params.id, userId: req.session.userId } })
  res.end()
})
`,
		expressApp+`app.get('/orders/:id', signedIn, async (req, res) => {
  const order = await Order.findOne({ where: { id: req.params.id, userId: req.session.userId } })
  res.json(order)
})
app.delete('/orders/:id', signedIn, async (req, res) => {
  await Order.destroy({ where: { id: req.params.id, userId: req.session.userId } })
  res.end()
})
`)
	accessRule(access.RuleNoSignIn, KindCode, "CWE-306", core.SevHigh, cvssNetHigh,
		"A route works without signing in",
		"Routes that use the same records ask for a signed-in user, but this one does not. Anyone on the network can call it.",
		"Put the same sign-in check in front of this route as in front of the others, or better: check every route by default and list the open ones.",
		"src/orders.js",
		expressApp+`app.get('/orders', signedIn, async (req, res) => res.json(await Order.findAll({ where: { userId: req.session.userId } })))
app.post('/orders', signedIn, async (req, res) => res.json(await Order.create({ item: req.body.item, userId: req.session.userId })))
app.delete('/orders/:id', async (req, res) => {
  await Order.destroy({ where: { id: req.params.id } })
  res.end()
})
`,
		expressApp+`app.get('/orders', signedIn, async (req, res) => res.json(await Order.findAll({ where: { userId: req.session.userId } })))
app.post('/orders', signedIn, async (req, res) => res.json(await Order.create({ item: req.body.item, userId: req.session.userId })))
app.delete('/orders/:id', signedIn, async (req, res) => {
  await Order.destroy({ where: { id: req.params.id, userId: req.session.userId } })
  res.end()
})
`)
	accessRule(access.RuleNoSignInAny, KindCode, "CWE-306", core.SevMedium, cvssNetMedium,
		"Nothing in this application asks who is calling",
		"The application changes stored data and no route asks for a signed-in user. That is fine only when something in front of it checks the caller, or when everybody may do this.",
		"Add a sign-in check to the routes that change data, or make sure that the application can only be reached through something that checks the caller.",
		"src/notes.js",
		`const express = require('express')
const { Note, Invoice } = require('./models')
const app = express()
app.get('/invoices', async (req, res) => res.json(await Invoice.findAll()))
app.post('/invoices', async (req, res) => res.json(await Invoice.create({ amount: 10, note: req.body.note })))
app.delete('/invoices/:id', async (req, res) => { await Invoice.destroy({ where: { id: req.params.id } }); res.end() })
`,
		`const express = require('express')
const { Invoice } = require('./models')
const { requireAuth } = require('./auth')
const app = express()
app.use(requireAuth)
app.get('/invoices', async (req, res) => res.json(await Invoice.findAll({ where: { userId: req.user.id } })))
app.post('/invoices', async (req, res) => res.json(await Invoice.create({ amount: 10, note: req.body.note, userId: req.user.id })))
app.delete('/invoices/:id', async (req, res) => { await Invoice.destroy({ where: { id: req.params.id, userId: req.user.id } }); res.end() })
`)
	accessRule(access.RuleNoRole, KindCode, "CWE-862", core.SevHigh, cvssUserWrite,
		"A route for administrators does not check the role",
		"The caller has to be signed in, but nothing checks that he is an administrator. Every user can do what only staff should do.",
		"Check the role in front of the route, as the other administration routes do.",
		"src/admin.js",
		expressApp+`const admin = (req, res, next) => req.session.role === 'admin' ? next() : res.status(403).end()
app.get('/admin/users', signedIn, admin, async (req, res) => res.json(await User.findAll()))
app.delete('/admin/users/:id', signedIn, async (req, res) => {
  await User.destroy({ where: { id: req.params.id } })
  res.end()
})
`,
		expressApp+`const admin = (req, res, next) => req.session.role === 'admin' ? next() : res.status(403).end()
app.get('/admin/users', signedIn, admin, async (req, res) => res.json(await User.findAll()))
app.delete('/admin/users/:id', signedIn, admin, async (req, res) => {
  await User.destroy({ where: { id: req.params.id } })
  res.end()
})
`)
	accessRule(access.RuleHollowCheck, KindCode, "CWE-863", core.SevHigh, cvssNetHigh,
		"A check lets everybody through",
		"The check runs, but the request goes on even when it fails, or the check only covers some ways to call the route.",
		"Stop the request when the check fails: return right after the answer, and check every request method.",
		"src/orders.js",
		`const express = require('express')
const jwt = require('jsonwebtoken')
const { Order } = require('./models')
const app = express()
const signedIn = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.KEY)
  } catch (e) {
    console.log('not signed in')
  }
  next()
}
app.get('/orders', signedIn, async (req, res) => res.json(await Order.findAll()))
app.delete('/orders/:id', signedIn, async (req, res) => { await Order.destroy({ where: { id: req.params.id } }); res.end() })
`,
		`const express = require('express')
const jwt = require('jsonwebtoken')
const { Order } = require('./models')
const app = express()
const signedIn = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.KEY)
  } catch (e) {
    return res.status(401).end()
  }
  next()
}
app.get('/orders', signedIn, async (req, res) => res.json(await Order.findAll({ where: { userId: req.user.id } })))
app.delete('/orders/:id', signedIn, async (req, res) => { await Order.destroy({ where: { id: req.params.id, userId: req.user.id } }); res.end() })
`)
	accessRule(access.RuleMassAssign, KindCode, "CWE-915", core.SevHigh, cvssUserWrite,
		"The caller can set fields that he should not decide",
		"The whole request is stored in the record. The caller can add fields such as the role, the balance or the owner, and they are stored too.",
		"Pick the fields that the caller may change by name, and set the others in the code.",
		"app/models.py",
		flaskApp+`class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))
    is_admin = db.Column(db.Boolean, default=False)

@app.route('/profile', methods=['POST'])
@login_required
def profile():
    account = Account.query.get(current_user.id)
    for key, value in request.json.items():
        setattr(account, key, value)
    db.session.commit()
    return 'ok'
`,
		flaskApp+`class Account(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80))
    is_admin = db.Column(db.Boolean, default=False)

@app.route('/profile', methods=['POST'])
@login_required
def profile():
    account = Account.query.get(current_user.id)
    account.name = request.json['name']
    db.session.commit()
    return 'ok'
`)
	accessRule(access.RuleRoleField, KindCode, "CWE-269", core.SevHigh, cvssUserWrite,
		"The caller can choose the role of an account",
		"The role of an account is read from the request and stored without checking that the caller may give it. A user can make himself an administrator.",
		"Give new accounts the lowest role in the code, and let only administrators change it on a route that checks their role.",
		"app/register.py",
		flaskApp+`@app.route('/register', methods=['POST'])
def register():
    user = User(email=request.form['email'], password=generate_password_hash(request.form['password']), role=request.form.get('role', 'user'))
    db.session.add(user)
    db.session.commit()
    return 'ok'
`,
		flaskApp+`@app.route('/register', methods=['POST'])
def register():
    user = User(email=request.form['email'], password=generate_password_hash(request.form['password']), role='user')
    db.session.add(user)
    db.session.commit()
    return 'ok'
`)
	accessRule(access.RuleClaimed, KindCode, "CWE-290", core.SevHigh, cvssNetHigh,
		"The application believes whoever says who he is",
		"The identity or the role of the caller is read from something the caller can write himself: a plain cookie, a header, or a token whose signature nobody checks.",
		"Keep the identity of the caller in a session on the server, or in a token whose signature is checked before anything in it is used.",
		"app/orders.py",
		flaskApp+`@app.route('/orders')
def orders():
    user_id = request.cookies.get('user_id')
    return jsonify([o.total for o in Order.query.filter_by(user_id=user_id).all()])
`,
		flaskApp+`@app.route('/orders')
def orders():
    if 'user_id' not in session:
        abort(401)
    return jsonify([o.total for o in Order.query.filter_by(user_id=session['user_id']).all()])
`)
	accessRule(access.RuleNoProof, KindCode, "CWE-287", core.SevCritical, cvssNetCritical,
		"Anyone can sign in as another user",
		"A session starts for the account that the request names, without a password, a code or another proof that it is the caller's.",
		"Check a password, a one-time code or the answer of an identity provider before the session starts.",
		"app/login.py",
		flaskApp+`@app.route('/login', methods=['POST'])
def login():
    user = User.query.filter_by(email=request.form['email']).first()
    if user is None:
        abort(401)
    session['user_id'] = user.id
    return redirect('/')
`,
		flaskApp+`@app.route('/login', methods=['POST'])
def login():
    user = User.query.filter_by(email=request.form['email']).first()
    if user is None or not check_password_hash(user.password, request.form['password']):
        abort(401)
    session['user_id'] = user.id
    return redirect('/')
`)
	accessRule(access.RulePrice, KindCode, "CWE-472", core.SevHigh, cvssUserChange,
		"The caller decides the price",
		"The amount to pay is taken from the request. A caller can send a smaller one and pay less.",
		"Take the price from your own records by the id of the product, and work the total out on the server.",
		"src/checkout.js",
		expressApp+`app.post('/checkout', signedIn, async (req, res) => {
  const pay = await stripe.paymentIntents.create({ amount: req.body.amount, currency: 'usd' })
  res.json({ secret: pay.client_secret })
})
`,
		expressApp+`app.post('/checkout', signedIn, async (req, res) => {
  const order = await Order.findOne({ where: { id: req.body.orderId, userId: req.session.userId } })
  const pay = await stripe.paymentIntents.create({ amount: order.total, currency: 'usd' })
  res.json({ secret: pay.client_secret })
})
`)
	accessRule(access.RuleNegative, KindCode, "CWE-1284", core.SevMedium, cvssUserChange,
		"An amount below zero is accepted",
		"An amount from the request is added or taken away without a check that it is above zero. With a negative number, money flows the wrong way.",
		"Refuse amounts that are not above zero before they are used.",
		"src/transfer.js",
		expressApp+`app.post('/transfer', signedIn, async (req, res) => {
  const amount = Number(req.body.amount)
  const from = await Account.findOne({ where: { userId: req.session.userId } })
  if (from.balance < amount) return res.status(400).end()
  await Account.decrement({ balance: amount }, { where: { userId: req.session.userId } })
  await Account.increment({ balance: amount }, { where: { number: req.body.to } })
  res.end()
})
`,
		expressApp+`app.post('/transfer', signedIn, async (req, res) => {
  const amount = Number(req.body.amount)
  if (!(amount > 0)) return res.status(400).end()
  const from = await Account.findOne({ where: { userId: req.session.userId } })
  if (from.balance < amount) return res.status(400).end()
  await Account.decrement({ balance: amount }, { where: { userId: req.session.userId } })
  await Account.increment({ balance: amount }, { where: { number: req.body.to } })
  res.end()
})
`)
	accessRule(access.RuleRace, KindCode, "CWE-362", core.SevMedium, cvssUserMedium,
		"Two requests at once can use the same thing twice",
		"A balance, a coupon or a stock is read, checked and stored in separate steps. Requests that arrive at the same moment all pass the check before the first of them stores the change.",
		"Make the check and the change one step: a conditional update that you check for changed rows, or a transaction that locks the row.",
		"src/coupon.js",
		expressApp+`app.post('/redeem', signedIn, async (req, res) => {
  const coupon = await Coupon.findOne({ where: { code: req.body.code } })
  if (!coupon || coupon.used) return res.status(400).end()
  const account = await Account.findOne({ where: { userId: req.session.userId } })
  account.balance = account.balance + coupon.value
  await account.save()
  coupon.used = true
  await coupon.save()
  res.end()
})
`,
		expressApp+`app.post('/redeem', signedIn, async (req, res) => {
  await sequelize.transaction(async (t) => {
    const coupon = await Coupon.findOne({ where: { code: req.body.code }, lock: t.LOCK.UPDATE, transaction: t })
    if (!coupon || coupon.used) return res.status(400).end()
    const account = await Account.findOne({ where: { userId: req.session.userId }, lock: t.LOCK.UPDATE, transaction: t })
    account.balance = account.balance + coupon.value
    await account.save({ transaction: t })
    coupon.used = true
    await coupon.save({ transaction: t })
    res.end()
  })
})
`)
	accessRule(access.RuleAgain, KindCode, "CWE-837", core.SevMedium, cvssUserMedium,
		"Something meant for once can be had again and again",
		"A free trial, a bonus, a refund, a coupon or a vote is given out each time the route is called. Nothing remembers that this user, or this order, already had it.",
		"Store that the benefit was given, look at that before you give it, and let the database refuse a second one, for example with a unique index.",
		"src/trial.js",
		expressApp+`app.post('/billing/trial', signedIn, async (req, res) => {
  const user = await User.findByPk(req.session.userId)
  user.plan = 'pro'
  user.trialEndsAt = new Date(Date.now() + 14 * 86400000)
  await user.save()
  res.json({ plan: user.plan })
})
`,
		expressApp+`app.post('/billing/trial', signedIn, async (req, res) => {
  const user = await User.findByPk(req.session.userId)
  if (user.trialEndsAt) return res.status(409).end()
  user.plan = 'pro'
  user.trialEndsAt = new Date(Date.now() + 14 * 86400000)
  await user.save()
  res.json({ plan: user.plan })
})
`)
	accessRule(access.RuleUnpaid, KindCode, "CWE-841", core.SevHigh, cvssUserChange,
		"An order counts as paid without a payment",
		"A route that the buyer can call sets the order to paid, and nobody asks the payment service whether money arrived. The page after a payment has an address that anyone can open by hand.",
		"Ask the payment service for the state of the payment on the server, or set the order to paid only from its signed message, and compare the amount.",
		"src/paid.js",
		expressApp+`app.get('/checkout/success', signedIn, async (req, res) => {
  const order = await Order.findOne({ where: { id: req.query.order, userId: req.session.userId } })
  if (!order) return res.status(404).end()
  order.status = 'paid'
  await order.save()
  res.render('thanks', { order })
})
`,
		expressApp+`app.get('/checkout/success', signedIn, async (req, res) => {
  const order = await Order.findOne({ where: { id: req.query.order, userId: req.session.userId } })
  if (!order) return res.status(404).end()
  const checkout = await stripe.checkout.sessions.retrieve(order.checkoutId)
  if (checkout.payment_status !== 'paid') return res.status(402).end()
  order.status = 'paid'
  await order.save()
  res.render('thanks', { order })
})
`)
	accessRule(access.RuleBelowZero, KindCode, "CWE-1284", core.SevHigh, cvssUserChange,
		"More can be taken out than there is",
		"An amount is taken off a balance or a credit, and nothing looks how much is left. A user can spend what he does not have.",
		"Take the amount off only when enough is left, in one step: update the row where the balance is at least the amount, and refuse when no row changed.",
		"src/withdraw.js",
		expressApp+`app.post('/withdraw', signedIn, async (req, res) => {
  const amount = Number(req.body.amount)
  if (!(amount > 0)) return res.status(400).end()
  await Account.decrement({ balance: amount }, { where: { userId: req.session.userId } })
  await payouts.send(req.session.userId, amount)
  res.end()
})
`,
		expressApp+`app.post('/withdraw', signedIn, async (req, res) => {
  const amount = Number(req.body.amount)
  if (!(amount > 0)) return res.status(400).end()
  const [changed] = await Account.update({ balance: sequelize.literal('balance - ' + amount) }, { where: { userId: req.session.userId, balance: { [Op.gte]: amount } } })
  if (!changed) return res.status(400).end()
  await payouts.send(req.session.userId, amount)
  res.end()
})
`)
	accessRule(access.RuleUpload, KindCode, "CWE-434", core.SevHigh, cvssNetCritical,
		"Uploaded files are not checked",
		"A file is stored with the name or the type that the caller chose. Depending on the folder, it runs as code on the server or as a script in the browser of other users.",
		"Allow only the types you need, check the content, store the file under a name of your own outside the public folder, and serve it with a fixed type.",
		"upload.php",
		`<?php
session_start();
if (!isset($_SESSION['user_id'])) { http_response_code(401); exit; }
$target = 'uploads/' . basename($_FILES['file']['name']);
move_uploaded_file($_FILES['file']['tmp_name'], $target);
echo 'Stored';
`,
		`<?php
session_start();
if (!isset($_SESSION['user_id'])) { http_response_code(401); exit; }
$info = getimagesize($_FILES['file']['tmp_name']);
if ($info === false || $info[2] !== IMAGETYPE_PNG) { http_response_code(400); exit; }
$target = '/var/data/uploads/' . bin2hex(random_bytes(16)) . '.png';
move_uploaded_file($_FILES['file']['tmp_name'], $target);
echo 'Stored';
`)
	accessRule(access.RuleCSRF, KindCode, "CWE-352", core.SevMedium, cvssCrossSite,
		"Other sites can act in the name of a signed-in user",
		"The caller is known by a cookie, which the browser adds to every request, also to one that another site starts. Nothing checks that a change comes from the application's own pages.",
		"Put a secret token into every form and check it on every request that changes data, and set the session cookie to SameSite=Lax or Strict.",
		"app/email.py",
		flaskApp+`@app.route('/settings', methods=['POST'])
@login_required
def settings():
    current_user.phone = request.form['phone']
    db.session.commit()
    return redirect('/settings')
`,
		`from flask_wtf.csrf import CSRFProtect
`+flaskApp+`csrf = CSRFProtect(app)

@app.route('/settings', methods=['POST'])
@login_required
def settings():
    current_user.phone = request.form['phone']
    db.session.commit()
    return redirect('/settings')
`)
	accessRule(access.RuleReset, KindCode, "CWE-640", core.SevHigh, cvssNetCritical,
		"The password reset can be misused",
		"A new password is stored without a secret that only the owner of the account got, or the secret can be guessed or read by others. Anyone can take over an account.",
		"Send a long random token to the stored e-mail address, keep only its hash with an expiry of an hour or less, and delete it once it was used.",
		"app/reset.py",
		flaskApp+`@app.route('/reset-password', methods=['POST'])
def reset_password():
    user = User.query.filter_by(email=request.form['email']).first()
    user.password = generate_password_hash(request.form['password'])
    db.session.commit()
    return 'ok'
`,
		flaskApp+`@app.route('/reset-password', methods=['POST'])
def reset_password():
    user = User.query.filter_by(reset_token=hashed(request.form['token'])).first()
    if user is None or user.reset_expires < datetime.utcnow():
        abort(400)
    user.password = generate_password_hash(request.form['password'])
    user.reset_token = None
    db.session.commit()
    return 'ok'
`)
	accessRule(access.RuleCredential, KindCode, "CWE-620", core.SevMedium, cvssUserChange,
		"The password or e-mail address changes without the current password",
		"Whoever finds an open session, or can make the browser of a signed-in user send a request, can take the account over for good.",
		"Ask for the current password before the password or the e-mail address changes, and end the other sessions of the account.",
		"src/password.js",
		expressApp+`app.post('/account/password', signedIn, async (req, res) => {
  const user = await User.findByPk(req.session.userId)
  user.passwordHash = await bcrypt.hash(req.body.password, 12)
  await user.save()
  res.end()
})
`,
		expressApp+`app.post('/account/password', signedIn, async (req, res) => {
  const user = await User.findByPk(req.session.userId)
  if (!await bcrypt.compare(req.body.currentPassword, user.passwordHash)) return res.status(403).end()
  user.passwordHash = await bcrypt.hash(req.body.password, 12)
  await user.save()
  res.end()
})
`)
	accessRule(access.RuleWebhook, KindCode, "CWE-345", core.SevHigh, cvssNetHigh,
		"Messages from another service are believed without a signature check",
		"The route takes messages from another service, such as a payment provider, and acts on them. Nothing checks who sent them, so anyone can write one, for example that an order was paid.",
		"Check the signature of the message with the secret of the service before you use it.",
		"src/webhook.js",
		`const express = require('express')
const { Order } = require('./models')
const app = express()
app.use(express.json())
app.post('/webhooks/stripe', async (req, res) => {
  if (req.body.type === 'checkout.session.completed') {
    await Order.update({ status: 'paid' }, { where: { id: req.body.data.object.metadata.orderId } })
  }
  res.json({ received: true })
})
`,
		`const express = require('express')
const stripe = require('stripe')(process.env.STRIPE_KEY)
const { Order } = require('./models')
const app = express()
app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET)
  if (event.type === 'checkout.session.completed') {
    await Order.update({ status: 'paid' }, { where: { id: event.data.object.metadata.orderId } })
  }
  res.json({ received: true })
})
`)
	accessRule(access.RuleOpenRows, KindCode, "CWE-862", core.SevHigh, cvssNetHigh,
		"The database lets everybody read or change the rows",
		"Browsers talk to this database directly, so only its own rules protect the rows. They are switched off, or they allow more than the owner of a row.",
		"Switch row level security on for the table and allow each user only his own rows, for example with user_id = auth.uid().",
		"supabase/migrations/001_init.sql",
		`create table public.invoices (id uuid primary key, user_id uuid references auth.users, amount int);
alter table public.invoices enable row level security;
create policy "read" on public.invoices for select using (true);
`,
		`create table public.invoices (id uuid primary key, user_id uuid references auth.users, amount int);
alter table public.invoices enable row level security;
create policy "read" on public.invoices for select using (auth.uid() = user_id);
`)
	accessRule(access.RuleModelOutput, KindAI, "CWE-1426", core.SevHigh, cvssNetHigh,
		"The answer of a language model is used without a check",
		"Whoever can influence what the model reads, such as a user, a web page or a document, can make it answer with something harmful. The answer then runs as code, a command or a database query, or is shown as HTML.",
		"Treat the answer like input from a stranger: ask for data in a fixed form, check it, and never run it.",
		"app/report.py",
		`import openai, sqlite3
from flask import Flask, request, jsonify
app = Flask(__name__)
client = openai.OpenAI()

@app.route('/report', methods=['POST'])
def report():
    answer = client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': 'Write SQL for: ' + request.json['question']}])
    query = answer.choices[0].message.content
    db = sqlite3.connect('shop.db')
    return jsonify(db.execute(query).fetchall())
`,
		`import openai, sqlite3
from flask import Flask, request, jsonify
app = Flask(__name__)
client = openai.OpenAI()

@app.route('/report', methods=['POST'])
def report():
    answer = client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': 'Which month is meant: ' + request.json['question']}])
    month = answer.choices[0].message.content
    db = sqlite3.connect('shop.db')
    return jsonify(db.execute('SELECT total FROM sales WHERE month = ?', (month,)).fetchall())
`)
	accessRule(access.RuleModelAction, KindAI, "CWE-1426", core.SevMedium, cvssUserChange,
		"A language model decides what is changed or deleted",
		"The record to change or delete is taken from the answer of a model. Whoever can influence what the model reads can choose the record.",
		"Check the choice of the model against what the signed-in user may do, and ask him to confirm before something is changed or deleted.",
		"app/assistant.py",
		`import openai, json
from flask import Flask, request
from models import db, Order
app = Flask(__name__)
client = openai.OpenAI()

@app.route('/assistant', methods=['POST'])
def assistant():
    answer = client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': request.json['text']}])
    choice = json.loads(answer.choices[0].message.content)
    Order.query.filter_by(id=choice['order_id']).delete()
    db.session.commit()
    return 'ok'
`,
		`import openai, json
from flask import Flask, request
from models import db, Order
app = Flask(__name__)
client = openai.OpenAI()

@app.route('/assistant', methods=['POST'])
def assistant():
    answer = client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': request.json['text']}])
    return answer.choices[0].message.content
`)
	accessRule(access.RulePoisonedDocs, KindAI, "CWE-1427", core.SevMedium, cvssNetMedium,
		"Users can add text that the assistant will believe for everybody",
		"Text from a request goes into the document store that the prompts of all users draw from. Hidden instructions in it steer the answers and the actions of the assistant.",
		"Let only trusted people add documents that everybody's answers use, or keep the documents of each user apart.",
		"app/knowledge.py",
		`from flask import Flask, request
from langchain_chroma import Chroma
from langchain_openai import ChatOpenAI
app = Flask(__name__)
vectorstore = Chroma(collection_name='help')
llm = ChatOpenAI()

@app.route('/documents', methods=['POST'])
def add():
    vectorstore.add_texts([request.json['text']])
    return 'ok'

@app.route('/ask', methods=['POST'])
def ask():
    docs = vectorstore.similarity_search(request.json['question'])
    return llm.invoke('Answer with this: ' + docs[0].page_content).content
`,
		`from flask import Flask, request
from langchain_chroma import Chroma
from langchain_openai import ChatOpenAI
app = Flask(__name__)
vectorstore = Chroma(collection_name='help')
llm = ChatOpenAI()

def load():
    vectorstore.add_texts([open('help/start.md').read()])

@app.route('/ask', methods=['POST'])
def ask():
    docs = vectorstore.similarity_search(request.json['question'])
    return llm.invoke('Answer with this: ' + docs[0].page_content).content
`)
}

// accessCases gives the narrower weakness of some findings, so that they meet
// the findings of other rules about the same line.
var accessCases = map[string]string{
	access.RuleNoProof + "/guess": "CWE-330", access.RuleClaimed + "/cookie": "CWE-565", access.RuleClaimed + "/token": "CWE-347",
	access.RuleModelOutput + "/code": "CWE-94", access.RuleModelOutput + "/shell": "CWE-78",
	access.RuleModelOutput + "/sql": "CWE-89", access.RuleModelOutput + "/html": "CWE-79",
}

// maxAccessBytes is how much source the access checks hold in memory at once.
// Syntax trees take several times that. Of a larger project, the files that
// most likely hold routes, checks and stored records are read.
var maxAccessBytes int64 = 16 << 20

// accessAnalyzer runs the access checks. They compare routes with each
// other, so they read the whole project even when only some files are
// scanned; findings are then limited to those files.
func accessAnalyzer(rc *runCtx) []Hit {
	files := rc.files
	var only map[string]bool
	if rc.open != "" {
		if rc.near != nil || !access.Wants(rc.open) {
			return nil
		}
		only = map[string]bool{rc.open: true}
	} else if rc.opts.Files != nil {
		only = map[string]bool{}
		for _, f := range rc.files {
			if access.Wants(f.Rel) {
				only[f.Rel] = true
			}
		}
		if len(only) == 0 {
			return nil
		}
		all, _, err := walk(rc.ctx, rc.opts.FS, nil)
		if err != nil {
			return nil
		}
		files = all
	}
	in := accessInput(rc, files)
	if len(in) == 0 {
		return nil
	}
	res := access.Analyze(rc.ctx, in, access.Options{Only: only})
	if n := len(res.Unread); n > 0 {
		names := res.Unread
		more := ""
		if n > 5 {
			names, more = names[:5], fmt.Sprintf(" and %d more", n-5)
		}
		rc.note("The access checks could not read %s%s. The other checks did look at them.", strings.Join(names, ", "), more)
	}
	if res.Failed > 0 {
		rc.note("%d parts of the project could not be worked out by the access checks because of an internal error. The rest was checked.", res.Failed)
	}
	if res.Cut {
		rc.note("Some routes are too long to follow to the end, so the access checks may have missed something in them.")
	}
	rc.mu.Lock()
	for _, r := range res.Routes {
		if only == nil || only[r.File] {
			rc.routes = append(rc.routes, r)
		}
	}
	rc.records = res.Records
	rc.mu.Unlock()
	lines := map[string][]string{}
	var hits []Hit
	for _, f := range res.Findings {
		if h, ok := accessHit(f); ok {
			if lines[f.File] == nil {
				b, _ := rc.src.text(f.File)
				lines[f.File] = strings.Split(string(b), "\n")
			}
			if n := f.Line - 1; n >= 0 && n < len(lines[f.File]) {
				h.Snippet = lines[f.File][n]
			}
			hits = append(hits, h)
		}
	}
	return hits
}

// Routes lists the routes of the application in a folder and what protects
// each of them, without running the other checks. The notes say what could
// not be read.
func Routes(ctx context.Context, root string) ([]access.Route, []string, error) {
	o := Options{Root: root, FS: os.DirFS(root)}
	files, _, err := walk(ctx, o.FS, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("list project files: %w", err)
	}
	rc := &runCtx{ctx: ctx, opts: &o, root: root, src: newSource(o.FS), files: files, secretSeen: map[string]bool{}}
	accessAnalyzer(rc)
	return rc.routes, rc.notes, ctx.Err()
}

// followedOnce drops what a pattern says about the answer of a model when the
// route was followed to the same line: that finding knows more.
func followedOnce(hs []Hit) []Hit {
	at := map[string]bool{}
	for _, h := range hs {
		if h.Rule != nil && (h.Rule.ID == "access."+access.RuleModelOutput || h.Rule.ID == "access."+access.RuleModelAction) {
			at[h.File+":"+itoa(h.Line)] = true
		}
	}
	if len(at) == 0 {
		return hs
	}
	out := hs[:0:0]
	for _, h := range hs {
		if h.Rule != nil && strings.HasPrefix(h.Rule.ID, "ai."+catLLMExec.slug+".") && at[h.File+":"+itoa(h.Line)] {
			continue
		}
		out = append(out, h)
	}
	return out
}

func accessHit(f access.Finding) (Hit, bool) {
	r := RuleByID("access." + f.Rule)
	if r == nil {
		return Hit{}, false
	}
	h := Hit{Rule: r, File: f.File, Line: f.Line, Title: f.Title, Description: f.Detail, Remediation: f.Fix, Source: "access",
		CWE: accessCases[f.Rule+"/"+f.Case], DataFlow: f.Flow, Label: core.LabelLead}
	if f.Likely {
		h.Label = core.LabelLikely
	}
	if s, err := core.ParseSeverity(f.Severity); err == nil && f.Severity != "" {
		h.Severity = s
	}
	if f.Rule == access.RuleOtherUser && f.Case == "change" {
		h.CVSS = cvssUserChange
	}
	h.Context.Reachable = f.Route != ""
	h.Context.InternetExposed = f.Open && f.Route != ""
	h.Context.HandlesMoneyOrPII = f.Private
	return h, true
}

// accessInput reads the source, templates, database schemas and settings that
// say who may do what.
func accessInput(rc *runCtx, files []File) []access.Input {
	var want []File
	var size int64
	core := wordpressCore(files)
	for _, f := range files {
		if f.Test || f.Built || f.Size > MaxTextSize || !access.Wants(f.Rel) || core(f.Rel) {
			continue
		}
		want, size = append(want, f), size+f.Size
	}
	if size > maxAccessBytes {
		n := len(want)
		sort.SliceStable(want, func(i, j int) bool { return accessRank(want[i].Rel) < accessRank(want[j].Rel) })
		size = 0
		for i, f := range want {
			if size += f.Size; size > maxAccessBytes {
				want = want[:i]
				break
			}
		}
		rc.note("This project is large, so the access checks read %d of its %d source files, those with routes, checks and stored records first.", len(want), n)
	}
	var in []access.Input
	for _, f := range want {
		if rc.ctx.Err() != nil {
			return nil
		}
		b, err := rc.src.text(f.Rel)
		if err != nil || isMinified(f.Rel, b) {
			continue
		}
		in = append(in, access.Input{Path: f.Rel, Text: string(b)})
	}
	return in
}

// wordpressCore tells the files of WordPress itself from the plugins and
// themes of a site. What WordPress does is known; its functions are named in
// the access package.
func wordpressCore(files []File) func(rel string) bool {
	var roots []string
	for _, f := range files {
		if root, ok := strings.CutSuffix(f.Rel, "wp-includes/version.php"); ok && (root == "" || strings.HasSuffix(root, "/")) {
			roots = append(roots, root)
		}
	}
	return func(rel string) bool {
		for _, root := range roots {
			in, ok := strings.CutPrefix(rel, root)
			if ok && (strings.HasPrefix(in, "wp-admin/") || strings.HasPrefix(in, "wp-includes/") || !strings.Contains(in, "/") && strings.HasPrefix(in, "wp-") && in != "wp-config.php" || in == "xmlrpc.php") {
				return true
			}
		}
		return false
	}
}

// accessRank orders files by how likely they say who may do what. Lower
// comes first.
func accessRank(rel string) int {
	low := strings.ToLower(rel)
	name := path.Base(low)
	for _, w := range []string{"generated", "locale", "i18n", "translations", "examples/", "docs/", "storybook", "vendor", "migrations/", ".d.ts", "_pb2", ".pb.go"} {
		if strings.Contains(low, w) && !strings.HasSuffix(low, ".sql") {
			return 3
		}
	}
	for _, w := range []string{"route", "controller", "handler", "middleware", "guard", "policy", "policies", "permission", "auth", "/api/", "views", "urls", "settings", "security", ".sql", ".prisma", ".rules", ".htaccess"} {
		if strings.Contains(low, w) {
			return 0
		}
	}
	for _, w := range []string{"model", "entity", "entities", "schema", "service", "repository", "repositories", "dao", "store", "resolver", "server", "app.", "main.", "index.", "program.cs", "startup.cs"} {
		if strings.Contains(low, w) || strings.HasPrefix(name, w) {
			return 1
		}
	}
	return 2
}
