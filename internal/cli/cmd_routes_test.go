// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

// routesShop is a small shop with one route per way of being protected, and
// one order page that forgets to ask whose order it is.
func routesShop(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	scnWrite(t, dir, "package.json", `{"name":"shop","dependencies":{"express":"^4.19.0","mongoose":"^8.0.0"}}`)
	scnWrite(t, dir, "src/models.js", `const mongoose = require('mongoose');
exports.Order = mongoose.model('Order', new mongoose.Schema({ user: String, total: Number, note: String }));
exports.Product = mongoose.model('Product', new mongoose.Schema({ name: String, price: Number }));
`)
	scnWrite(t, dir, "src/auth.js", `const jwt = require('jsonwebtoken');
exports.signedIn = (req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET); } catch { return res.status(401).end(); }
  next();
};
exports.adminOnly = (req, res, next) => {
  if (!req.user.isAdmin) return res.status(403).end();
  next();
};
`)
	scnWrite(t, dir, "src/app.js", `const express = require('express');
const { Order, Product } = require('./models');
const { signedIn, adminOnly } = require('./auth');
const app = express();
app.use(express.json());

app.get('/products', async (req, res) => {
  res.json(await Product.find());
});
app.get('/orders', signedIn, async (req, res) => {
  res.json(await Order.find({ user: req.user.id }));
});
app.get('/orders/:id', signedIn, async (req, res) => {
  res.json(await Order.findById(req.params.id));
});
app.delete('/products/:id', signedIn, adminOnly, async (req, res) => {
  await Product.deleteOne({ _id: req.params.id });
  res.status(204).end();
});
app.listen(3000);
`)
	return dir
}

func TestREQ_DET016_RoutesCommand(t *testing.T) {
	scnEnv(t)
	dir := routesShop(t)

	out, errOut, code := scnRun(t, "routes", dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{
		"GET /products", "anyone",
		"GET /orders/{id}", "signed in",
		"DELETE /products/{id}", "a role", "changes product",
		"4 routes, 1 of them answer without a sign-in.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the list lacks %q:\n%s", want, out)
		}
	}

	type answer struct {
		Path   string
		Total  int
		Open   int
		Routes []struct {
			Method, Path, File, Framework string
			Line                          int
			SignIn                        bool `json:"sign_in"`
			Role, Owner                   bool
			Reads, Writes, Checks, Params []string
		}
	}
	read := func(args ...string) answer {
		t.Helper()
		out, errOut, code := scnRun(t, append([]string{"--json", "routes"}, args...)...)
		var a answer
		if code != 0 || json.Unmarshal([]byte(out), &a) != nil {
			t.Fatalf("exit %d %s\n%s", code, errOut, out)
		}
		return a
	}
	all := read(dir)
	if all.Total != 4 || all.Open != 1 || len(all.Routes) != 4 {
		t.Fatalf("%+v", all)
	}
	for _, r := range all.Routes {
		if r.File != "src/app.js" || r.Line == 0 || r.Framework != "express" {
			t.Errorf("route without its place: %+v", r)
		}
		switch r.Method + " " + r.Path {
		case "GET /products":
			if r.SignIn || r.Role || strings.Join(r.Reads, ",") != "product" {
				t.Errorf("%+v", r)
			}
		case "GET /orders":
			if !r.SignIn || !r.Owner {
				t.Errorf("%+v", r)
			}
		case "GET /orders/{id}":
			if !r.SignIn || r.Owner || strings.Join(r.Params, ",") != "id" {
				t.Errorf("%+v", r)
			}
		case "DELETE /products/{id}":
			if !r.Role || strings.Join(r.Writes, ",") != "product" {
				t.Errorf("%+v", r)
			}
		default:
			t.Errorf("unexpected route %+v", r)
		}
	}
	if a := read(dir, "--open"); len(a.Routes) != 1 || a.Total != 4 {
		t.Errorf("--open: %+v", a)
	}
	if a := read(dir, "--write"); len(a.Routes) != 1 || a.Routes[0].Method != "DELETE" {
		t.Errorf("--write: %+v", a)
	}
	if a := read(dir, "--write", "--open"); len(a.Routes) != 0 {
		t.Errorf("--write --open: %+v", a)
	}

	if out, _, code := scnRun(t, "routes", t.TempDir()); code != 0 || !strings.Contains(out, "No routes were found") {
		t.Errorf("an empty folder: exit %d %s", code, out)
	}
	if _, _, code := scnRun(t, "routes", filepath.Join(dir, "missing")); code != core.ExitUsage {
		t.Errorf("a missing folder: exit %d", code)
	}
}

// What a customer sees: kestiro scan stores the flaw, and kestiro findings
// show explains who could do what and how to repair it.
func TestREQ_DET016_ScanTellsWhoCouldDoWhat(t *testing.T) {
	scnEnv(t)
	dir := routesShop(t)
	if _, errOut, code := scnRun(t, "scan", dir, "--only", "code"); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	out, errOut, code := scnRun(t, "--json", "--project", dir, "findings", "list")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var list []struct {
		ID, Title, Label string
		RuleID           string `json:"rule_id"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	id := ""
	for _, f := range list {
		if f.RuleID == "access.other-users-record" {
			id = f.ID
			if f.Label != "likely" || f.Title != "One user can open another user's order" {
				t.Errorf("%+v", f)
			}
		}
	}
	if id == "" {
		t.Fatalf("the open order page was not found:\n%s", out)
	}
	out, errOut, code = scnRun(t, "--project", dir, "findings", "show", id)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	text := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"Any signed-in user can open an order that belongs to somebody else", "GET /orders/{id}", "GET /orders does it right"} {
		if !strings.Contains(text, want) {
			t.Errorf("the finding lacks %q:\n%s", want, out)
		}
	}
}
