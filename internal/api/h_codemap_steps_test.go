// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/scan"
)

// A flaw whose way leads through several files: a check of the file with the
// flaw alone does not find it, and the console then said that the problem
// was gone.
func TestFindingFlow_LeadsThroughSeveralFiles(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	dir := t.TempDir()
	files := map[string]string{
		"src/routes.js": `const router = require("express").Router();
const { requireLogin } = require("./auth");
const orders = require("./orders");
router.get("/orders", requireLogin, async (req, res) => res.json(await orders.mine(req.user.id)));
router.get("/orders/:id", requireLogin, async (req, res) => res.json(await orders.one(req.params.id)));
module.exports = router;
`,
		"src/auth.js": "exports.requireLogin = (req, res, next) => {\n  if (!req.user) return res.status(401).end();\n  next();\n};\n",
		"src/orders.js": `const { Order } = require("./models");
exports.mine = (userId) => Order.findAll({ where: { userId } });
exports.one = (id) => Order.findByPk(id);
`}
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := findings.New(e.db, findings.Options{})
	p, err := st.EnsureProject(ctx, dir, "flow-shop")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(ctx, scan.Options{Root: dir, Kinds: []scan.Kind{scan.KindCode}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	var ins []findings.Input
	for _, h := range res.Hits {
		ins = append(ins, findings.Input{Finding: core.Finding{Kind: string(h.Kind), RuleID: h.RuleID, CWE: h.CWE, Title: h.Title, Severity: h.Severity,
			Label: h.Label, Location: core.Location{File: h.File, StartLine: h.Line, Snippet: h.Snippet}}, DataFlow: h.DataFlow})
	}
	if _, err := st.Ingest(ctx, p.ID, "", ins, findings.IngestOptions{}); err != nil {
		t.Fatal(err)
	}
	list, err := st.List(ctx, findings.Filter{ProjectID: p.ID})
	if err != nil || len(list) != 1 || list[0].Location.File != "src/orders.js" {
		t.Fatalf("findings: %+v %v", list, err)
	}

	var d FindingDetail
	e.get("/api/v1/findings/"+list[0].UID).json(t, &d)
	if len(d.DataFlow) != 2 || d.DataFlow[0].Role != "source" || d.DataFlow[0].Location.File != "src/routes.js" ||
		!strings.Contains(d.DataFlow[0].Note, `sends "id"`) || d.DataFlow[1].Role != "sink" || d.DataFlow[1].Location.StartLine != 3 {
		t.Errorf("finding detail: %+v", d.DataFlow)
	}
	var fl FindingFlow
	e.get("/api/v1/findings/"+list[0].UID+"/flow").json(t, &fl)
	if fl.Status != "traced" || len(fl.Steps) != 2 || fl.Steps[0].Location.File != "src/routes.js" || fl.Steps[0].Excerpt == nil ||
		!strings.Contains(fl.Steps[1].Location.Snippet, "findByPk") {
		t.Errorf("flow: %+v", fl)
	}

	// The line was changed: nothing is claimed about it any more.
	if err := os.WriteFile(filepath.Join(dir, "src", "orders.js"), []byte("exports.mine = () => [];\n\nexports.one = () => null;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fl = FindingFlow{}
	e.get("/api/v1/findings/"+list[0].UID+"/flow").json(t, &fl)
	if fl.Status != "not_found" || len(fl.Steps) != 0 {
		t.Errorf("flow after the change: %+v", fl)
	}
}

// TestREQ_INT004_ExcerptHidesKeys: the lines around a finding show no key.
func TestREQ_INT004_ExcerptHidesKeys(t *testing.T) {
	dir := t.TempDir()
	token, body := "glpat-"+"x7Kq2LmZ9xVb4NcY8wKd", strings.Repeat("Qm9keU9mQUtleQ", 4)
	for rel, text := range map[string]string{
		"deploy.env": "DB_HOST=db\nGITLAB_TOKEN=" + token + "\nPORT=1\n",
		"id.pem":     "a\n-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat(body+"\n", 12) + "-----END RSA PRIVATE KEY-----\nlast\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		file string
		line int
		has  string
	}{{"deploy.env", 2, "GITLAB_TOKEN="}, {"id.pem", 2, "-----BEGIN"}, {"id.pem", 8, "REDACTED"}, {"id.pem", 16, "last"}} {
		st, ok := lineStep(dir, c.file, c.line, "sink", 0)
		if !ok || !strings.Contains(st.Excerpt.Text, c.has) {
			t.Fatalf("%s:%d: %+v", c.file, c.line, st)
		}
		if all := st.Excerpt.Text + st.Location.Snippet; strings.Contains(all, token) || strings.Contains(all, body) {
			t.Errorf("%s:%d shows the key: %s", c.file, c.line, all)
		}
	}
}
