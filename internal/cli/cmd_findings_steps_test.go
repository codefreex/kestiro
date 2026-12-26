// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/findings/sarif"
)

const stepsApp = `const express = require("express");
const { requireLogin } = require("./auth");
const { Order } = require("./models");
const app = express();
app.get("/orders", requireLogin, async (req, res) => {
  res.json(await Order.findAll({ where: { userId: req.user.id } }));
});
app.get("/orders/:id", requireLogin, async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  res.json(order);
});
`

// Scan, show and report agree on the way from the input to the flaw, and
// moving the code does not make a second finding of it.
func TestFindingsStepsFromScanToReport(t *testing.T) {
	project := fndSetup(t)
	write := func(rel, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(project, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("server.js", stepsApp)
	write("auth.js", "exports.requireLogin = (req, res, next) => {\n  if (!req.user) return res.status(401).end();\n  next();\n};\n")
	scan := []string{"scan", "--only", "code", "--no-review", "--verify=false", "--offline"}
	if out, errOut, _ := fndRun(t, project, scan...); !strings.Contains(out+errOut, "One user can open another user's order") {
		t.Fatalf("scan: %q %q", out, errOut)
	}
	out, _, code := fndRun(t, project, "findings", "show", "KST-1")
	for _, want := range []string{"Step by step", `The caller sends "id" from the address  server.js:8`, "It chooses the order  server.js:9"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("show has no %q:\n%s", want, out)
		}
	}

	write("server.js", "// orders\n// of the signed-in user\n"+stepsApp)
	if out, errOut, _ := fndRun(t, project, scan...); !strings.Contains(out+errOut, "0 new, 1 seen before") {
		t.Errorf("moved code is reported again: %q %q", out, errOut)
	}
	out, _, _ = fndRun(t, project, "report", "--format", "sarif")
	lg, err := sarif.Parse([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if rs := lg.Runs[0].Results; len(rs) != 1 || len(rs[0].CodeFlows) != 1 || rs[0].CodeFlows[0].ThreadFlows[0].Locations[1].Location.PhysicalLocation.Region.StartLine != 11 {
		t.Errorf("SARIF results: %+v", rs)
	}
}
