// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestREQ_EID006_CheckFiles(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	dir := t.TempDir()
	scnWrite(t, dir, "good.yaml", "kind: Deployment\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: a, image: 'nginx:1.27'}]}}}\n---\nkind: Service\nmetadata: {name: web}\n")
	scnWrite(t, dir, "bad.yaml", "kind: Pod\nmetadata: {name: miner, namespace: shop}\nspec: {hostPID: true, containers: [{name: a, image: 'nginx:1.27', securityContext: {privileged: true}}]}\n")
	good, bad := filepath.Join(dir, "good.yaml"), filepath.Join(dir, "bad.yaml")
	out, errOut, code := scnRun(t, "admission", "check", good, "--no-images")
	if code != 0 || !strings.Contains(out, "1 workloads checked. None of them would be blocked.") {
		t.Fatalf("exit %d: %s %s", code, out, errOut)
	}
	out, errOut, code = scnRun(t, "admission", "check", good, bad, "--no-images", "--json")
	var a admissionChecked
	if err := json.Unmarshal([]byte(out), &a); err != nil || code != core.ExitFindings || a.Checked != 2 || a.Blocked != 1 || a.NoPod != 1 || a.Images != "not checked" || a.Workloads[1].Namespace != "shop" {
		t.Fatalf("exit %d %v: %+v %s", code, err, a, errOut)
	}
	out, _, _ = scnRun(t, "admission", "check", bad, "--no-images")
	for _, want := range []string{"Pod miner in shop", "it sees all programs on the machine", "it has full control over the machine", "Images were not looked up", "1 would be blocked"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in\n%s", want, out)
		}
	}
	// The policy that Kestiro prints is a good start, and mistakes are named.
	out, _, code = scnRun(t, "admission", "policy")
	if code != 0 || !strings.Contains(out, "mode: watch") {
		t.Fatal(code, out)
	}
	scnWrite(t, dir, "policy.yaml", out)
	if _, errOut, code := scnRun(t, "admission", "policy", filepath.Join(dir, "policy.yaml")); code != 0 {
		t.Fatal(code, errOut)
	}
	scnWrite(t, dir, "typo.yaml", "rules: {privilegd: block}")
	if _, errOut, code := scnRun(t, "admission", "check", good, "--policy", filepath.Join(dir, "typo.yaml")); code != core.ExitUsage || !strings.Contains(errOut, `there is no rule "privilegd"`) {
		t.Errorf("exit %d: %s", code, errOut)
	}
	for _, args := range [][]string{{}, {good, "--running"}, {filepath.Join(dir, "none.yaml")}, {filepath.Join(dir, "typo.yaml")}} {
		if _, _, code := scnRun(t, append([]string{"admission", "check"}, args...)...); code != core.ExitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestREQ_EID006_ReportFromALog(t *testing.T) {
	t.Setenv("KESTIRO_HOME", t.TempDir())
	dir := t.TempDir()
	scnWrite(t, dir, "log", `2026-12-25T00:00:00Z Answering on [::]:8443
{"time":"2026-12-25T01:00:00Z","result":"would_block","mode":"watch","namespace":"shop","kind":"Pod","name":"web","user":"jo","operation":"CREATE","problems":[{"rule":"privileged","action":"block","text":"it has full control"}],"took_ms":1}
{"time":"2026-12-25T02:00:00Z","result":"blocked","mode":"enforce","namespace":"pay","kind":"Pod","name":"api","user":"jo","operation":"CREATE","problems":[{"rule":"signature","action":"block","text":"nobody signed it"}],"took_ms":1}
`)
	out, errOut, code := scnRun(t, "admission", "report", "--file", filepath.Join(dir, "log"))
	if code != 0 || !strings.Contains(out, "would block") || !strings.Contains(out, "blocked") || !strings.Contains(out, "nobody signed it") {
		t.Fatalf("exit %d: %s %s", code, out, errOut)
	}
}

// Only a finding that is confirmed with a proof blocks the image.
func TestREQ_EID006_ConfirmedCriticalFindingsBlockTheImage(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/shop/manifests/1.4" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Docker-Content-Digest", digest)
	}))
	defer reg.Close()
	host := strings.TrimPrefix(reg.URL, "http://")
	c := vfyCLISetup(t, vfyShopFiles())
	in := vfyXSS()
	in.Severity = core.SevCritical
	id := c.seed(t, in)[0]
	file := filepath.Join(t.TempDir(), "policy.yaml")
	start := "# our rules\nmode: enforce\n"
	if err := os.WriteFile(file, []byte(start), 0o600); err != nil {
		t.Fatal(err)
	}
	block := func(args ...string) (string, string, int) {
		return c.run(t, append([]string{"admission", "block", host + "/shop:1.4", "--policy", file, "--plain-registry", host}, args...)...)
	}
	if out, errOut, code := block(); code != 0 || !strings.Contains(out, "no confirmed critical findings") {
		t.Fatalf("a finding that is only likely: exit %d %s %s", code, out, errOut)
	}
	if b, _ := os.ReadFile(file); string(b) != start {
		t.Fatalf("the policy was changed: %s", b)
	}
	if out, errOut, code := c.run(t, "verify", id); code != 0 {
		t.Fatalf("exit %d %s %s", code, out, errOut)
	}
	if out, errOut, code := block(); code != core.ExitFindings || !strings.Contains(out, "is blocked now") {
		t.Fatalf("exit %d %s %s", code, out, errOut)
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), host+"/shop@"+digest) || !strings.Contains(string(b), id) || !strings.Contains(string(b), "# our rules") {
		t.Fatalf("%s", b)
	}
	if out, _, code := block(); code != core.ExitFindings || !strings.Contains(out, "was blocked already") {
		t.Errorf("a second time: exit %d %s", code, out)
	}
}
