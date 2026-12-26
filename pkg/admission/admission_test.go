// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func policy(t *testing.T, text string) *Policy {
	t.Helper()
	p, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func controller(t *testing.T, text string) *Controller {
	c := &Controller{}
	c.SetPolicy(policy(t, text))
	return c
}

// ask sends a question the way the API server does.
func ask(t *testing.T, c *Controller, path string, q map[string]any) (*response, []Decision) {
	t.Helper()
	log := &bytes.Buffer{}
	s := &Server{Controller: c, Log: log}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	q["uid"] = "u-1"
	b, _ := json.Marshal(map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": q})
	res, err := http.Post(srv.URL+path+"?timeout=10s", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out review
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || out.Response == nil || out.Response.UID != "u-1" || out.Kind != "AdmissionReview" {
		t.Fatalf("answer %d %+v %v", res.StatusCode, out, err)
	}
	ds, err := ReadLog(log)
	if err != nil {
		t.Fatal(err)
	}
	return out.Response, ds
}

func fromYAML(t *testing.T, text string) map[string]any {
	t.Helper()
	var o map[string]any
	if err := yaml.Unmarshal([]byte(text), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func create(kind, ns string, object any) map[string]any {
	return map[string]any{"kind": map[string]string{"kind": kind}, "namespace": ns, "operation": "CREATE", "object": object, "userInfo": map[string]any{"username": "jo", "groups": []string{"system:authenticated"}}}
}

func pod(t *testing.T, spec string) map[string]any {
	return fromYAML(t, "metadata: {name: x}\nspec: "+spec)
}

// The pods that must not come in, one or more for every rule about settings.
var bad = map[string]struct{ rule, spec string }{
	"privileged":        {RulePrivileged, `{containers: [{name: a, image: "nginx:1.27", securityContext: {privileged: true}}]}`},
	"privileged init":   {RulePrivileged, `{initContainers: [{name: i, image: "nginx:1.27", securityContext: {privileged: true}}], containers: [{name: a, image: "nginx:1.27"}]}`},
	"privileged debug":  {RulePrivileged, `{ephemeralContainers: [{name: d, image: "nginx:1.27", securityContext: {privileged: true}}], containers: [{name: a, image: "nginx:1.27"}]}`},
	"windows host":      {RulePrivileged, `{securityContext: {windowsOptions: {hostProcess: true}}, containers: [{name: a, image: "nginx:1.27"}]}`},
	"host network":      {RuleHostAccess, `{hostNetwork: true, containers: [{name: a, image: "nginx:1.27"}]}`},
	"host programs":     {RuleHostAccess, `{hostPID: true, containers: [{name: a, image: "nginx:1.27"}]}`},
	"host memory":       {RuleHostAccess, `{hostIPC: true, containers: [{name: a, image: "nginx:1.27"}]}`},
	"whole disk":        {RuleHostFiles, `{volumes: [{name: r, hostPath: {path: /}}], containers: [{name: a, image: "nginx:1.27"}]}`},
	"docker socket":     {RuleHostFiles, `{volumes: [{name: s, hostPath: {path: /var/run/docker.sock}}], containers: [{name: a, image: "nginx:1.27"}]}`},
	"admin right":       {RuleAddedRights, `{containers: [{name: a, image: "nginx:1.27", securityContext: {capabilities: {add: [SYS_ADMIN]}}}]}`},
	"right with prefix": {RuleAddedRights, `{containers: [{name: a, image: "nginx:1.27", securityContext: {capabilities: {add: [cap_sys_ptrace]}}}]}`},
	"all rights":        {RuleAddedRights, `{containers: [{name: a, image: "nginx:1.27", securityContext: {capabilities: {add: [ALL]}}}]}`},
	"no filter":         {RuleUnconfined, `{securityContext: {seccompProfile: {type: Unconfined}}, containers: [{name: a, image: "nginx:1.27"}]}`},
	"no apparmor":       {RuleUnconfined, `{containers: [{name: a, image: "nginx:1.27", securityContext: {appArmorProfile: {type: Unconfined}}}]}`},
	"selinux":           {RuleUnconfined, `{containers: [{name: a, image: "nginx:1.27", securityContext: {seLinuxOptions: {type: spc_t}}}]}`},
	"kernel files":      {RuleUnconfined, `{containers: [{name: a, image: "nginx:1.27", securityContext: {procMount: Unmasked}}]}`},
	"kernel setting":    {RuleUnconfined, `{securityContext: {sysctls: [{name: kernel.msgmax, value: "1"}]}, containers: [{name: a, image: "nginx:1.27"}]}`},
}

const enforceAll = "mode: enforce\nrules: {known_exploited: off}\n"

func TestREQ_EID006_BadPodsAreBlocked(t *testing.T) {
	c := controller(t, enforceAll)
	wrap := map[string]string{
		"Pod":                   "metadata: {name: x}\nspec: %s",
		"Deployment":            "metadata: {name: x}\nspec: {template: {spec: %s}}",
		"StatefulSet":           "metadata: {name: x}\nspec: {template: {spec: %s}}",
		"DaemonSet":             "metadata: {name: x}\nspec: {template: {spec: %s}}",
		"ReplicaSet":            "metadata: {name: x}\nspec: {template: {spec: %s}}",
		"ReplicationController": "metadata: {name: x}\nspec: {template: {spec: %s}}",
		"Job":                   "metadata: {name: x}\nspec: {template: {spec: %s}}",
		"CronJob":               "metadata: {name: x}\nspec: {jobTemplate: {spec: {template: {spec: %s}}}}",
		"PodTemplate":           "metadata: {name: x}\ntemplate: {spec: %s}",
	}
	for name, b := range bad {
		for kind, form := range wrap {
			out, log := ask(t, c, "/validate/open", create(kind, "shop", fromYAML(t, fmt.Sprintf(form, b.spec))))
			if out.Allowed || out.Status == nil || out.Status.Code != 403 || !strings.HasPrefix(out.Status.Message, "Kestiro blocked this: ") {
				t.Fatalf("%s as %s came in: %+v", name, kind, out)
			}
			if len(log) != 1 || log[0].Result != Blocked || !slices.ContainsFunc(log[0].Problems, func(p Problem) bool { return p.Rule == b.rule && p.Action == Block }) {
				t.Fatalf("%s as %s: log %+v", name, kind, log)
			}
		}
	}
}

func TestREQ_EID006_UsualWorkloadsComeIn(t *testing.T) {
	files, _ := filepath.Glob("testdata/corpus/*.yaml")
	if len(files) == 0 {
		t.Fatal("no corpus")
	}
	c := controller(t, enforceAll)
	n := 0
	for _, f := range files {
		h, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		os, _, err := Objects(h)
		h.Close()
		if err != nil {
			t.Fatal(f, err)
		}
		for _, o := range os {
			n++
			if out, _ := ask(t, c, "/validate/closed", create(o.Kind, "shop", o.JSON)); !out.Allowed {
				t.Errorf("%s: %s %s is blocked: %s", f, o.Kind, o.Name, out.Status.Message)
			}
		}
	}
	if n < 25 {
		t.Fatalf("only %d workloads", n)
	}
}

func TestREQ_EID006_WatchBlocksNothing(t *testing.T) {
	c := &Controller{}
	p, err := Parse(DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != ModeWatch {
		t.Fatalf("the policy to start with is in the mode %s", p.Mode)
	}
	p.Rules[RuleExploited] = Off
	c.SetPolicy(p)
	for name, b := range bad {
		out, log := ask(t, c, "/validate/closed", create("Pod", "shop", pod(t, b.spec)))
		if !out.Allowed || len(out.Warnings) == 0 || !strings.Contains(strings.Join(out.Warnings, "\n"), "would block") {
			t.Errorf("%s: %+v", name, out)
		}
		if len(log) != 1 || log[0].Result != WouldBlock {
			t.Errorf("%s: log %+v", name, log)
		}
	}
	// The cluster's own namespace is never blocked by a general rule.
	c.SetPolicy(policy(t, "mode: enforce\nrules: {known_exploited: off}\nnamespaces: [{names: ['*'], mode: enforce}]"))
	if out, _ := ask(t, c, "/validate/open", create("Pod", "kube-system", pod(t, bad["privileged"].spec))); !out.Allowed {
		t.Error("kube-system was blocked by a general rule")
	}
	c.SetPolicy(policy(t, "namespaces: [{names: [kube-system], mode: enforce}]\nrules: {known_exploited: off}"))
	if out, _ := ask(t, c, "/validate/open", create("Pod", "kube-system", pod(t, bad["privileged"].spec))); out.Allowed {
		t.Error("kube-system was named and is not blocked")
	}
	if out, _ := ask(t, c, "/validate/open", create("Pod", "shop", pod(t, bad["privileged"].spec))); !out.Allowed {
		t.Error("another namespace is blocked too")
	}
}

func TestREQ_EID006_FailureIsChosenPerNamespace(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer down.Close()
	host := strings.TrimPrefix(down.URL, "http://")
	key, _ := os.ReadFile("testdata/cosign.pub")
	rules := fmt.Sprintf("mode: enforce\nrules: {known_exploited: off}\nimages: {signatures: [{images: ['%s/*'], keys: [%q]}]}", host, key)
	c := controller(t, rules)
	c.Registry = &Registry{Plain: []string{host}}
	q := func() map[string]any {
		return create("Pod", "shop", pod(t, `{containers: [{name: a, image: "`+host+`/shop:1"}]}`))
	}
	if out, _ := ask(t, c, "/validate/open", q()); !out.Allowed || !strings.Contains(strings.Join(out.Warnings, ""), "could not be checked") {
		t.Errorf("open: %+v", out)
	}
	if out, _ := ask(t, c, "/validate/closed", q()); out.Allowed || !strings.Contains(out.Status.Message, "could not be checked") {
		t.Errorf("closed: %+v", out)
	}
	// What cannot be read at all follows the same choice.
	broken := func() map[string]any {
		return create("Pod", "shop", map[string]any{"spec": map[string]any{"containers": "none"}})
	}
	if out, _ := ask(t, c, "/validate/open", broken()); !out.Allowed {
		t.Error("open: an unreadable pod was blocked")
	}
	if out, _ := ask(t, c, "/validate/closed", broken()); out.Allowed {
		t.Error("closed: an unreadable pod came in")
	}
}

func TestREQ_EID006_WhoMayDeploy(t *testing.T) {
	c := controller(t, enforceAll+`who_may_deploy:
  - {namespaces: [shop, "shop-*"], groups: [shop-team], service_accounts: [argocd/controller], users: ["*@ops.example.com"]}`)
	good := `{containers: [{name: a, image: "nginx:1.27"}]}`
	for _, x := range []struct {
		ns, user string
		groups   []string
		ok       bool
	}{
		{"shop", "jo", nil, false},
		{"shop-eu", "jo", nil, false},
		{"other", "jo", nil, true},
		{"shop", "jo", []string{"shop-team"}, true},
		{"shop", "ann@ops.example.com", nil, true},
		{"shop", "system:serviceaccount:argocd:controller", nil, true},
		{"shop", "system:serviceaccount:shop:controller", nil, false},
		// These only finish what somebody else was allowed to start, and only
		// for pods that belong to a workload.
		{"shop", "system:serviceaccount:kube-system:replicaset-controller", nil, false},
	} {
		q := create("Deployment", x.ns, fromYAML(t, "metadata: {name: x}\nspec: {template: {spec: "+good+"}}"))
		q["userInfo"] = map[string]any{"username": x.user, "groups": x.groups}
		if out, _ := ask(t, c, "/validate/open", q); out.Allowed != x.ok {
			t.Errorf("%s by %s %v: allowed %v", x.ns, x.user, x.groups, out.Allowed)
		}
	}
	owned := fromYAML(t, "metadata: {generateName: web-7d4b9c-, labels: {pod-template-hash: 7d4b9c}, ownerReferences: [{kind: ReplicaSet, name: web-7d4b9c, controller: true}]}\nspec: "+good)
	q := create("Pod", "shop", owned)
	q["userInfo"] = map[string]any{"username": "system:serviceaccount:kube-system:replicaset-controller"}
	if out, _ := ask(t, c, "/validate/open", q); !out.Allowed {
		t.Error("the pod of an allowed deployment is blocked")
	}
	q["userInfo"] = map[string]any{"username": "jo"}
	if out, _ := ask(t, c, "/validate/open", q); out.Allowed {
		t.Error("a person who claims that the pod belongs to a deployment came in")
	}
}

func TestREQ_EID006_ChangesOfOldWorkloads(t *testing.T) {
	c := controller(t, enforceAll)
	dep := func(replicas int, spec string) map[string]any {
		return fromYAML(t, fmt.Sprintf("metadata: {name: x}\nspec: {replicas: %d, template: {spec: %s}}", replicas, spec))
	}
	update := func(old, new map[string]any) *response {
		q := create("Deployment", "shop", new)
		q["operation"], q["oldObject"] = "UPDATE", old
		out, _ := ask(t, c, "/validate/open", q)
		return out
	}
	priv := bad["privileged"].spec
	if out := update(dep(1, priv), dep(5, priv)); !out.Allowed || len(out.Warnings) > 0 {
		t.Errorf("another number of copies: %+v", out)
	}
	if out := update(dep(1, priv), dep(1, strings.Replace(priv, "1.27", "1.28", 1))); !out.Allowed {
		t.Errorf("a new version of an old workload: %+v", out)
	}
	if out := update(dep(1, `{containers: [{name: a, image: "nginx:1.27"}]}`), dep(1, priv)); out.Allowed {
		t.Error("an old workload got full control over the machine")
	}
}

func TestExceptions(t *testing.T) {
	c := controller(t, enforceAll+`allow:
  - {namespaces: [monitoring], names: [node-exporter], rules: [host_access, host_files], reason: measures the machines, until: 2026-12-31}
  - {images: ["registry.example.com/vpn:*"], rules: [added_rights], reason: vpn}`)
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	c.Now = func() time.Time { return now }
	host := `{hostNetwork: true, containers: [{name: a, image: "quay.io/prometheus/node-exporter:v1.9.0"}]}`
	try := func(ns, name, spec string) bool {
		out, _ := ask(t, c, "/validate/open", create("DaemonSet", ns, fromYAML(t, "metadata: {name: "+name+"}\nspec: {template: {spec: "+spec+"}}")))
		return out.Allowed
	}
	if !try("monitoring", "node-exporter", host) || try("monitoring", "other", host) || try("shop", "node-exporter", host) {
		t.Error("the exception does not count for exactly its workload")
	}
	// The pods of the workload count too.
	q := create("Pod", "monitoring", fromYAML(t, "metadata: {generateName: node-exporter-, ownerReferences: [{kind: DaemonSet, name: node-exporter, controller: true}]}\nspec: "+host))
	if out, _ := ask(t, c, "/validate/open", q); !out.Allowed {
		t.Error("the pod of the allowed workload is blocked")
	}
	now = now.AddDate(0, 0, 1)
	if try("monitoring", "node-exporter", host) {
		t.Error("the exception has ended and still counts")
	}
	vpn := `{containers: [{name: a, image: "registry.example.com/vpn:3", securityContext: {capabilities: {add: [NET_ADMIN]}}}]}`
	if !try("shop", "x", vpn) || try("shop", "x", strings.Replace(vpn, "vpn:3", "other:3", 1)) {
		t.Error("the exception does not count for exactly its image")
	}
}

func TestImageRules(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	c := controller(t, enforceAll+`images:
  registries: [registry.example.com/*, docker.io/library/*]
  blocked: [{image: registry.example.com/old, reason: Has the leaked key}, {image: "`+d+`"}]`)
	for image, want := range map[string]string{
		"nginx:1.27":                     "",
		"registry.example.com/shop:1":    "",
		"registry.example.com.evil.io/a": RuleRegistry,
		"evil/nginx:1.27":                RuleRegistry,
		"ghcr.io/library/nginx:1":        RuleRegistry,
		"registry.example.com/old:3":     RuleBlockedImage,
		"registry.example.com:443/old:3": RuleBlockedImage,
		"Registry.Example.COM/old":       RuleBlockedImage,
		"registry.example.com/x@" + d:    RuleBlockedImage,
		"Not An Image":                   RuleRegistry,
	} {
		out, log := ask(t, c, "/validate/open", create("Pod", "shop", pod(t, `{containers: [{name: a, image: "`+image+`"}]}`)))
		if out.Allowed != (want == "") {
			t.Errorf("%s: allowed %v", image, out.Allowed)
		}
		if want != "" && (len(log) != 1 || !slices.ContainsFunc(log[0].Problems, func(p Problem) bool { return p.Rule == want })) {
			t.Errorf("%s: %+v", image, log)
		}
	}
}

func TestParseRef(t *testing.T) {
	d := "sha256:" + strings.Repeat("0a", 32)
	for in, want := range map[string]string{
		"nginx":                            "docker.io/library/nginx:latest",
		"acme/shop:1.2":                    "docker.io/acme/shop:1.2",
		"index.docker.io/library/nginx:1":  "docker.io/library/nginx:1",
		"docker.io/nginx:1":                "docker.io/library/nginx:1",
		"registry-1.docker.io/nginx:1":     "docker.io/library/nginx:1",
		"registry.hub.docker.com/a/nginx":  "docker.io/a/nginx:latest",
		"Registry.Example.com:443/a:1":     "registry.example.com/a:1",
		"localhost/a:1":                    "localhost/a:1",
		"registry.example.com:5000/a/b/c":  "registry.example.com:5000/a/b/c:latest",
		"ghcr.io/acme/shop:1@" + d:         "ghcr.io/acme/shop:1@" + d,
		"ghcr.io/acme/shop@" + d:           "ghcr.io/acme/shop@" + d,
		"nginx@" + d:                       "docker.io/library/nginx@" + d,
		"UPPER/x":                          "",
		"nginx:":                           "",
		"nginx@sha256:12":                  "",
		"a.io/../../etc/passwd":            "",
		"a.io/x?y=1":                       "",
		"user@a.io/x":                      "",
		"":                                 "",
		"registry.example.com:99999999/a":  "",
		"https://registry.example.com/a:1": "",
	} {
		r, err := ParseRef(in)
		if got := r.String(); (err != nil) != (want == "") || err == nil && got != want {
			t.Errorf("%q = %q, %v", in, got, err)
		}
	}
	for _, x := range []struct {
		pattern, image string
		want           bool
	}{
		{"nginx", "nginx:1.27", true}, {"nginx", "docker.io/library/nginx", true}, {"nginx", "acme/nginx", false},
		{"acme/*", "acme/shop:1", true}, {"acme/*", "ghcr.io/acme/shop:1", false}, {"*", "ghcr.io/x/y", true},
		{"ghcr.io/acme/shop:1.*", "ghcr.io/acme/shop:1.9", true}, {"ghcr.io/acme/shop:1.*", "ghcr.io/acme/shop:2.0", false},
		{"registry.example.com/*", "registry.example.com.evil.io/x", false}, {d, "a.io/x@" + d, true},
		{"Registry.example.com:443/*", "registry.example.com/x", true}, {"*.Example.com/x", "registry.example.com/x", true},
	} {
		if got := imageFits([]string{x.pattern}, x.image); got != x.want {
			t.Errorf("%s fits %s = %v", x.pattern, x.image, got)
		}
	}
}

func TestPolicyMistakes(t *testing.T) {
	for _, x := range []struct{ text, want string }{
		{"mode: block", "mode must be off, watch or enforce"},
		{"rules: {priviliged: block}", `there is no rule "priviliged"`},
		{"rules: {privileged: deny}", "must be off, warn or block"},
		{"images: {not_checked_yet: block}", "images.not_checked_yet is block, but the rule known_exploited blocks nowhere"},
		{"rules: {known_exploited: off}\nimages: {without_fix: block}", "images.without_fix is block"},
		{"images: {machines: [x86_64]}", `"x86_64" is not one of amd64`},
		{"namespace: []", "field namespace not found"},
		{"namespaces: [{mode: enforce}]", "names is empty"},
		{"images: {signatures: [{images: [a]}]}", "needs images, and keys or identities"},
		{"images: {signatures: [{images: [a], keys: [nonsense]}]}", "not a public key"},
		{`images: {signatures: [{images: [a], identities: [{issuer: "https://a.io", subject: "*"}]}]}`, "a subject that is more than *"},
		{"who_may_deploy: [{namespaces: [a]}]", "needs namespaces, and users"},
		{"allow: [{namespaces: [a], rules: [privileged]}]", "and a reason"},
		{"allow: [{namespaces: [a], rules: [privileged], reason: x, until: soon}]", "until must be a day"},
	} {
		if _, err := Parse([]byte(x.text)); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v", x.text, err)
		}
	}
	if _, err := Parse([]byte("namespaces: [{names: [shop], rules: {known_exploited: block}}]\nimages: {not_checked_yet: block, machines: [arm64]}")); err != nil {
		t.Errorf("a policy that blocks in one namespace: %v", err)
	}
	if p, err := Parse(nil); err != nil || p.Mode != ModeWatch {
		t.Errorf("an empty policy: %+v %v", p, err)
	}
}

func TestBlockImage(t *testing.T) {
	d := "registry.example.com/shop@sha256:" + strings.Repeat("ab", 32)
	for _, start := range [][]byte{DefaultPolicy(), nil, []byte("mode: enforce\nimages:\n"), []byte("images: {blocked: [{image: a}]}\n")} {
		b, added, err := BlockImage(start, d, "Critical")
		if err != nil || !added {
			t.Fatalf("%q: %v", start, err)
		}
		p, err := Parse(b)
		if err != nil || !slices.ContainsFunc(p.Images.Blocked, func(x BlockedImage) bool { return x.Image == d && x.Reason == "Critical" }) {
			t.Fatalf("%v: %s", err, b)
		}
		if bytes.Contains(start, []byte("# Start with watch.")) && !bytes.Contains(b, []byte("# Start with watch.")) {
			t.Error("the notes in the file are gone")
		}
		if b2, added, err := BlockImage(b, d, "again"); err != nil || added || !bytes.Equal(b, b2) {
			t.Errorf("a second time: %v %v", added, err)
		}
	}
}

func TestObjects(t *testing.T) {
	os, others, err := Objects(strings.NewReader(`
kind: Service
metadata: {name: s}
---
---
kind: List
items:
  - {kind: Deployment, metadata: {name: web, namespace: shop}, spec: {template: {spec: {containers: []}}}}
  - {kind: Pod, metadata: {name: web-1, ownerReferences: [{kind: ReplicaSet, name: web-1, controller: true}]}, spec: {}}
  - {kind: ConfigMap, metadata: {name: c}}
---
kind: Pod
metadata: {name: alone}
spec: {containers: []}
`))
	if err != nil || others != 2 || len(os) != 2 || os[0].Name != "web" || os[0].Namespace != "shop" || os[1].Name != "alone" {
		t.Fatalf("%+v %d %v", os, others, err)
	}
	if _, _, err := Objects(strings.NewReader("just: text")); err == nil {
		t.Error("a file that is not for Kubernetes was read")
	}
}

func TestReportPutsLinesTogether(t *testing.T) {
	c := controller(t, "mode: watch\nrules: {known_exploited: off}")
	var log bytes.Buffer
	for range 3 {
		_, ds := ask(t, c, "/validate/open", create("Pod", "shop", pod(t, bad["privileged"].spec)))
		b, _ := json.Marshal(ds[0])
		fmt.Fprintf(&log, "2026-12-25T00:00:00Z a note\n%s\n", b)
	}
	ds, err := ReadLog(io.Reader(&log))
	if err != nil || len(ds) != 3 {
		t.Fatal(ds, err)
	}
	es := Summarize(ds)
	if len(es) != 2 || es[0].Rule != RulePrivileged || es[0].Times != 3 || es[0].Blocked || es[1].Rule != RuleRootUser {
		t.Fatalf("%+v", es)
	}
}
