// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
	"github.com/codefreex/kestiro/pkg/verify"
)

// TestREQ_FIX009_RealTools has the real programs read good and bad settings
// files: OpenTofu with the providers it downloads, kubeconform with the
// published schemas, and the build checks of Docker. It runs only when
// KESTIRO_REAL_INFRA is set.
func TestREQ_FIX009_RealTools(t *testing.T) {
	if os.Getenv("KESTIRO_REAL_INFRA") == "" {
		t.Skip("set KESTIRO_REAL_INFRA=1 to run this with the real tools (needs Docker and the internet)")
	}
	ctx := context.Background()
	t.Setenv("KESTIRO_HOME", t.TempDir())
	db, err := store.OpenDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := &engine{o: Options{Sandbox: &verify.Sandbox{Preference: os.Getenv("KESTIRO_REAL_SANDBOX"), DB: db, Log: func(s string) { t.Log(s) }}}}
	const (
		group = "terraform {\n  required_providers {\n    random = {\n      source  = \"hashicorp/random\"\n      version = \"3.7.2\"\n    }\n  }\n}\n\nresource \"random_password\" \"db\" {\n  length = 24\n}\n"
		pod   = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: shop\nspec:\n  containers:\n    - name: shop\n      image: nginx:1.29\n      securityContext:\n        runAsNonRoot: true\n        allowPrivilegeEscalation: false\n"
		image = "FROM alpine:3.22\nRUN adduser -D shop\nUSER shop\nCMD [\"/bin/sh\"]\n"
	)
	for _, c := range []struct {
		name, file, text, tool string
		ok                     bool
		says                   string
	}{
		{"terraform good", "db/main.tf", group, "terraform validate", true, ""},
		{"terraform unknown argument", "db/main.tf", strings.Replace(group, "length = 24", "length = 24\n  lenght = 32", 1), "terraform validate", false, "lenght"},
		{"terraform wrong type", "db/main.tf", strings.Replace(group, "length = 24", "length = \"long\"", 1), "terraform validate", false, "number"},
		{"terraform syntax", "db/main.tf", group + "}\n", "terraform validate", false, ""},
		{"kubernetes good", "k8s/pod.yaml", pod, "kubeconform", true, ""},
		{"kubernetes wrong type", "k8s/pod.yaml", strings.Replace(pod, "runAsNonRoot: true", "runAsNonRoot: \"yes\"", 1), "kubeconform", false, "runAsNonRoot"},
		{"kubernetes wrong place", "k8s/pod.yaml", strings.Replace(pod, "    - name: shop\n", "    - name: shop\n      runAsNonRoot: true\n", 1), "kubeconform", false, "runAsNonRoot"},
		{"dockerfile good", "Dockerfile", image, "docker build --check", true, ""},
		{"dockerfile unknown step", "Dockerfile", image + "USR root\n", "docker build --check", false, "USR"},
		{"dockerfile warning", "Dockerfile", strings.Replace(image, "[\"/bin/sh\"]", "/bin/sh -c true", 1), "docker build --check", false, "JSONArgsRecommended"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			full := filepath.Join(dir, filepath.FromSlash(c.file))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(c.text), 0o644); err != nil {
				t.Fatal(err)
			}
			tools := e.fileTools(dir, []string{c.file})
			if len(tools) != 1 || tools[0].name != c.tool {
				t.Fatalf("tools %+v", tools)
			}
			start := time.Now()
			ok, out, err := tools[0].run(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			if ok != c.ok || !strings.Contains(out, c.says) {
				t.Errorf("ok %v, says %q", ok, out)
			}
			t.Logf("%s: ok %v in %s: %.300s", c.tool, ok, time.Since(start).Round(time.Second), out)
			// The project's folder is left as it was.
			left, _ := os.ReadDir(filepath.Dir(full))
			if len(left) != 1 {
				t.Errorf("files were left: %v", left)
			}
		})
	}
}
