// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package profile

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/scan"
)

func file(t *testing.T, root, name, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestREQ_CMP003_BuiltInProfiles(t *testing.T) {
	ps, notes, err := List(context.Background(), t.TempDir())
	if err != nil || len(notes) != 0 || len(ps) != len(builtin) {
		t.Fatalf("%d profiles, notes %v, %v", len(ps), notes, err)
	}
	for _, p := range ps {
		pl := p.Plan()
		if p.Description == "" || len(pl.Steps) == 0 || pl.Text() == "" {
			t.Errorf("%s: %+v", p.Name, pl)
		}
		if p.Depth == Quick && (pl.ModelReview || pl.Prove) {
			t.Errorf("%s costs money", p.Name)
		}
	}
	ps[0].Checks[0] = "changed"
	if again, _, _ := List(context.Background(), t.TempDir()); again[0].Checks[0] == "changed" {
		t.Error("a caller changed a built-in profile")
	}
}

func TestREQ_CMP003_ProjectProfile(t *testing.T) {
	ctx, root := context.Background(), t.TempDir()
	b := 7.5
	saved, err := Save(root, Profile{Name: "payments", Checks: []string{"code", "secrets"}, Depth: Deep, BudgetUSD: &b, Exclude: []string{"docs/**"}, Instructions: "Look at refunds first"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Load(ctx, root, "payments", "")
	if err != nil || !reflect.DeepEqual(p, saved) || p.File != ".kestiro/profiles/payments.yaml" || p.Digest == "" {
		t.Fatalf("%+v %v", p, err)
	}
	pl := p.Plan()
	if !reflect.DeepEqual(pl.Kinds(), []scan.Kind{"code", "secrets"}) || pl.HistoryCommits == 0 || !pl.Prove || *pl.BudgetUSD != 7.5 {
		t.Errorf("plan = %+v", pl)
	}
	bad := map[string]string{
		"unknown": "name: unknown\nchekcs: [code]\n", "check": "checks: [code, magic]\n", "twice": "checks: [code, code]\n", "depth": "depth: extreme\n",
		"path": "exclude: ['../other']\n", "budget": "budget_usd: -1\n", "other": "name: different\n", "empty": "",
	}
	for n, body := range bad {
		file(t, root, Dir+"/"+n+".yaml", body)
		if _, err := Load(ctx, root, n, ""); err == nil {
			t.Errorf("%s was accepted", n)
		}
	}
	ps, notes, _ := List(ctx, root)
	if len(notes) != len(bad) || ps[0].Name != "payments" {
		t.Errorf("notes %v, first %s", notes, ps[0].Name)
	}
	if _, err := Load(ctx, root, "nothing", ""); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, err := Load(ctx, root, "../../etc/passwd", ""); err == nil {
		t.Error("a path was accepted as a name")
	}
	if err := Delete(root, "payments"); err != nil {
		t.Error(err)
	}
	if err := Delete(root, "payments"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

// TestREQ_CMP003_ChangeCannotAlterItsOwnScan: with a base commit the profile
// is the one that stood before the change.
func TestREQ_CMP003_ChangeCannotAlterItsOwnScan(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	ctx, root := context.Background(), t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		c := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
		c.Dir = root
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	file(t, root, Dir+"/team.yaml", "checks: [secrets, code]\n")
	git("add", "-A")
	git("commit", "-qm", "base")
	base := git("rev-parse", "HEAD")
	git("checkout", "-qb", "change")
	file(t, root, Dir+"/team.yaml", "checks: [config]\nexclude: ['src/**']\n")
	file(t, root, Dir+"/new.yaml", "checks: [config]\n")
	git("add", "-A")
	git("commit", "-qm", "change")
	now, err := Load(ctx, root, "team", "")
	if err != nil || len(now.Exclude) != 1 {
		t.Fatalf("%+v %v", now, err)
	}
	before, err := Load(ctx, root, "team", base)
	if err != nil || len(before.Exclude) != 0 || before.Checks[0] != "secrets" {
		t.Fatalf("%+v %v", before, err)
	}
	if _, err := Load(ctx, root, "new", base); err == nil {
		t.Error("a profile that the change itself adds was used")
	}
	if _, err := Load(ctx, root, "quick", base); err != nil {
		t.Error(err)
	}
	if _, err := Load(ctx, root, "team", "--output=x"); err == nil {
		t.Error("an option was accepted as a commit")
	}
}
