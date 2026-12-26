// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/fix/deliver"
	"github.com/codefreex/kestiro/pkg/verify"
)

// codeRepo is a Git repository with the lab's Terraform code.
func codeRepo(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "terraform", name))); err != nil {
		t.Fatal(err)
	}
	for _, a := range [][]string{{"init", "-q", "-b", "main"}, {"config", "core.autocrlf", "false"}, {"config", "user.name", "Lab"}, {"config", "user.email", "lab@lab.example"}, {"add", "-A"}, {"commit", "-q", "-m", "first"}} {
		c := exec.Command("git", a...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
	return dir
}

// tofu runs the real OpenTofu when KESTIRO_TEST_TOFU names the program.
func tofu(t *testing.T) func(context.Context, string, string) (bool, string, error) {
	bin := os.Getenv("KESTIRO_TEST_TOFU")
	if bin == "" {
		return nil
	}
	return func(ctx context.Context, dir, module string) (bool, string, error) {
		run := func(a ...string) ([]byte, error) {
			c := exec.CommandContext(ctx, bin, a...)
			c.Dir = filepath.Join(dir, filepath.FromSlash(module))
			c.Env = append(os.Environ(), "TF_PLUGIN_CACHE_DIR="+os.Getenv("KESTIRO_TEST_TOFU_CACHE"), "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE=true", "HOME="+dir)
			return c.CombinedOutput()
		}
		out, err := run("init", "-backend=false", "-input=false", "-no-color")
		for n := 0; n < 3 && err != nil; n++ { // the registry is sometimes slow
			out, err = run("init", "-backend=false", "-input=false", "-no-color")
		}
		if err != nil {
			return false, string(out), errors.New("init: " + string(out))
		}
		out, err = run("validate", "-no-color")
		os.RemoveAll(filepath.Join(dir, filepath.FromSlash(module), ".terraform"))
		os.Remove(filepath.Join(dir, filepath.FromSlash(module), ".terraform.lock.hcl"))
		return err == nil, string(out), nil
	}
}

type codeCase struct {
	check, name string
	file        string
	has, not    []string
}

func fixAll(t *testing.T, b *bench, r *Result, repo string, cases []codeCase) {
	t.Helper()
	ctx := context.Background()
	svc := &deliver.Service{DB: b.Store.DB, Findings: b.Findings}
	for _, c := range cases {
		t.Run(c.check+" "+c.name, func(t *testing.T) {
			i := has(r.Issues, c.check, c.name)
			if i == nil {
				t.Fatal("the check did not find it")
			}
			p, err := b.project(ctx, r.Account)
			if err != nil {
				t.Fatal(err)
			}
			f, err := b.Findings.Get(ctx, p.ID, i.Finding)
			if err != nil {
				t.Fatal(err)
			}
			rec, res, err := svc.Make(ctx, deliver.MakeRun{Finding: f, By: "olivia", Root: repo, Run: func(ctx context.Context) (*fix.Result, error) {
				return b.FixCode(ctx, f, CodeOptions{TempDir: t.TempDir(), Actor: "olivia", Validate: tofu(t)})
			}})
			if err != nil {
				t.Fatal(err)
			}
			if rec.Status != deliver.StatusReady || res.Shown != fix.ShownByCheck {
				t.Fatalf("status %s, shown by %s: %+v", rec.Status, res.Shown, res.Candidates[0])
			}
			w := rec.Winner()
			if os.Getenv("KESTIRO_TEST_TOFU") != "" && (len(w.FileChecks) == 0 || w.FileChecks[0].State != fix.FilePassed) {
				t.Errorf("terraform validate: %+v", w.FileChecks)
			}
			text, err := verify.Git(ctx, repo, "show", res.Branch+":"+c.file)
			if err != nil {
				t.Fatal(err)
			}
			flat := strings.Join(strings.Fields(text), " ")
			for _, h := range c.has {
				if !strings.Contains(flat, h) {
					t.Errorf("%q is not in the changed file:\n%s", h, text)
				}
			}
			for _, h := range c.not {
				if strings.Contains(flat, h) {
					t.Errorf("%q is still in the changed file:\n%s", h, text)
				}
			}
			if head, _ := verify.Git(ctx, repo, "status", "--porcelain"); strings.TrimSpace(head) != "" {
				t.Errorf("the working folder was changed: %s", head)
			}
			if !strings.Contains(rec.Body, i.Finding) {
				t.Errorf("the text of the proposal does not name the finding: %s", rec.Body)
			}
		})
	}
}

func TestREQ_EID005_AWSFixesInTerraform(t *testing.T) {
	b, a, _ := awsLab(t)
	repo := codeRepo(t, "aws")
	a.Code = repo
	if _, err := b.Store.SaveAccount(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	r, err := b.Check(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	open := `cidr_blocks = ["0.0.0.0/0"]`
	fixAll(t, b, r, repo, []codeCase{
		{"storage-public", "lab-website", "main.tf", []string{`resource "aws_s3_bucket_public_access_block" "site"`, "bucket = aws_s3_bucket.site.id", "restrict_public_buckets = true", `acl = "private"`, "# the old brochure site"}, []string{"public-read"}},
		{"storage-public-write", "lab-dropbox", "main.tf", []string{"block_public_acls = true", "block_public_policy = true"}, []string{"= false"}},
		{"key-no-rotation", "customer files", "main.tf", []string{"enable_key_rotation = true"}, nil},
		{"network-admin", "web", "network/main.tf", []string{"from_port = 443", `cidr_blocks = ["10.0.0.0/8"]`, "from_port = 5432"}, []string{"from_port = 22"}},
		{"network-database", "shop-db", "network/main.tf", []string{"from_port = 22"}, []string{"from_port = 5432"}},
		{"database-public", "shop-db", "network/main.tf", []string{"publicly_accessible = false", open}, []string{"publicly_accessible = true"}},
		{"database-no-backup", "shop-db", "network/main.tf", []string{"backup_retention_period = 7"}, nil},
		{"server-metadata", "shop-web", "network/main.tf", []string{`http_tokens = "required"`, "Owner = upper(aws_security_group.web.id)"}, nil},
	})
	// What the code does not manage is said, not guessed.
	i := has(r.Issues, "network-all", "everything")
	sn, _ := b.Store.Snapshot(context.Background(), a.ID)
	if _, err := ChangeCode(repo, sn, *i); !errors.Is(err, ErrNotInCode) {
		t.Errorf("a group that is not in the code: %v", err)
	}
}

func codeLab(t *testing.T, a Account, secret, name string) (*bench, *Result, string) {
	t.Helper()
	b := newBench(t, labOptions())
	repo := codeRepo(t, name)
	a.Code = repo
	return b, connectAndCheck(t, b, a, secret), repo
}

func TestREQ_EID005_GoogleCloudFixesInTerraform(t *testing.T) {
	v, secret := gcpLab(t)
	open := func(prio int, ports ...any) obj {
		return obj{"priority": prio, "action": "allow", "direction": "INGRESS", "match": obj{"srcIpRanges": list{"0.0.0.0/0"}, "layer4Configs": list{obj{"ipProtocol": "tcp", "ports": list(ports)}}}}
	}
	v.Routes["/compute/v1/projects/"+labProject+"/zones/europe-west3-a/instances/shop-1/getEffectiveFirewalls"] = obj{"firewallPolicys": list{
		obj{"type": "HIERARCHY", "name": "99001", "shortName": "company", "rules": list{open(300, "5432")}},
		obj{"type": "NETWORK", "name": "shop-policy", "shortName": "shop-policy", "rules": list{open(1000, "3389", "443"), open(1001, "5985")}},
		obj{"type": "NETWORK_REGIONAL", "name": "shop-policy", "shortName": "shop-policy", "rules": list{open(1000, "3306")}}}}
	b, r, repo := codeLab(t, gcpAccount(v.URL), secret, "gcp")
	unknown := has(r.Issues, "network-admin", "shop-policy, rule 1001")
	p, _ := b.project(context.Background(), r.Account)
	if f, err := b.Findings.Get(context.Background(), p.ID, unknown.Finding); err != nil {
		t.Fatal(err)
	} else if _, err := b.PlanCode(context.Background(), f); err == nil {
		t.Error("a rule that is not in the code would be changed")
	}
	both, err := ChangeCode(repo, snapshotOf(t, b, r), *has(r.Issues, "network-admin", "shop-policy, rule 1000"))
	if err != nil || !strings.Contains(strings.Join(both.Notes, " "), "also opens port 443") {
		t.Errorf("nothing says that the rule opens something else too: %+v %v", both, err)
	}
	fixAll(t, b, r, repo, []codeCase{
		{"storage-public", "lab-brochures", "main.tf", []string{`public_access_prevention = "enforced"`}, nil},
		{"network-admin", "allow-ssh", "main.tf", []string{`source_ranges = ["35.235.240.0/20"]`}, []string{`source_ranges = ["0.0.0.0/0"]`}},
		{"database-public", "orders-db", "main.tf", []string{`value = "203.0.114.0/24"`}, []string{`value = "0.0.0.0/0"`}},
		{"database-http", "orders-db", "main.tf", []string{`ssl_mode = "ENCRYPTED_ONLY"`}, nil},
		{"database-no-backup", "orders-db", "main.tf", []string{"backup_configuration { enabled = true }"}, nil},
		{"network-no-log", "default", "main.tf", []string{`log_config { aggregation_interval`}, nil},
		{"network-admin", "shop-policy, rule 1000", "policies.tf", []string{`action = "allow" direction = "INGRESS" priority = 1000 match { src_ip_ranges = ["35.235.240.0/20"]`}, nil},
		{"network-database", "company, rule 300", "policies.tf", []string{`priority = 300 match { src_ip_ranges = ["0.0.0.0/0"] layer4_configs { ip_protocol = "tcp" ports = ["5432"] } } disabled = true`}, nil},
		{"network-database", "shop-policy, rule 1000", "policies.tf", []string{`region = "europe-west3" action = "allow" direction = "INGRESS" priority = 1000 match { src_ip_ranges = ["0.0.0.0/0"] layer4_configs { ip_protocol = "tcp" ports = ["3306"] } } disabled = true`}, nil},
	})
}

func TestREQ_EID005_AzureFixesInTerraform(t *testing.T) {
	b, r, repo := codeLab(t, azureAccount(azureLab(t).URL), "app-secret", "azure")
	fixAll(t, b, r, repo, []codeCase{
		{"storage-public", "labfiles/images", "main.tf", []string{"allow_nested_items_to_be_public = false"}, []string{"allow_nested_items_to_be_public = true"}},
		{"storage-http", "labfiles", "main.tf", []string{"https_traffic_only_enabled = true", `min_tls_version = "TLS1_2"`}, nil},
		{"network-admin", "shop-nsg", "main.tf", []string{`destination_port_range = "443"`}, []string{`"3389"`}},
		{"database-public", "lab-sql", "main.tf", []string{`resource "azurerm_mssql_server" "lab"`}, []string{"255.255.255.255"}},
		{"database-http", "lab-sql", "main.tf", []string{`minimum_tls_version = "1.2"`}, nil},
		{"vault-delete", "lab-vault", "main.tf", []string{"purge_protection_enabled = true"}, nil},
	})
}

func TestREQ_EID005_FixWithoutCodeSaysWhatToDo(t *testing.T) {
	v, secret := gcpLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	i := has(r.Issues, "storage-public", "lab-brochures")
	p, _ := b.project(context.Background(), r.Account)
	f, err := b.Findings.Get(context.Background(), p.ID, i.Finding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.FixCode(context.Background(), f, CodeOptions{}); err == nil || !strings.Contains(err.Error(), "--code") {
		t.Errorf("%v", err)
	}
	if !strings.Contains(f.Remediation, "gcloud storage buckets update gs://lab-brochures --public-access-prevention") {
		t.Errorf("the steps are not in the finding: %q", f.Remediation)
	}
}
