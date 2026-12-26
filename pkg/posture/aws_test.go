// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

const labSecret = "testing|testing"

func awsAccount(base string) Account {
	return Account{Provider: AWS, Name: "Lab", Owner: "cloud-team", Config: Config{BaseURL: base, Regions: []string{"eu-central-1"},
		RoleARN: "arn:aws:iam::123456789012:role/kestiro-read-only", ExternalID: "lab-external-id", SampleData: true}}
}

// awsLab is the lab company on moto. The clock is 200 days ahead, so that the
// keys that were just made are old.
func awsLab(t *testing.T) (*bench, Account, *tape) {
	t.Helper()
	p, base := newTape(t, "aws", "KESTIRO_TEST_AWS")
	b := newBench(t, Options{HTTP: p.client(), Now: func() time.Time { return time.Now().Add(200 * 24 * time.Hour) }})
	a, err := b.Connect(context.Background(), awsAccount(base), labSecret, b.put)
	if err != nil {
		t.Fatal(err)
	}
	return b, a, p
}

func TestREQ_EID005_AWSFindsEverySeededMistake(t *testing.T) {
	b, a, _ := awsLab(t)
	if a.Ref != "123456789012" {
		t.Fatalf("account %q", a.Ref)
	}
	r, err := b.Check(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range r.Gaps {
		t.Logf("not read: %s: %s", g.What, g.Why)
	}
	wantIssues(t, r.Issues, [][2]string{
		{"storage-public", "lab-website"},
		{"storage-public", "lab-uploads"},
		{"storage-public-write", "lab-dropbox"},
		{"storage-block-off", ""},
		{"network-admin", "web"},
		{"network-all", "everything"},
		{"network-database", "shop-db"},
		{"database-public", "shop-db"},
		{"database-unencrypted", "shop-db"},
		{"database-no-backup", "shop-db"},
		{"disk-unencrypted", ""},
		{"copy-public", ""},
		{"audit-off", ""},
		{"password-rules", ""},
		{"mfa-missing-admin", "olivia"},
		{"mfa-missing", "peter"},
		{"key-admin", "deploy-bot"},
		{"key-unused", "old-export"},
		{"access-broad", "deploy-bot"},
		{"access-broad", "resize"},
		{"access-escalate", "helper"},
		{"role-open", "open-role"},
		{"supplier-condition", "Role metrics-vendor"},
		{"role-open", "github-deploy"},
		{"server-metadata", "shop-web"},
		{"function-open", "resize-image"},
		{"cluster-open", "shop"},
		{"cluster-no-log", "shop"},
		{"key-no-rotation", ""},
	})
	wantNone(t, r.Issues, "storage-public", "lab-customer-data")
	wantNone(t, r.Issues, "storage-public", "lab-reports")
	wantNone(t, r.Issues, "network-admin", "office-only")
	wantNone(t, r.Issues, "server-metadata", "office-tool")
	wantNone(t, r.Issues, "supplier-condition", "backup-vendor")
	wantNone(t, r.Issues, "role-open", "web-server")

	fs, err := b.Findings.List(context.Background(), findings.Filter{Kinds: []string{"config"}, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != len(r.Issues) {
		t.Errorf("%d findings for %d issues", len(fs), len(r.Issues))
	}
	for _, f := range fs {
		if f.Label == core.LabelVerified {
			t.Errorf("%s is called confirmed without a proof", f.ID)
		}
		if f.Remediation == "" || strings.Contains(f.Remediation, "NAME") {
			t.Errorf("%s has no usable steps: %q", f.RuleID, f.Remediation)
		}
		if strings.Contains(f.Description, "[REDACTED") || strings.Contains(f.Title, "[REDACTED") {
			t.Errorf("%s: a text lost a part: %s\n%s", f.RuleID, f.Title, f.Description)
		}
		if f.Assignee == "" {
			t.Errorf("%s has no owner", f.RuleID)
		}
	}
	if f := has(r.Issues, "database-public", "shop-db"); f != nil && f.Owner != "data-team" {
		t.Errorf("the database belongs to the data team, not %q", f.Owner)
	}
}

// Every request of a whole check is on the list of reads, and a write is
// refused before it leaves this computer.
func TestREQ_CON008_AWSMakesNoWriteCall(t *testing.T) {
	b, a, p := awsLab(t)
	if _, err := b.Check(context.Background(), a.ID); err != nil {
		t.Fatal(err)
	}
	if len(p.asked) < 40 {
		t.Fatalf("only %d requests", len(p.asked))
	}
	for _, q := range p.asked {
		method, rest, _ := strings.Cut(q, " ")
		if method == http.MethodGet {
			continue
		}
		if method != http.MethodPost {
			t.Errorf("%s", q)
			continue
		}
		f, _ := url.ParseQuery(rest[strings.LastIndex(rest, " ")+1:])
		act := f.Get("Action")
		target := ""
		for _, w := range strings.Fields(rest) {
			if awsTargets[w] {
				target = w
			}
		}
		if act == "" && target == "" {
			t.Errorf("not a known read: %s", q)
		}
		for _, verb := range []string{"Create", "Delete", "Put", "Update", "Modify", "Attach", "Detach", "Run", "Terminate", "Stop", "Start"} {
			if strings.HasPrefix(act, verb) {
				t.Errorf("a write left: %s", q)
			}
		}
	}

	x, err := newAWS(a, labSecret, b.Options)
	if err != nil {
		t.Fatal(err)
	}
	n := len(p.asked)
	for _, w := range []string{"DeleteUser", "CreateUser", "RunInstances", "PutRolePolicy"} {
		if _, err := x.query(context.Background(), "iam", x.home, iamV, w, "UserName", "peter"); !errors.Is(err, ErrNotARead) {
			t.Errorf("%s was not refused: %v", w, err)
		}
	}
	if _, err := x.target(context.Background(), "secretsmanager", x.home, "secretsmanager.GetSecretValue", map[string]string{"SecretId": "shop/payment"}); !errors.Is(err, ErrNotARead) {
		t.Errorf("reading a secret was not refused: %v", err)
	}
	if _, _, err := x.Do(with(context.Background(), "s3", x.home), http.MethodPut, x.host("s3", x.home)+"/lab-reports", nil, nil); !errors.Is(err, ErrNotARead) {
		t.Errorf("a change of a bucket was not refused: %v", err)
	}
	if len(p.asked) != n {
		t.Error("a refused request left the computer")
	}
}

// A problem that is gone closes; one that could not be looked at stays open.
func TestREQ_EID005_FindingsCloseOnlyWhenTheyAreGone(t *testing.T) {
	b, a, _ := awsLab(t)
	ctx := context.Background()
	r, err := b.Check(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	sn, err := b.Store.Snapshot(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	web := has(r.Issues, "storage-public", "lab-website").Finding
	vol := has(r.Issues, "disk-unencrypted", "").Finding
	// The bucket was closed, and the disks could not be read this time.
	sn.resource("arn:aws:s3:::lab-website").Public = ""
	var keep []Resource
	for _, x := range sn.Resources {
		if x.Kind != ResDisk {
			keep = append(keep, x)
		}
	}
	sn.Resources = keep
	sn.Read["disks"] = false
	run := Check{ID: "chk_2", AccountID: a.ID, StartedAt: b.Store.now()}
	if err := b.save(ctx, a, sn, &run); err != nil {
		t.Fatal(err)
	}
	p, err := b.project(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	status := func(id string) string {
		f, err := b.Findings.Get(ctx, p.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		return string(f.Status)
	}
	if s := status(web); s != string(core.StatusFixed) {
		t.Errorf("the closed bucket is still %s", s)
	}
	if s := status(vol); s != string(core.StatusOpen) {
		t.Errorf("the disk was not read, but its finding is %s", s)
	}
	if run.Fixed != 1 {
		t.Errorf("%d fixed", run.Fixed)
	}
}

func TestREQ_EID009_FindsSeededBucketAndWhoReadsIt(t *testing.T) {
	b, a, _ := awsLab(t)
	if _, err := b.Check(context.Background(), a.ID); err != nil {
		t.Fatal(err)
	}
	sn, err := b.Store.Snapshot(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	places := Places(sn)
	if len(places) != 1 || places[0].Resource != "arn:aws:s3:::lab-customer-data" {
		t.Fatalf("places: %+v", places)
	}
	got := map[string]bool{}
	for _, r := range places[0].Readers {
		got[r.Name] = true
	}
	for _, w := range []string{"peter", "web-server", "olivia", "deploy-bot"} {
		if !got[w] {
			t.Errorf("%s can read the customer files but is not listed: %v", w, got)
		}
	}
	for _, h := range places[0].Hits {
		if strings.Contains(h.Example, "@customer-mail.example") || strings.Contains(h.Example, "DE89370400440532013000") {
			t.Errorf("a value was kept: %q", h.Example)
		}
	}
}
