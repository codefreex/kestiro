// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

func gcpAccount(base string) Account {
	return Account{Provider: GCP, Name: "Lab Shop", Ref: labProject, Owner: "cloud-team", Config: Config{BaseURL: base}}
}

func TestREQ_EID005_GoogleCloudFindsEverySeededMistake(t *testing.T) {
	v, secret := gcpLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	wantIssues(t, r.Issues, [][2]string{
		{"storage-public", "lab-brochures"}, {"network-admin", "allow-ssh"}, {"database-public", "orders-db"}, {"database-no-backup", "orders-db"}, {"database-http", "orders-db"},
		{"server-default-rights", "shop-1"}, {"network-no-log", "default"}, {"cluster-open", "shop"}, {"cluster-old-sign-in", "shop"}, {"cluster-secrets", "shop"},
		{"key-old", "k-used"}, {"key-unused", "k-idle"}, {"key-weak", "k-idle"}, {"access-escalate", "deployer"}, {"access-escalate", "helper"}, {"role-open", "deployer"},
	})
	wantNone(t, r.Issues, "storage-public", "lab-blocked")
	wantNone(t, r.Issues, "network-admin", "allow-office")
	wantNone(t, r.Issues, "network-all", "")
	sn, _ := b.Store.Snapshot(context.Background(), r.Account.ID)
	got := map[string]string{}
	for _, g := range sn.Grants {
		got[g.Supplier] = g.Level
	}
	if got["Google Cloud project partner-tool"] != LevelRead || got["other.example"] != LevelRead {
		t.Errorf("suppliers: %v", got)
	}
}

func TestREQ_CON008_GoogleCloudMakesNoWriteCall(t *testing.T) {
	v, secret := gcpLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, gcpAccount(v.URL), secret)
	for _, q := range v.Asked {
		m, path, _ := strings.Cut(q, " ")
		path, _, _ = strings.Cut(path, "?")
		if m == http.MethodGet || path == "/token" || m == http.MethodPost && (strings.HasSuffix(path, ":getIamPolicy") || strings.HasSuffix(path, ":getAncestry") || path == "/v2/entries:list") {
			continue
		}
		t.Errorf("not a read: %s", q)
	}
	c, base, err := b.Options.gcpClient(r.Account, secret)
	if err != nil {
		t.Fatal(err)
	}
	n := len(v.Asked)
	for _, w := range [][2]string{{"POST", "/v1/projects/lab-shop:setIamPolicy"}, {"DELETE", "/storage/v1/b/lab-orders"}, {"PATCH", "/storage/v1/b/lab-orders"}, {"POST", "/compute/v1/projects/lab-shop/global/firewalls"},
		{"GET", "/v1/projects/lab-shop/secrets/x/versions/latest:access"}, {"GET", "/storage/v1/b/lab-orders/o/file.csv?alt=media"}} {
		if _, _, err := c.Do(context.Background(), w[0], base+w[1], nil, nil); !errors.Is(err, ErrNotARead) {
			t.Errorf("%s %s was not refused: %v", w[0], w[1], err)
		}
	}
	if len(v.Asked) != n {
		t.Error("a refused request left the computer")
	}
}

func azureAccount(base string) Account {
	return Account{Provider: Azure, Name: "Lab Azure", Ref: labSubscription, Owner: "cloud-team", Config: Config{BaseURL: base, ClientID: "client", Directory: labDirectory}}
}

func TestREQ_EID005_AzureFindsEverySeededMistake(t *testing.T) {
	v := azureLab(t)
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, azureAccount(v.URL), "app-secret")
	wantIssues(t, r.Issues, [][2]string{
		{"storage-public", "labfiles/images"}, {"storage-http", "labfiles"}, {"storage-shared-key", "labfiles"}, {"network-admin", "shop-nsg"}, {"database-public", "lab-sql"}, {"database-http", "lab-sql"},
		{"vault-open", "lab-vault"}, {"vault-delete", "lab-vault"}, {"key-weak", "orders"}, {"key-no-rotation", "orders"}, {"cluster-open", "shop"}, {"cluster-old-sign-in", "shop"}, {"audit-off", ""}, {"access-escalate", "shop-vm"},
	})
	wantNone(t, r.Issues, "storage-public", "labsafe")
	if i := has(r.Issues, "network-admin", "shop-nsg"); i != nil && strings.Contains(strings.Join(i.Facts, " "), "22 (SSH)") {
		t.Errorf("a rule with a lower number closes port 22: %v", i.Facts)
	}
	for _, q := range v.Asked {
		if !strings.HasPrefix(q, "GET ") && !strings.HasPrefix(q, "POST /"+labDirectory+"/oauth2/v2.0/token") {
			t.Errorf("not a read: %s", q)
		}
	}
	c, base, err := b.Options.microsoftClient(r.Account, "app-secret", "https://management.azure.com", azureAllow)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range [][2]string{{"DELETE", "/subscriptions/x"}, {"PUT", "/subscriptions/x"}, {"POST", "/subscriptions/x/listKeys"}, {"GET", "/subscriptions/x/listKeys"}} {
		if _, _, err := c.Do(context.Background(), w[0], base+w[1], nil, nil); !errors.Is(err, ErrNotARead) {
			t.Errorf("%s %s was not refused: %v", w[0], w[1], err)
		}
	}
}

// What the vendors sign in with, and that a sign-in is not used for longer
// than it is valid.
func TestSignInIsRenewed(t *testing.T) {
	n := 0
	now := labNow
	b := &bearer{now: func() time.Time { return now }, fetch: func(context.Context) (string, time.Duration, error) { n++; return "t", time.Hour, nil }}
	for range 3 {
		if _, err := b.token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(59 * time.Minute)
	if _, err := b.token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("signed in %d times", n)
	}
}

func TestWrongSignInIsExplained(t *testing.T) {
	v := azureLab(t)
	b := newBench(t, labOptions())
	_, err := b.Connect(context.Background(), azureAccount(v.URL), "wrong", b.put)
	var ee *core.ExitError
	if !errors.As(err, &ee) || ee.Code != core.ExitRefused || !strings.Contains(err.Error(), "could not sign in") {
		t.Fatalf("%v", err)
	}
	if len(b.keys) != 0 {
		t.Error("a secret that does not work was kept")
	}
	if l, _ := b.Store.Accounts(context.Background()); len(l) != 0 {
		t.Error("an account that does not work was kept")
	}
}
