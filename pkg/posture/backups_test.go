// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/posture/posturetest"
)

func TestREQ_EID010_CloudBackupsAreRead(t *testing.T) {
	ctx := context.Background()
	add := func(b *bench, a Account, secret string) Account {
		t.Helper()
		a, err := b.Connect(ctx, a, secret, b.put)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	check := func(b *bench, a Account, name string, copies, unfinished, keep int, elsewhere bool) {
		t.Helper()
		got, err := b.Backups(ctx, a.ID, name)
		if err != nil {
			t.Fatalf("%s: %v", a.Provider, err)
		}
		bad := 0
		for _, c := range got.Copies {
			if c.Unfinished {
				bad++
			} else if c.At.IsZero() || c.Name == "" {
				t.Errorf("%s: %+v", a.Provider, c)
			}
		}
		if len(got.Copies) != copies || bad != unfinished || got.KeepDays != keep || !got.Automatic || got.Elsewhere != elsewhere {
			t.Errorf("%s: %+v", a.Provider, got)
		}
		if _, err := b.Backups(ctx, a.ID, "somebody-elses-db"); err == nil {
			t.Errorf("%s: a database that is not there has backups", a.Provider)
		}
	}

	google, key := gcpLab(t)
	run := func(id, status, place string) posturetest.Obj {
		return posturetest.Obj{"id": id, "status": status, "endTime": "2026-12-20T03:00:00Z", "location": place}
	}
	google.Routes["/v1/projects/lab-shop/instances"] = posturetest.Obj{"items": posturetest.List{posturetest.Obj{"name": "orders-db", "region": "europe-west3", "settings": posturetest.Obj{"backupConfiguration": posturetest.Obj{"enabled": true, "backupRetentionSettings": posturetest.Obj{"retainedBackups": 14}}}}}}
	google.Routes["/v1/projects/lab-shop/instances/orders-db/backupRuns"] = posturetest.Obj{"items": posturetest.List{run("1", "SUCCESSFUL", "eu"), run("2", "FAILED", "eu")}}
	b := newBench(t, labOptions())
	check(b, add(b, gcpAccount(google.URL), key), "orders-db", 2, 1, 14, true)

	azure := azureLab(t)
	id := "/subscriptions/" + labSubscription + "/resourceGroups/shop/providers/Microsoft.DBforPostgreSQL/flexibleServers/orders"
	azure.Routes["/subscriptions/"+labSubscription+"/providers/Microsoft.DBforPostgreSQL/flexibleServers"] = posturetest.Obj{"value": posturetest.List{posturetest.Obj{"id": id, "name": "orders", "properties": posturetest.Obj{"backup": posturetest.Obj{"backupRetentionDays": 7, "geoRedundantBackup": "Disabled"}}}}}
	azure.Routes[id+"/backups"] = posturetest.Obj{"value": posturetest.List{posturetest.Obj{"name": "backup_1", "properties": posturetest.Obj{"completedTime": "2026-12-20T03:00:00Z"}}}}
	b = newBench(t, labOptions())
	check(b, add(b, azureAccount(azure.URL), "app-secret"), "orders", 1, 0, 7, false)

	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		action, name := r.Form.Get("Action"), r.Form.Get("DBInstanceIdentifier")
		if r.Header.Get("Authorization") == "" {
			t.Error("a request was not signed")
		}
		body := ""
		switch {
		case action == "GetCallerIdentity":
			body = "<Account>123456789012</Account>"
		case action == "DescribeDBInstances" && name != "shop-db":
			w.WriteHeader(404)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>DBInstanceNotFound</Code><Message>not found</Message></Error></ErrorResponse>`)
			return
		case action == "DescribeDBInstances":
			body = `<DBInstances><DBInstance><DBInstanceIdentifier>shop-db</DBInstanceIdentifier><BackupRetentionPeriod>7</BackupRetentionPeriod><LatestRestorableTime>2026-12-20T04:00:00Z</LatestRestorableTime>
				<DBInstanceAutomatedBackupsReplications><DBInstanceAutomatedBackupsReplication><DBInstanceAutomatedBackupsArn>arn:aws:rds:eu-west-1:123456789012:auto-backup:ab-1</DBInstanceAutomatedBackupsArn></DBInstanceAutomatedBackupsReplication></DBInstanceAutomatedBackupsReplications></DBInstance></DBInstances>`
		case action == "DescribeDBSnapshots":
			body = `<DBSnapshots><DBSnapshot><DBSnapshotIdentifier>rds:shop-db-1</DBSnapshotIdentifier><SnapshotCreateTime>2026-12-20T03:00:00Z</SnapshotCreateTime><Status>available</Status><AllocatedStorage>20</AllocatedStorage></DBSnapshot>
				<DBSnapshot><DBSnapshotIdentifier>by-hand</DBSnapshotIdentifier><Status>creating</Status></DBSnapshot></DBSnapshots>`
		default:
			t.Errorf("asked for %s", action)
		}
		fmt.Fprintf(w, "<%sResponse><%sResult>%s</%sResult></%sResponse>", action, action, body, action, action)
	}))
	defer aws.Close()
	b = newBench(t, labOptions())
	a := Account{Provider: AWS, Name: "Shop", Owner: "cloud-team", Config: Config{BaseURL: aws.URL, Regions: []string{"eu-central-1"}}}
	check(b, add(b, a, "AKIATESTTEST|test-secret"), "shop-db", 3, 1, 7, true)
	for _, v := range []*posturetest.Vendor{google, azure} {
		for _, q := range v.Asked {
			if u, _ := url.QueryUnescape(q); !strings.HasPrefix(q, "GET ") && !strings.Contains(u, "token") {
				t.Errorf("not a read: %s", q)
			}
		}
	}
}
