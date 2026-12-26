// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CloudCopy is one backup that a cloud provider keeps.
type CloudCopy struct {
	Name string
	Size int64
	At   time.Time
	// Unfinished copies cannot be restored yet, or failed.
	Unfinished bool
}

// CloudCopies is what a cloud provider keeps of one database or disk.
type CloudCopies struct {
	Copies []CloudCopy
	// Automatic says that the provider makes them by itself, and KeepDays
	// for how long they stay.
	Automatic bool
	KeepDays  int
	// Elsewhere says that copies are also kept in another region.
	Elsewhere bool
}

// Backups asks a cloud account for the copies it keeps of a database or
// disk. It only reads.
func (e *Engine) Backups(ctx context.Context, account, resource string) (CloudCopies, error) {
	a, err := e.Store.Account(ctx, account)
	if err != nil {
		return CloudCopies{}, err
	}
	if resource = strings.TrimSpace(resource); resource == "" {
		return CloudCopies{}, errors.New("say which database or disk of the account is meant")
	}
	secret, err := e.secret(ctx, a)
	if err != nil {
		return CloudCopies{}, err
	}
	switch a.Provider {
	case AWS:
		return e.Options.awsBackups(ctx, a, secret, resource)
	case GCP:
		return e.Options.gcpBackups(ctx, a, secret, resource)
	case Azure:
		return e.Options.azureBackups(ctx, a, secret, resource)
	}
	return CloudCopies{}, errors.New("backups are read from AWS, Google Cloud and Azure accounts; this account is with another service")
}

func notInAccount(resource string) error {
	return fmt.Errorf("%s is not in this account, or the sign-in may not see it", resource)
}

func (o Options) awsBackups(ctx context.Context, a Account, secret, resource string) (CloudCopies, error) {
	var out CloudCopies
	x, err := newAWS(a, secret, o)
	if err != nil {
		return out, err
	}
	c := &awsCollector{awsClient: x}
	regions := a.Config.Regions
	if len(regions) == 0 {
		s := newSnapshot(a, o.now()())
		c.s = s
		c.findRegions(ctx)
		regions = c.regions
	}
	var last error
	for _, region := range regions {
		if strings.HasPrefix(resource, "vol-") {
			ok, err := c.volumeCopies(ctx, region, resource, &out)
			if ok || ctx.Err() != nil {
				return out, err
			}
			last = err
			continue
		}
		n, err := x.query(ctx, "rds", region, rdsV, "DescribeDBInstances", "DBInstanceIdentifier", resource)
		if err != nil {
			if !strings.Contains(err.Error(), "DBInstanceNotFound") {
				last = err
			}
			continue
		}
		list := n.all("DescribeDBInstancesResult/DBInstances/DBInstance")
		if len(list) == 0 {
			continue
		}
		d := list[0]
		out.KeepDays, _ = strconv.Atoi(d.s("BackupRetentionPeriod"))
		out.Automatic = out.KeepDays > 0
		out.Elsewhere = len(d.all("DBInstanceAutomatedBackupsReplications/DBInstanceAutomatedBackupsReplication")) > 0
		if t := parseTime(d.s("LatestRestorableTime")); !t.IsZero() {
			out.Copies = append(out.Copies, CloudCopy{Name: "any moment up to this one", At: t})
		}
		return out, c.rds(ctx, region, "DescribeDBSnapshots", []string{"DBInstanceIdentifier", resource}, func(n *xn) {
			for _, s := range n.all("DescribeDBSnapshotsResult/DBSnapshots/DBSnapshot") {
				gb, _ := strconv.ParseInt(s.s("AllocatedStorage"), 10, 64)
				out.Copies = append(out.Copies, CloudCopy{Name: s.s("DBSnapshotIdentifier"), At: parseTime(s.s("SnapshotCreateTime")), Size: gb << 30, Unfinished: s.s("Status") != "available"})
				out.Elsewhere = out.Elsewhere || s.s("SourceRegion") != "" && s.s("SourceRegion") != region
			}
		})
	}
	if last == nil {
		last = notInAccount(resource)
	}
	return out, last
}

func (c *awsCollector) volumeCopies(ctx context.Context, region, id string, out *CloudCopies) (bool, error) {
	err := c.ec2(ctx, region, "DescribeSnapshots", []string{"Owner.1", "self", "Filter.1.Name", "volume-id", "Filter.1.Value.1", id}, func(n *xn) {
		for _, s := range n.all("snapshotSet/item") {
			gb, _ := strconv.ParseInt(s.s("volumeSize"), 10, 64)
			out.Copies = append(out.Copies, CloudCopy{Name: s.s("snapshotId"), At: parseTime(s.s("startTime")), Size: gb << 30, Unfinished: s.s("status") != "completed"})
		}
	})
	if err != nil || len(out.Copies) > 0 {
		return len(out.Copies) > 0, err
	}
	// The disk may be there without a copy.
	err = c.ec2(ctx, region, "DescribeVolumes", []string{"Filter.1.Name", "volume-id", "Filter.1.Value.1", id}, func(n *xn) {
		if len(n.all("volumeSet/item")) > 0 {
			out.Copies = []CloudCopy{}
		}
	})
	return out.Copies != nil, err
}

func (o Options) gcpBackups(ctx context.Context, a Account, secret, resource string) (CloudCopies, error) {
	var out CloudCopies
	c, base, err := o.gcpClient(a, secret)
	if err != nil {
		return out, err
	}
	at := orElse(base, "https://sqladmin.googleapis.com") + "/v1/projects/" + url.PathEscape(a.Ref) + "/instances"
	var db jv
	if err := googlePages(ctx, c, at, func(v jv) {
		for _, d := range v.list("items") {
			if d.s("name") == resource {
				db = d
			}
		}
	}); err != nil {
		return out, err
	}
	if db.isNil() {
		return out, notInAccount(resource)
	}
	b := db.at("settings/backupConfiguration")
	out.Automatic = b.b("enabled")
	if out.Automatic {
		if out.KeepDays = b.n("backupRetentionSettings/retainedBackups"); out.KeepDays == 0 {
			out.KeepDays = 7 // what Google keeps when nothing is set
		}
	}
	region := db.s("region")
	err = googlePages(ctx, c, at+"/"+url.PathEscape(resource)+"/backupRuns", func(v jv) {
		for _, r := range v.list("items") {
			t := r.t("endTime")
			if t.IsZero() {
				t = r.t("startTime")
			}
			size, _ := strconv.ParseInt(r.s("maxChargeableBytes"), 10, 64)
			out.Copies = append(out.Copies, CloudCopy{Name: "backup " + r.s("id"), At: t, Size: size, Unfinished: r.s("status") != "SUCCESSFUL"})
			// Without a place, Google keeps them in the multi-region nearby.
			if l := orElse(r.s("location"), b.s("location")); r.s("status") == "SUCCESSFUL" && l != "" && !strings.EqualFold(l, region) {
				out.Elsewhere = true
			}
		}
	})
	return out, err
}

func (o Options) azureBackups(ctx context.Context, a Account, secret, resource string) (CloudCopies, error) {
	var out CloudCopies
	c, base, err := o.microsoftClient(a, secret, "https://management.azure.com", azureAllow)
	if err != nil {
		return out, err
	}
	base = orElse(base, "https://management.azure.com")
	var last error
	for _, k := range azureDatabases {
		if k.engine == "sqlserver" {
			continue // its copies are kept per database, not per server
		}
		var db jv
		if err := microsoftPages(ctx, c, base+"/subscriptions/"+url.PathEscape(a.Ref)+k.path+"?api-version="+k.version, "nextLink", func(v jv) {
			if strings.EqualFold(v.s("name"), resource) || strings.EqualFold(v.s("id"), resource) {
				db = v
			}
		}); err != nil {
			last = err
			continue
		}
		if db.isNil() {
			continue
		}
		b := db.at("properties/backup")
		out.KeepDays = b.n("backupRetentionDays")
		out.Automatic = out.KeepDays > 0
		out.Elsewhere = strings.EqualFold(b.s("geoRedundantBackup"), "Enabled")
		return out, microsoftPages(ctx, c, base+db.s("id")+"/backups?api-version="+k.version, "nextLink", func(v jv) {
			t := v.t("properties/completedTime")
			out.Copies = append(out.Copies, CloudCopy{Name: v.s("name"), At: t, Unfinished: t.IsZero()})
		})
	}
	if last == nil {
		last = notInAccount(resource)
	}
	return out, last
}
