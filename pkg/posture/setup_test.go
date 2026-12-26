// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The policy that customers copy must allow exactly what the reader asks for:
// nothing missing, nothing more.
func TestREQ_CON008_AWSPolicyMatchesTheReads(t *testing.T) {
	service := map[string]string{"CloudTrail_20131101": "cloudtrail", "TrentService": "kms", "secretsmanager": "secretsmanager"}
	want := map[string]bool{}
	for a := range awsReads {
		switch {
		case a == "GetCallerIdentity" || a == "AssumeRole":
			continue // needs no right in the account
		case strings.HasPrefix(a, "DescribeDB"):
			want["rds:"+a] = true
		case strings.HasPrefix(a, "DescribeLoad") || strings.HasPrefix(a, "DescribeTarget"):
			want["elasticloadbalancing:"+a] = true
		case strings.HasPrefix(a, "Describe") || strings.HasPrefix(a, "GetEbs"):
			want["ec2:"+a] = true
		default:
			want["iam:"+a] = true
		}
	}
	for a := range awsTargets {
		p, n, _ := strings.Cut(a, ".")
		want[service[p]+":"+n] = true
	}
	s3 := map[string]string{"location": "GetBucketLocation", "tagging": "GetBucketTagging", "acl": "GetBucketAcl", "policy": "GetBucketPolicy", "policyStatus": "GetBucketPolicyStatus", "publicAccessBlock": "GetBucketPublicAccessBlock",
		"encryption": "GetEncryptionConfiguration", "logging": "GetBucketLogging", "versioning": "GetBucketVersioning"}
	for _, q := range s3Reads {
		if s3[q] == "" {
			t.Errorf("no right is known for the bucket setting %s", q)
		}
		want["s3:"+s3[q]] = true
	}
	for _, a := range []string{"s3:ListAllMyBuckets", "s3:GetAccountPublicAccessBlock", "eks:ListClusters", "eks:DescribeCluster", "lambda:ListFunctions", "lambda:ListFunctionUrlConfigs", "lambda:GetFunctionUrlConfig"} {
		want[a] = true
	}
	if len(awsPaths) != 4 {
		t.Error("a path was added to the reads: add its right to the policy and to this test")
	}
	for a := range want {
		if !slices.Contains(awsPermissions, a) {
			t.Errorf("the policy misses %s", a)
		}
	}
	for _, a := range awsPermissions {
		if !want[a] {
			t.Errorf("the policy allows %s, which is never asked for", a)
		}
	}
	if !slices.IsSorted(awsPermissions) {
		t.Error("the list is not in order")
	}
}

func TestREQ_CON008_SetupGivesOnlyReadRights(t *testing.T) {
	write := regexp.MustCompile(`(?i)(^|[:./])(put|create|update|delete|attach|detach|write|set|add|remove|invoke|run|start|stop|modify|pass)[A-Za-z]*$`)
	for _, p := range Providers {
		for _, samples := range []bool{false, true} {
			s := SetupFor(SetupInput{Provider: p, Samples: samples, Token: "abc123", ExternalID: "ext-1"})
			if len(s.Steps) == 0 || len(s.Permissions) == 0 || len(s.Reads) == 0 || s.Summary == "" {
				t.Errorf("%s has no complete setup", p)
			}
			for _, r := range s.Permissions {
				if strings.Contains(r, "*") {
					t.Errorf("%s: %s gives more than one right", p, r)
				}
				if write.MatchString(strings.TrimSuffix(r, " (read)")) {
					t.Errorf("%s: %s is not a read", p, r)
				}
			}
			if s.Permissions == nil || s.Limits == nil || s.Fields == nil {
				t.Errorf("%s: an empty list must not be null", p)
			}
			for _, st := range s.Steps {
				if st.Copy == nil {
					t.Errorf("%s: an empty list must not be null", p)
				}
			}
		}
	}
	for _, samples := range []bool{false, true} {
		var doc struct {
			Statement []struct{ Action []string }
		}
		if err := json.Unmarshal([]byte(awsPolicy(samples)), &doc); err != nil {
			t.Fatal(err)
		}
		reads := false
		for _, st := range doc.Statement {
			reads = reads || slices.Contains(st.Action, "s3:GetObject")
		}
		if reads != samples {
			t.Errorf("samples %v, but reading stored files is %v", samples, reads)
		}
	}
	if n := len(awsPolicy(true)); n > 10240 {
		t.Errorf("AWS takes 10240 characters, the policy has %d", n)
	}
}
