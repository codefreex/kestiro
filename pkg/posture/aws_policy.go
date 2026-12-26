// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// statement is one rule of an AWS policy.
type statement struct {
	allow      bool
	actions    []string
	notActions bool // actions lists what is left out
	resources  []string
	notRes     bool
	principals []string // "*", ARNs, account numbers; "service:x"; "federated:x"
	cond       jv
	via        string // the policy it is from
}

// parsePolicy reads a policy document, which AWS may return URL-encoded.
func parsePolicy(doc, via string) []statement {
	doc = strings.TrimSpace(doc)
	if doc == "" {
		return nil
	}
	if !strings.HasPrefix(doc, "{") {
		if d, err := url.QueryUnescape(strings.ReplaceAll(doc, "+", "%2B")); err == nil {
			doc = d
		}
	}
	v, err := parseJSON([]byte(doc))
	if err != nil {
		return nil
	}
	sts := v.list("Statement")
	if v.at("Statement").isObj() {
		sts = []jv{v.at("Statement")}
	}
	var out []statement
	for _, s := range sts {
		st := statement{allow: strings.EqualFold(s.s("Effect"), "Allow"), actions: s.strs("Action"), resources: s.strs("Resource"), cond: s.at("Condition"), via: via}
		if len(st.actions) == 0 {
			if na := s.strs("NotAction"); len(na) > 0 {
				st.actions, st.notActions = na, true
			}
		}
		if len(st.resources) == 0 {
			if nr := s.strs("NotResource"); len(nr) > 0 {
				st.resources, st.notRes = nr, true
			}
		}
		if p := s.at("Principal"); p.isObj() {
			st.principals = append(st.principals, p.strs("AWS")...)
			for _, x := range p.strs("Service") {
				st.principals = append(st.principals, "service:"+x)
			}
			for _, x := range p.strs("Federated") {
				st.principals = append(st.principals, "federated:"+x)
			}
		} else {
			st.principals = s.strs("Principal")
		}
		out = append(out, st)
	}
	return out
}

// wild matches a pattern with * and ? without regard to case.
func wild(pattern, s string) bool {
	pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	p, i, star, mark := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]) && pattern[p] != '*':
			p++
			i++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func anyWild(patterns []string, s string) bool {
	for _, p := range patterns {
		if wild(p, s) {
			return true
		}
	}
	return false
}

func (s *statement) covers(action, resource string) bool {
	if anyWild(s.actions, action) == s.notActions {
		return false
	}
	if len(s.resources) == 0 {
		return true // trust policies name no resource
	}
	return anyWild(s.resources, resource) != s.notRes
}

// allows decides like AWS does: an explicit refusal wins, then any allow.
// A refusal with a condition does not always apply, so it is not counted.
func allows(sts []statement, action, resource string) (via string, ok bool) {
	for i := range sts {
		s := &sts[i]
		if !s.covers(action, resource) {
			continue
		}
		if !s.allow {
			if s.cond.isNil() {
				return "", false
			}
			continue
		}
		if !ok {
			via, ok = s.via, true
		}
	}
	return via, ok
}

// rights is what one user or role may do.
type rights struct {
	sts      []statement
	boundary []statement // nil when there is none
}

func (r rights) can(action, resource string) (string, bool) {
	via, ok := allows(r.sts, action, resource)
	if ok && r.boundary != nil {
		if _, in := allows(r.boundary, action, resource); !in {
			return "", false
		}
	}
	return via, ok
}

// admin reports whether the identity may do everything.
func (r rights) admin(account, partition string) (via []string, ok bool) {
	probes := [][2]string{{"iam:CreateUser", "user/kestiro-probe"}, {"s3:DeleteBucket", ""}, {"ec2:TerminateInstances", ""}, {"kms:ScheduleKeyDeletion", ""}}
	seen := map[string]bool{}
	for _, p := range probes {
		res := "arn:" + partition + ":" + strings.SplitN(p[0], ":", 2)[0] + "::" + account + ":" + orElse(p[1], "kestiro-probe")
		v, can := r.can(p[0], res)
		if !can {
			return nil, false
		}
		if !seen[v] {
			seen[v] = true
			via = append(via, v)
		}
	}
	return via, true
}

// escalations are the ways an identity that is not an administrator can make
// itself one. All actions of a way are needed.
var escalations = []struct {
	name    string
	actions []string
	on      string // kind of IAM resource
}{
	{"write a new version of a policy (iam:CreatePolicyVersion)", []string{"iam:CreatePolicyVersion"}, "policy"},
	{"attach any policy to a user (iam:AttachUserPolicy)", []string{"iam:AttachUserPolicy"}, "user"},
	{"attach any policy to a role (iam:AttachRolePolicy)", []string{"iam:AttachRolePolicy"}, "role"},
	{"attach any policy to a group (iam:AttachGroupPolicy)", []string{"iam:AttachGroupPolicy"}, "group"},
	{"write a policy for a user (iam:PutUserPolicy)", []string{"iam:PutUserPolicy"}, "user"},
	{"write a policy for a role (iam:PutRolePolicy)", []string{"iam:PutRolePolicy"}, "role"},
	{"write a policy for a group (iam:PutGroupPolicy)", []string{"iam:PutGroupPolicy"}, "group"},
	{"add itself to any group (iam:AddUserToGroup)", []string{"iam:AddUserToGroup"}, "group"},
	{"change who may use a role (iam:UpdateAssumeRolePolicy)", []string{"iam:UpdateAssumeRolePolicy"}, "role"},
	{"make access keys for other users (iam:CreateAccessKey)", []string{"iam:CreateAccessKey"}, "user"},
	{"set a console password for other users (iam:CreateLoginProfile)", []string{"iam:CreateLoginProfile"}, "user"},
	{"change the console password of other users (iam:UpdateLoginProfile)", []string{"iam:UpdateLoginProfile"}, "user"},
	{"start a function with any role (iam:PassRole and lambda:CreateFunction)", []string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}, "role"},
	{"start a server with any role (iam:PassRole and ec2:RunInstances)", []string{"iam:PassRole", "ec2:RunInstances"}, "role"},
	{"start a stack with any role (iam:PassRole and cloudformation:CreateStack)", []string{"iam:PassRole", "cloudformation:CreateStack"}, "role"},
}

func (r rights) escalate(account, partition string) []string {
	var out []string
	for _, e := range escalations {
		all := true
		for _, a := range e.actions {
			svc := strings.SplitN(a, ":", 2)[0]
			res := "arn:" + partition + ":" + svc + "::" + account + ":kestiro-probe"
			if svc == "iam" {
				res = "arn:" + partition + ":iam::" + account + ":" + e.on + "/kestiro-probe"
			}
			if _, ok := r.can(a, res); !ok {
				all = false
				break
			}
		}
		if all {
			out = append(out, e.name)
		}
	}
	return out
}

// limits reports whether a condition keeps strangers out: it names an
// account, an organization, an address, a network or a secret.
func limits(cond jv) bool {
	ops, ok := cond.v.(map[string]any)
	if !ok {
		return false
	}
	for op, v := range ops {
		if strings.Contains(strings.ToLower(op), "not") || strings.HasSuffix(strings.ToLower(op), "ifexists") {
			continue
		}
		keys, _ := v.(map[string]any)
		for k, val := range keys {
			switch strings.ToLower(k) {
			case "aws:sourceip":
				open := false
				for _, a := range (jv{val}).strs("") {
					if a == "0.0.0.0/0" || a == "::/0" {
						open = true
					}
				}
				if !open {
					return true
				}
			case "aws:principalorgid", "aws:principalaccount", "aws:sourceaccount", "aws:sourcearn", "aws:sourcevpc", "aws:sourcevpce",
				"aws:principalarn", "aws:userid", "aws:principalorgpaths", "sts:externalid", "s3:dataaccesspointaccount", "aws:sourceorgid":
				for _, a := range (jv{val}).strs("") {
					if strings.Trim(a, "*") != "" {
						return true
					}
				}
			}
		}
	}
	return false
}

// publicVia reports whether a resource policy lets anyone in, and how far.
func publicVia(sts []statement) (level string) {
	for i := range sts {
		s := &sts[i]
		if !s.allow || !hasAnyone(s.principals) || limits(s.cond) {
			continue
		}
		l := LevelRead
		for _, a := range s.actions {
			a = strings.ToLower(a)
			if a == "*" || a == "s3:*" || strings.Contains(a, ":put") || strings.Contains(a, ":delete") || s.notActions {
				l = LevelWrite
			}
		}
		if level == "" || l == LevelWrite {
			level = l
		}
	}
	return level
}

func hasAnyone(p []string) bool {
	for _, x := range p {
		if x == "*" {
			return true
		}
	}
	return false
}

// accountOf is the account number in an ARN or a plain account number.
func accountOf(p string) string {
	if len(p) == 12 && strings.Trim(p, "0123456789") == "" {
		return p
	}
	if f := strings.SplitN(p, ":", 6); len(f) == 6 && f[0] == "arn" {
		return f[4]
	}
	return ""
}

// awsSuppliers are the account numbers that vendors publish in their own setup
// instructions. A person can name any other account.
var awsSuppliers = map[string]string{
	"464622532012": "Datadog",
	"754728514883": "New Relic",
	"926226587429": "Sumo Logic",
	"414351767826": "Databricks",
	"454464851268": "CloudHealth",
	"834469178297": "Fivetran",
	"509560245411": "Dynatrace",
}

// knownPolicies stand in for AWS's own policies when the account listing does
// not include their text.
var knownPolicies = map[string]string{
	"AdministratorAccess":         `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
	"PowerUserAccess":             `{"Statement":[{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"}]}`,
	"IAMFullAccess":               `{"Statement":[{"Effect":"Allow","Action":["iam:*"],"Resource":"*"}]}`,
	"AmazonS3FullAccess":          `{"Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":"*"}]}`,
	"AmazonS3ReadOnlyAccess":      `{"Statement":[{"Effect":"Allow","Action":["s3:Get*","s3:List*"],"Resource":"*"}]}`,
	"ReadOnlyAccess":              `{"Statement":[{"Effect":"Allow","Action":["s3:Get*","s3:List*","dynamodb:GetItem","dynamodb:Scan"],"Resource":"*"}]}`,
	"SecretsManagerReadWrite":     `{"Statement":[{"Effect":"Allow","Action":["secretsmanager:*"],"Resource":"*"}]}`,
	"AmazonEC2FullAccess":         `{"Statement":[{"Effect":"Allow","Action":["ec2:*"],"Resource":"*"}]}`,
	"AmazonRDSFullAccess":         `{"Statement":[{"Effect":"Allow","Action":["rds:*"],"Resource":"*"}]}`,
	"AWSLambda_FullAccess":        `{"Statement":[{"Effect":"Allow","Action":["lambda:*"],"Resource":"*"}]}`,
	"SecurityAudit":               `{"Statement":[]}`,
	"ViewOnlyAccess":              `{"Statement":[]}`,
	"IAMUserChangePassword":       `{"Statement":[]}`,
	"AWSSupportAccess":            `{"Statement":[]}`,
	"CloudWatchAgentServerPolicy": `{"Statement":[]}`,
}

func uniqSorted(l []string) []string {
	m := map[string]bool{}
	var out []string
	for _, v := range l {
		if v != "" && !m[v] {
			m[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func joinAnd(l []string, limit int) string {
	if len(l) == 0 {
		return ""
	}
	more := 0
	if limit > 0 && len(l) > limit {
		more = len(l) - limit
		l = l[:limit]
	}
	if more > 0 {
		return strings.Join(l, ", ") + fmt.Sprintf(" and %d more", more)
	}
	if len(l) == 1 {
		return l[0]
	}
	return strings.Join(l[:len(l)-1], ", ") + " and " + l[len(l)-1]
}
