// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	iamV = "2010-05-08"
	ec2V = "2016-11-15"
	rdsV = "2014-10-31"
	stsV = "2011-06-15"
	elbV = "2015-12-01"
	elb1 = "2012-06-01" // classic load balancers
)

// Limits keep one check short in very large accounts. What is left out is
// said in the gaps.
const (
	maxBuckets   = 2000
	maxFunctions = 300
	maxPages     = 200
)

type awsCollector struct {
	*awsClient
	s       *Snapshot
	regions []string
	// policies of every user and role, for who can reach what
	rights map[string]rights
	trust  map[string][]statement
	// bucket policies
	bucketPolicy map[string][]statement
	profiles     map[string]string // instance profile ARN to role id
	groups       map[string][]sgRule
	users        map[string]string // IAM user ARN to id
}

type sgRule struct {
	from, to   int
	proto      string
	cidrs      []string
	fromGroups []string
}

func (o Options) collectAWS(ctx context.Context, a Account, secret string) (*Snapshot, error) {
	x, err := newAWS(a, secret, o)
	if err != nil {
		return nil, err
	}
	ref, err := x.whoami(ctx)
	if err != nil {
		return nil, err
	}
	if a.Ref != "" && a.Ref != ref {
		return nil, fmt.Errorf("this sign-in belongs to AWS account %s, not %s", ref, a.Ref)
	}
	a.Ref, x.acc.Ref = ref, ref
	s := newSnapshot(a, o.now()())
	c := &awsCollector{awsClient: x, s: s, rights: map[string]rights{}, trust: map[string][]statement{}, bucketPolicy: map[string][]statement{},
		profiles: map[string]string{}, groups: map[string][]sgRule{}, users: map[string]string{}}
	s.Resources = append(s.Resources, Resource{ID: s.AccountNode(), Kind: ResAccount, Name: "AWS account " + orElse(a.Name, ref)})
	c.iam(ctx)
	c.findRegions(ctx)
	c.buckets(ctx)
	for _, r := range c.regions {
		if err := ctx.Err(); err != nil {
			return nil, context.Cause(ctx)
		}
		c.region(ctx, r)
	}
	c.trails(ctx)
	c.reach()
	c.events(ctx, o)
	s.Calls = x.Calls()
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	return s, nil
}

// whoami returns the account number of the sign-in.
func (x *awsClient) whoami(ctx context.Context) (string, error) {
	n, err := x.query(ctx, "sts", x.home, stsV, "GetCallerIdentity")
	if err != nil {
		return "", err
	}
	acct := n.s("GetCallerIdentityResult/Account")
	if len(acct) != 12 {
		return "", errors.New("AWS did not say which account this is")
	}
	return acct, nil
}

func (c *awsCollector) account() *Resource { return c.s.resource(c.s.AccountNode()) }

func (c *awsCollector) iam(ctx context.Context) {
	s := c.s
	acct := c.account()
	if n, err := c.query(ctx, "iam", c.home, iamV, "GetAccountSummary"); s.done("root", "The settings of the account's main user", err) {
		m := map[string]string{}
		for _, e := range n.all("GetAccountSummaryResult/SummaryMap/entry") {
			m[e.s("key")] = e.s("value")
		}
		if v, ok := m["AccountMFAEnabled"]; ok {
			acct.flag("root_mfa", v == "1")
		}
		if v, ok := m["AccountAccessKeysPresent"]; ok {
			acct.flag("root_keys", v != "0")
		}
	}
	n, err := c.query(ctx, "iam", c.home, iamV, "GetAccountPasswordPolicy")
	if codeOf(err) == "NoSuchEntity" || codeOf(err) == "NoSuchEntityException" {
		acct.flag("password_policy", false)
		s.done("password", "", nil)
	} else if s.done("password", "The password rules", err) {
		p := n.at("GetAccountPasswordPolicyResult/PasswordPolicy")
		length, _ := strconv.Atoi(p.s("MinimumPasswordLength"))
		acct.flag("password_policy", length >= 12)
		acct.attr("password_length", p.s("MinimumPasswordLength"))
	}

	// Who has an app code as a second step. A second step that is not in
	// this list is a security key.
	virtual, vErr := map[string]bool{}, error(nil)
	vErr = c.pages(ctx, "ListVirtualMFADevices", []string{"AssignmentStatus", "Assigned"}, func(n *xn) {
		for _, d := range n.all("ListVirtualMFADevicesResult/VirtualMFADevices/member") {
			virtual[d.s("User/Arn")] = true
		}
	})

	report, err := c.credentialReport(ctx)
	s.done("users", "The list of users and their keys", err)
	c.authorization(ctx)

	for _, row := range report {
		arn := row["arn"]
		if row["user"] == "<root_account>" {
			s.Identities = append(s.Identities, Identity{ID: arn, Kind: IDHuman, Name: "Main user of the account (root)", Active: true, Admin: true, Root: true, Standing: true,
				AdminVia: []string{"it owns the account"}, Password: true, MFA: mfaOf(row["mfa_active"] == "true", virtual[arn], vErr), ActivityKnown: true,
				LastActive: parseTime(row["password_last_used"]), Keys: reportKeys(row)})
			continue
		}
		id := s.identity(arn)
		if id == nil {
			s.Identities = append(s.Identities, Identity{ID: arn, Name: row["user"], Active: true})
			id = &s.Identities[len(s.Identities)-1]
		}
		id.Created = parseTime(row["user_creation_time"])
		id.Password = row["password_enabled"] == "true"
		id.Keys = reportKeys(row)
		id.Kind = IDService
		if id.Password {
			id.Kind = IDHuman
			id.MFA = mfaOf(row["mfa_active"] == "true", virtual[arn], vErr)
		}
		id.ActivityKnown = true
		id.LastActive = parseTime(row["password_last_used"])
		for _, k := range id.Keys {
			if k.LastUsed.After(id.LastActive) {
				id.LastActive = k.LastUsed
			}
		}
		if len(id.Keys) > 0 {
			c.keyIDs(ctx, id)
		}
	}
}

func mfaOf(on, app bool, err error) string {
	switch {
	case !on:
		return MFANone
	case app || err != nil:
		return MFAWeak
	}
	return MFAStrong
}

func reportKeys(row map[string]string) []Key {
	var out []Key
	for _, n := range []string{"1", "2"} {
		p := "access_key_" + n + "_"
		made := parseTime(row[p+"last_rotated"])
		if made.IsZero() {
			continue
		}
		used := parseTime(row[p+"last_used_date"])
		out = append(out, Key{ID: "access key " + n, Kind: "access key", Created: made, LastUsed: used, NeverUsed: used.IsZero(), Active: row[p+"active"] == "true"})
	}
	return out
}

// keyIDs replaces "access key 1" with the id people see in the console.
func (c *awsCollector) keyIDs(ctx context.Context, id *Identity) {
	n, err := c.query(ctx, "iam", c.home, iamV, "ListAccessKeys", "UserName", id.Name)
	if err != nil {
		return
	}
	for _, k := range n.all("ListAccessKeysResult/AccessKeyMetadata/member") {
		made := parseTime(k.s("CreateDate"))
		for i := range id.Keys {
			if strings.HasPrefix(id.Keys[i].ID, "access key ") && id.Keys[i].Created.Sub(made).Abs() < 2*time.Second {
				id.Keys[i].ID = k.s("AccessKeyId")
				break
			}
		}
	}
}

func (c *awsCollector) credentialReport(ctx context.Context) ([]map[string]string, error) {
	for try := 0; try < 20; try++ {
		n, err := c.query(ctx, "iam", c.home, iamV, "GenerateCredentialReport")
		if err != nil {
			return nil, err
		}
		if n.s("GenerateCredentialReportResult/State") == "COMPLETE" {
			break
		}
		if err := sleep(ctx, 2*time.Second); err != nil {
			return nil, err
		}
	}
	n, err := c.query(ctx, "iam", c.home, iamV, "GetCredentialReport")
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(n.s("GetCredentialReportResult/Content")), ""))
	if err != nil {
		return nil, errors.New("the list of keys could not be read")
	}
	rd := csv.NewReader(strings.NewReader(string(b)))
	rd.FieldsPerRecord = -1
	rows, err := rd.ReadAll()
	if err != nil || len(rows) == 0 {
		return nil, errors.New("the list of keys could not be read")
	}
	var out []map[string]string
	for _, r := range rows[1:] {
		m := map[string]string{}
		for i, h := range rows[0] {
			if i < len(r) {
				m[h] = r[i]
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// pages walks the answers of an IAM list.
func (c *awsCollector) pages(ctx context.Context, action string, kv []string, f func(*xn)) error {
	marker := ""
	for i := 0; i < maxPages; i++ {
		args := kv
		if marker != "" {
			args = append(append([]string(nil), kv...), "Marker", marker)
		}
		n, err := c.query(ctx, "iam", c.home, iamV, action, args...)
		if err != nil {
			return err
		}
		f(n)
		res := n.at(action + "Result")
		if res == nil || !res.b("IsTruncated") || res.s("Marker") == "" {
			return nil
		}
		marker = res.s("Marker")
	}
	return errors.New("the list is longer than Kestiro reads")
}

func (c *awsCollector) authorization(ctx context.Context) {
	s := c.s
	docs := map[string][]statement{}
	type held struct {
		sts      []statement
		attached []*xn
	}
	groups := map[string]held{}
	type who struct {
		id       Identity
		own      []statement
		attached []*xn
		groups   []string
		boundary string
		role     bool
	}
	var people []who
	inline := func(n *xn, path string) (out []statement) {
		for _, p := range n.all(path) {
			out = append(out, parsePolicy(p.s("PolicyDocument"), p.s("PolicyName"))...)
		}
		return out
	}
	err := c.pages(ctx, "GetAccountAuthorizationDetails", nil, func(n *xn) {
		r := n.at("GetAccountAuthorizationDetailsResult")
		if r == nil {
			return
		}
		for _, p := range r.all("Policies/member") {
			for _, v := range p.all("PolicyVersionList/member") {
				if v.b("IsDefaultVersion") || v.s("VersionId") == p.s("DefaultVersionId") {
					arn := p.s("Arn")
					docs[arn] = parsePolicy(v.s("Document"), orElse(p.s("PolicyName"), last(arn)))
				}
			}
		}
		for _, g := range r.all("GroupDetailList/member") {
			groups[g.s("GroupName")] = held{sts: inline(g, "GroupPolicyList/member"), attached: g.all("AttachedManagedPolicies/member")}
		}
		for _, u := range r.all("UserDetailList/member") {
			id := Identity{ID: u.s("Arn"), Kind: IDService, Name: u.s("UserName"), Active: true, Created: parseTime(u.s("CreateDate")), Owner: ownerOf(xmlTags(u.all("Tags/member"), "Key", "Value"))}
			people = append(people, who{id: id, own: inline(u, "UserPolicyList/member"), attached: u.all("AttachedManagedPolicies/member"), groups: u.texts("GroupList/member"), boundary: u.s("PermissionsBoundary/PermissionsBoundaryArn")})
		}
		for _, u := range r.all("RoleDetailList/member") {
			id := Identity{ID: u.s("Arn"), Kind: IDRole, Name: u.s("RoleName"), Active: true, Created: parseTime(u.s("CreateDate")), ActivityKnown: true, LastActive: parseTime(u.s("RoleLastUsed/LastUsedDate")), Owner: ownerOf(xmlTags(u.all("Tags/member"), "Key", "Value"))}
			if strings.HasPrefix(u.s("Path"), "/aws-service-role/") {
				id.setAttr("service_role", "yes")
			}
			c.trust[id.ID] = parsePolicy(u.s("AssumeRolePolicyDocument"), "trust")
			for _, p := range u.all("InstanceProfileList/member") {
				c.profiles[p.s("Arn")] = id.ID
			}
			people = append(people, who{id: id, own: inline(u, "RolePolicyList/member"), attached: u.all("AttachedManagedPolicies/member"), boundary: u.s("PermissionsBoundary/PermissionsBoundaryArn"), role: true})
		}
	})
	if !s.done("rights", "The rights of users and roles", err) {
		return
	}
	missing := map[string]bool{}
	doc := func(arn, name string) []statement {
		if d, ok := docs[arn]; ok {
			return d
		}
		name = orElse(name, arn[strings.LastIndex(arn, "/")+1:])
		if d, ok := knownPolicies[name]; ok && accountOf(arn) == "aws" {
			return parsePolicy(d, name)
		}
		missing[name] = true
		return nil
	}
	for _, p := range people {
		r := rights{sts: p.own}
		for _, a := range p.attached {
			r.sts = append(r.sts, doc(a.s("PolicyArn"), a.s("PolicyName"))...)
		}
		for _, g := range p.groups {
			h := groups[g]
			for _, st := range h.sts {
				st.via = "group " + g
				r.sts = append(r.sts, st)
			}
			for _, a := range h.attached {
				for _, st := range doc(a.s("PolicyArn"), a.s("PolicyName")) {
					st.via += " (group " + g + ")"
					r.sts = append(r.sts, st)
				}
			}
		}
		if p.boundary != "" {
			r.boundary = doc(p.boundary, "")
			if r.boundary == nil {
				r.boundary = []statement{}
			}
		}
		if via, ok := r.admin(c.acc.Ref, c.partition); ok {
			p.id.Admin, p.id.Standing, p.id.AdminVia = true, true, via
		} else {
			p.id.Escalate = r.escalate(c.acc.Ref, c.partition)
		}
		c.rights[p.id.ID] = r
		c.users[p.id.ID] = p.id.ID
		s.Identities = append(s.Identities, p.id)
	}
	if len(missing) > 0 {
		var l []string
		for k := range missing {
			l = append(l, k)
		}
		sort.Strings(l)
		s.gap("What some policies allow", fmt.Errorf("AWS did not return the text of %s", joinAnd(l, 5)))
	}
}

func xmlTags(l []*xn, k, v string) map[string]string {
	if len(l) == 0 {
		return nil
	}
	m := map[string]string{}
	for _, t := range l {
		m[t.s(k)] = t.s(v)
	}
	return m
}

func (c *awsCollector) findRegions(ctx context.Context) {
	if len(c.acc.Config.Regions) > 0 {
		c.regions = c.acc.Config.Regions
		return
	}
	n, err := c.query(ctx, "ec2", c.home, ec2V, "DescribeRegions")
	if !c.s.done("regions", "Which regions the account uses", err) {
		c.regions = []string{c.home}
		return
	}
	for _, r := range n.all("regionInfo/item") {
		c.regions = append(c.regions, r.s("regionName"))
	}
	sort.Strings(c.regions)
}

const (
	allUsers  = "http://acs.amazonaws.com/groups/global/AllUsers"
	authUsers = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
)

type blockPublic struct{ acls, ignore, policy, restrict bool }

func (b blockPublic) all() bool { return b.acls && b.ignore && b.policy && b.restrict }

func readBlock(b []byte) blockPublic {
	n, err := parseXML(b)
	if err != nil {
		return blockPublic{}
	}
	return blockPublic{n.b("BlockPublicAcls"), n.b("IgnorePublicAcls"), n.b("BlockPublicPolicy"), n.b("RestrictPublicBuckets")}
}

func (c *awsCollector) buckets(ctx context.Context) {
	s := c.s
	var acctBlock blockPublic
	if c.base == "" {
		b, _, err := c.Do(with(ctx, "s3control", c.home), "GET", c.host("s3control", c.home)+"/v20180820/configuration/publicAccessBlock", map[string]string{"X-Amz-Account-Id": c.acc.Ref}, nil)
		switch {
		case err == nil:
			acctBlock = readBlock(b)
		case !notFound(err):
			s.gap("Whether public storage is blocked for the whole account", err)
		}
	}
	c.account().flag("public_storage_blocked", acctBlock.all())
	b, err := c.s3(ctx, c.home, "", "")
	if !s.done("storage", "The list of storage buckets", err) {
		return
	}
	n, err := parseXML(b)
	if err != nil {
		s.done("storage", "The list of storage buckets", err)
		return
	}
	list := n.all("Buckets/Bucket")
	if len(list) > maxBuckets {
		s.gap("Storage buckets", fmt.Errorf("the first %d of %d buckets were read", maxBuckets, len(list)))
		s.Read["storage"] = false
		list = list[:maxBuckets]
	}
	for _, bk := range list {
		if ctx.Err() != nil {
			return
		}
		c.bucket(ctx, bk.s("Name"), acctBlock)
	}
}

func (c *awsCollector) bucket(ctx context.Context, name string, acctBlock blockPublic) {
	s := c.s
	r := Resource{ID: "arn:" + c.partition + ":s3:::" + name, Kind: ResBucket, Name: name, Region: c.home}
	loc, err := c.s3(ctx, c.home, name, "location")
	if err != nil {
		s.done("storage", "The settings of some storage buckets", err)
		s.Resources = append(s.Resources, r)
		return
	}
	if n, err := parseXML(loc); err == nil {
		switch v := strings.TrimSpace(n.text); v {
		case "":
			r.Region = "us-east-1"
		case "EU":
			r.Region = "eu-west-1"
		default:
			r.Region = v
		}
	}
	// read returns nil for a setting that is not there.
	read := func(q string) (*xn, []byte, bool) {
		b, err := c.s3(ctx, r.Region, name, q)
		if err != nil {
			if notFound(err) {
				return nil, nil, true
			}
			s.done("storage", "Some settings of storage buckets", err)
			return nil, nil, false
		}
		n, _ := parseXML(b)
		return n, b, true
	}
	if n, _, ok := read("tagging"); ok && n != nil {
		r.Tags = xmlTags(n.all("TagSet/Tag"), "Key", "Value")
	}
	block := acctBlock
	if n, b, ok := read("publicAccessBlock"); ok {
		if n != nil {
			x := readBlock(b)
			block = blockPublic{block.acls || x.acls, block.ignore || x.ignore, block.policy || x.policy, block.restrict || x.restrict}
		}
		r.flag("public_blocked", block.all())
	}
	var why []string
	if n, _, ok := read("acl"); ok && n != nil && !block.ignore {
		for _, g := range n.all("AccessControlList/Grant") {
			u := g.s("Grantee/URI")
			if u != allUsers && u != authUsers {
				continue
			}
			who := "anyone"
			if u == authUsers {
				who = "anyone with any AWS account"
			}
			switch g.s("Permission") {
			case "READ":
				r.Public = orElse(r.Public, LevelRead)
				why = append(why, "its access list lets "+who+" list and read it")
			case "WRITE", "FULL_CONTROL", "WRITE_ACP":
				r.Public = LevelWrite
				why = append(why, "its access list lets "+who+" change it")
			}
		}
	}
	if _, b, ok := read("policy"); ok && len(b) > 0 {
		sts := parsePolicy(string(b), "bucket policy")
		c.bucketPolicy[r.ID] = sts
		if l := publicVia(sts); l != "" && !block.restrict {
			if r.Public != LevelWrite {
				r.Public = l
			}
			why = append(why, map[string]string{LevelRead: "its policy lets anyone read it", LevelWrite: "its policy lets anyone change it"}[l])
		}
		r.flag("tls_only", refusesHTTP(sts))
	} else if ok {
		r.flag("tls_only", false)
	}
	r.PublicWhy = strings.Join(why, "; ")
	if n, _, ok := read("encryption"); ok {
		r.flag("encrypted", n != nil && len(n.all("Rule")) > 0)
	}
	if n, _, ok := read("logging"); ok && n != nil {
		r.flag("logged", n.at("LoggingEnabled") != nil)
	}
	if n, _, ok := read("versioning"); ok && n != nil {
		r.flag("versioned", n.s("Status") == "Enabled")
	}
	s.Resources = append(s.Resources, r)
}

func refusesHTTP(sts []statement) bool {
	for _, st := range sts {
		if !st.allow && (st.cond.s("Bool/aws:SecureTransport") == "false" || len(st.cond.strs("Bool/aws:SecureTransport")) == 1 && st.cond.strs("Bool/aws:SecureTransport")[0] == "false") {
			return true
		}
	}
	return false
}

// ec2 walks the answers of an EC2 list.
func (c *awsCollector) ec2(ctx context.Context, region, action string, kv []string, f func(*xn)) error {
	token := ""
	for i := 0; i < maxPages; i++ {
		args := kv
		if token != "" {
			args = append(append([]string(nil), kv...), "NextToken", token)
		}
		n, err := c.query(ctx, "ec2", region, ec2V, action, args...)
		if err != nil {
			return err
		}
		f(n)
		if token = n.s("nextToken"); token == "" {
			return nil
		}
	}
	return errors.New("the list is longer than Kestiro reads")
}

func (c *awsCollector) arn(service, region, rest string) string {
	return "arn:" + c.partition + ":" + service + ":" + region + ":" + c.acc.Ref + ":" + rest
}

func (c *awsCollector) region(ctx context.Context, region string) {
	s := c.s
	in := " in " + region
	err := c.ec2(ctx, region, "DescribeSecurityGroups", nil, func(n *xn) {
		for _, g := range n.all("securityGroupInfo/item") {
			c.group(region, g)
		}
	})
	if !s.done("network", "Firewall rules"+in, err) && (codeOf(err) == "OptInRequired" || codeOf(err) == "UnauthorizedOperation" || codeOf(err) == "AuthFailure") {
		return // the region is closed for this account or by a company rule
	}
	s.done("servers", "Servers"+in, c.ec2(ctx, region, "DescribeInstances", nil, func(n *xn) {
		for _, rs := range n.all("reservationSet/item") {
			for _, i := range rs.all("instancesSet/item") {
				c.instance(region, i)
			}
		}
	}))
	s.done("disks", "Disks"+in, c.ec2(ctx, region, "DescribeVolumes", nil, func(n *xn) {
		for _, v := range n.all("volumeSet/item") {
			tags := xmlTags(v.all("tagSet/item"), "key", "value")
			r := Resource{ID: c.arn("ec2", region, "volume/"+v.s("volumeId")), Kind: ResDisk, Name: orElse(tags["Name"], v.s("volumeId")), Region: region, Tags: tags}
			r.flag("encrypted", v.b("encrypted"))
			s.Resources = append(s.Resources, r)
		}
	}))
	s.done("snapshots", "Disk copies"+in, c.ec2(ctx, region, "DescribeSnapshots", []string{"Owner.1", "self", "RestorableBy.1", "all"}, func(n *xn) {
		for _, v := range n.all("snapshotSet/item") {
			if o := v.s("ownerId"); o != c.acc.Ref {
				continue
			}
			tags := xmlTags(v.all("tagSet/item"), "key", "value")
			s.Resources = append(s.Resources, Resource{ID: c.arn("ec2", region, "snapshot/"+v.s("snapshotId")), Kind: ResSnapshot, Name: orElse(tags["Name"], v.s("snapshotId")), Region: region, Tags: tags,
				Public: LevelRead, PublicWhy: "anyone with an AWS account can make a disk from this copy"})
		}
	}))
	c.networks(ctx, region)
	c.databases(ctx, region)
	c.balancers(ctx, region)
	c.classicBalancers(ctx, region)
	c.clusters(ctx, region)
	c.functions(ctx, region)
	c.keys(ctx, region)
	c.secrets(ctx, region)
}

func (c *awsCollector) group(region string, g *xn) {
	id := g.s("groupId")
	r := Resource{ID: c.arn("ec2", region, "security-group/"+id), Kind: ResFirewall, Name: orElse(g.s("groupName"), id) + " (" + id + ")", Region: region, Tags: xmlTags(g.all("tagSet/item"), "key", "value")}
	r.attr("group", id)
	for _, p := range g.all("ipPermissions/item") {
		ru := sgRule{proto: p.s("ipProtocol")}
		if ru.proto == "-1" {
			ru.proto, ru.from, ru.to = "all", 0, 65535
		} else {
			ru.from, _ = strconv.Atoi(p.s("fromPort"))
			ru.to, _ = strconv.Atoi(p.s("toPort"))
		}
		for _, a := range p.all("ipRanges/item") {
			ru.cidrs = append(ru.cidrs, a.s("cidrIp"))
		}
		for _, a := range p.all("ipv6Ranges/item") {
			ru.cidrs = append(ru.cidrs, a.s("cidrIpv6"))
		}
		for _, a := range p.all("groups/item") {
			ru.fromGroups = append(ru.fromGroups, a.s("groupId"))
		}
		c.groups[id] = append(c.groups[id], ru)
		if ru.proto == "icmp" || ru.proto == "icmpv6" || ru.proto == "58" {
			continue
		}
		for _, a := range ru.cidrs {
			if everyone(a) {
				r.Ports = append(r.Ports, Port{From: ru.from, To: ru.to, Proto: ru.proto, Source: a})
				break
			}
		}
	}
	c.s.Resources = append(c.s.Resources, r)
}

// everyone reports whether a range covers (almost) the whole internet.
func everyone(cidr string) bool {
	switch cidr {
	case "0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "*", "Internet", "internet", "any", "Any":
		return true
	}
	return false
}

func (c *awsCollector) openPorts(groups []string) (out []Port) {
	for _, g := range groups {
		for _, ru := range c.groups[g] {
			if strings.HasPrefix(ru.proto, "icmp") || ru.proto == "58" {
				continue
			}
			for _, a := range ru.cidrs {
				if everyone(a) {
					out = append(out, Port{From: ru.from, To: ru.to, Proto: ru.proto, Source: a})
					break
				}
			}
		}
	}
	return out
}

func (c *awsCollector) instance(region string, i *xn) {
	if st := i.s("instanceState/name"); st == "terminated" || st == "shutting-down" {
		return
	}
	tags := xmlTags(i.all("tagSet/item"), "key", "value")
	id := i.s("instanceId")
	r := Resource{ID: c.arn("ec2", region, "instance/"+id), Kind: ResServer, Name: orElse(tags["Name"], id), Region: region, Tags: tags}
	var groups []string
	for _, g := range i.all("groupSet/item") {
		groups = append(groups, g.s("groupId"))
	}
	for _, ni := range i.all("networkInterfaceSet/item") {
		for _, g := range ni.all("groupSet/item") {
			groups = append(groups, g.s("groupId"))
		}
	}
	groups = uniqSorted(groups)
	r.attr("groups", strings.Join(groups, ","))
	r.attr("instance", id)
	r.attr("ip", i.s("ipAddress"))
	r.attr("host", i.s("dnsName"))
	r.attr("network", i.s("vpcId"))
	if t := i.s("metadataOptions/httpTokens"); t != "" {
		r.flag("metadata_v2_only", t == "required" || i.s("metadataOptions/httpEndpoint") == "disabled")
	}
	if i.s("ipAddress") != "" {
		r.Ports = c.openPorts(groups)
	}
	if p := i.s("iamInstanceProfile/arn"); p != "" {
		r.attr("role", c.profiles[p])
	}
	c.s.Resources = append(c.s.Resources, r)
}

func (c *awsCollector) networks(ctx context.Context, region string) {
	logged := map[string]bool{}
	if err := c.ec2(ctx, region, "DescribeFlowLogs", nil, func(n *xn) {
		for _, f := range n.all("flowLogSet/item") {
			logged[f.s("resourceId")] = f.s("flowLogStatus") == "ACTIVE" || logged[f.s("resourceId")]
		}
	}); !c.s.done("networklogs", "Network logs in "+region, err) {
		return
	}
	used := map[string]bool{}
	for i := range c.s.Resources {
		if r := &c.s.Resources[i]; r.Kind == ResServer && r.Region == region {
			used[r.Attrs["network"]] = true
		}
	}
	c.s.done("networklogs", "Networks in "+region, c.ec2(ctx, region, "DescribeVpcs", nil, func(n *xn) {
		for _, v := range n.all("vpcSet/item") {
			id := v.s("vpcId")
			tags := xmlTags(v.all("tagSet/item"), "key", "value")
			r := Resource{ID: c.arn("ec2", region, "vpc/"+id), Kind: ResNetwork, Name: orElse(tags["Name"], id), Region: region, Tags: tags}
			if used[id] { // an empty network has nothing to record
				r.flag("logged", logged[id])
			}
			c.s.Resources = append(c.s.Resources, r)
		}
	}))
}

func (c *awsCollector) rds(ctx context.Context, region, action string, kv []string, f func(*xn)) error {
	marker := ""
	for i := 0; i < maxPages; i++ {
		args := kv
		if marker != "" {
			args = append(append([]string(nil), kv...), "Marker", marker)
		}
		n, err := c.query(ctx, "rds", region, rdsV, action, args...)
		if err != nil {
			return err
		}
		f(n)
		if marker = n.s(action + "Result/Marker"); marker == "" {
			return nil
		}
	}
	return errors.New("the list is longer than Kestiro reads")
}

func (c *awsCollector) databases(ctx context.Context, region string) {
	s := c.s
	s.done("databases", "Databases in "+region, c.rds(ctx, region, "DescribeDBInstances", nil, func(n *xn) {
		for _, d := range n.all("DescribeDBInstancesResult/DBInstances/DBInstance") {
			tags := xmlTags(d.all("TagList/Tag"), "Key", "Value")
			r := Resource{ID: d.s("DBInstanceArn"), Kind: ResDatabase, Name: d.s("DBInstanceIdentifier"), Region: region, Tags: tags}
			var groups []string
			for _, g := range d.all("VpcSecurityGroups/VpcSecurityGroupMembership") {
				groups = append(groups, g.s("VpcSecurityGroupId"))
			}
			port, _ := strconv.Atoi(orElse(d.s("Endpoint/Port"), d.s("DbInstancePort")))
			r.attr("engine", d.s("Engine"))
			r.attr("host", d.s("Endpoint/Address"))
			r.attr("port", strconv.Itoa(port))
			r.attr("groups", strings.Join(groups, ","))
			r.flag("encrypted", d.b("StorageEncrypted"))
			keep, _ := strconv.Atoi(d.s("BackupRetentionPeriod"))
			r.flag("backed_up", keep > 0)
			r.flag("public_address", d.b("PubliclyAccessible"))
			if d.b("PubliclyAccessible") {
				for _, p := range c.openPorts(groups) {
					if p.From <= port && port <= p.To {
						r.Ports = append(r.Ports, Port{From: port, To: port, Proto: "tcp", Source: p.Source})
						break
					}
				}
			}
			s.Resources = append(s.Resources, r)
		}
	}))
	var manual []*xn
	if !s.done("snapshots", "Database copies in "+region, c.rds(ctx, region, "DescribeDBSnapshots", []string{"SnapshotType", "manual"}, func(n *xn) {
		manual = append(manual, n.all("DescribeDBSnapshotsResult/DBSnapshots/DBSnapshot")...)
	})) {
		return
	}
	if len(manual) > 200 {
		s.gap("Database copies in "+region, fmt.Errorf("the first 200 of %d were read", len(manual)))
		s.Read["snapshots"] = false
		manual = manual[:200]
	}
	for _, m := range manual {
		id := m.s("DBSnapshotIdentifier")
		n, err := c.query(ctx, "rds", region, rdsV, "DescribeDBSnapshotAttributes", "DBSnapshotIdentifier", id)
		if !s.done("snapshots", "Who can use database copies in "+region, err) {
			return
		}
		r := Resource{ID: orElse(m.s("DBSnapshotArn"), c.arn("rds", region, "snapshot:"+id)), Kind: ResSnapshot, Name: id, Region: region, Tags: xmlTags(m.all("TagList/Tag"), "Key", "Value")}
		r.flag("encrypted", m.b("Encrypted"))
		for _, a := range n.all("DescribeDBSnapshotAttributesResult/DBSnapshotAttributesResult/DBSnapshotAttributes/DBSnapshotAttribute") {
			if a.s("AttributeName") == "restore" {
				for _, v := range a.texts("AttributeValues/AttributeValue") {
					if v == "all" {
						r.Public, r.PublicWhy = LevelRead, "anyone with an AWS account can restore this copy of the database"
					}
				}
			}
		}
		s.Resources = append(s.Resources, r)
	}
}

// elb walks the answers of a load balancer list.
func (c *awsCollector) elb(ctx context.Context, region, version, action string, f func(*xn)) error {
	var kv []string
	for i := 0; i < maxPages; i++ {
		n, err := c.query(ctx, "elasticloadbalancing", region, version, action, kv...)
		if err != nil {
			return err
		}
		if n = n.at(action + "Result"); n == nil {
			return nil
		}
		f(n)
		next := n.s("NextMarker")
		if next == "" {
			return nil
		}
		kv = []string{"Marker", next}
	}
	return errors.New("the list is longer than Kestiro reads")
}

// balancer keeps a load balancer and the ports that the internet reaches.
func (c *awsCollector) balancer(region, id, name string, l *xn) *Resource {
	r := Resource{ID: id, Kind: ResNetwork, Name: name, Region: region}
	r.attr("host", l.s("DNSName"))
	r.attr("balancer", "yes")
	if l.s("Scheme") == "internet-facing" {
		groups := l.texts("SecurityGroups/member")
		r.Ports = c.openPorts(groups)
		if len(groups) == 0 {
			r.Ports = []Port{{From: 443, To: 443, Proto: "tcp", Source: "0.0.0.0/0"}}
		}
	}
	c.s.Resources = append(c.s.Resources, r)
	return &c.s.Resources[len(c.s.Resources)-1]
}

// classicBalancers reads the older kind, which has an interface of its own.
func (c *awsCollector) classicBalancers(ctx context.Context, region string) {
	var found []*xn
	err := c.elb(ctx, region, elb1, "DescribeLoadBalancers", func(n *xn) { found = append(found, n.all("LoadBalancerDescriptions/member")...) })
	if !c.s.done("balancers", "Classic load balancers in "+region, err) {
		return
	}
	for _, l := range found {
		id := c.arn("elasticloadbalancing", region, "loadbalancer/"+l.s("LoadBalancerName"))
		c.balancer(region, id, l.s("LoadBalancerName"), l).attr("classic", "yes")
		port := l.s("ListenerDescriptions/member/Listener/InstancePort")
		for _, i := range l.all("Instances/member") {
			c.s.access(id, c.arn("ec2", region, "instance/"+i.s("InstanceId")), LevelNetwork, "it passes requests on to it, port "+port)
		}
	}
}

func (c *awsCollector) balancers(ctx context.Context, region string) {
	var found, groups []*xn
	err := c.elb(ctx, region, elbV, "DescribeLoadBalancers", func(n *xn) { found = append(found, n.all("LoadBalancers/member")...) })
	if !c.s.done("balancers", "Load balancers in "+region, err) {
		return
	}
	names := map[string]string{}
	for _, l := range found {
		id := l.s("LoadBalancerArn")
		names[id] = id
		c.balancer(region, id, l.s("LoadBalancerName"), l)
	}
	if len(names) == 0 {
		return
	}
	err = c.elb(ctx, region, elbV, "DescribeTargetGroups", func(n *xn) { groups = append(groups, n.all("TargetGroups/member")...) })
	if !c.s.done("balancers", "Load balancer targets in "+region, err) {
		return
	}
	for _, t := range groups {
		lbs := t.texts("LoadBalancerArns/member")
		if len(lbs) == 0 {
			continue
		}
		h, err := c.query(ctx, "elasticloadbalancing", region, elbV, "DescribeTargetHealth", "TargetGroupArn", t.s("TargetGroupArn"))
		if err != nil {
			c.s.done("balancers", "Load balancer targets in "+region, err)
			return
		}
		for _, d := range h.all("DescribeTargetHealthResult/TargetHealthDescriptions/member") {
			target := d.s("Target/Id")
			if strings.HasPrefix(target, "i-") {
				target = c.arn("ec2", region, "instance/"+target)
			}
			for _, lb := range lbs {
				c.s.access(lb, target, LevelNetwork, "it passes requests on to it, port "+t.s("Port"))
			}
		}
	}
}

func (c *awsCollector) clusters(ctx context.Context, region string) {
	v, err := c.rest(ctx, "eks", region, "/clusters")
	if !c.s.done("clusters", "Kubernetes clusters in "+region, err) {
		return
	}
	for _, name := range v.strs("clusters") {
		d, err := c.rest(ctx, "eks", region, "/clusters/"+url.PathEscape(name))
		if !c.s.done("clusters", "Kubernetes cluster settings in "+region, err) {
			return
		}
		k := d.at("cluster")
		r := Resource{ID: orElse(k.s("arn"), c.arn("eks", region, "cluster/"+name)), Kind: ResCluster, Name: name, Region: region, Tags: k.strMap("tags")}
		r.attr("version", k.s("version"))
		r.attr("role", k.s("roleArn"))
		if pub, ok := k.known("resourcesVpcConfig/endpointPublicAccess"); ok {
			open := false
			cidrs := k.strs("resourcesVpcConfig/publicAccessCidrs")
			for _, a := range cidrs {
				open = open || everyone(a)
			}
			r.flag("api_public", pub && (open || len(cidrs) == 0))
			if r.is("api_public") {
				r.Ports = []Port{{From: 443, To: 443, Proto: "tcp", Source: "0.0.0.0/0"}}
			}
		}
		audit := false
		for _, l := range k.list("logging/clusterLogging") {
			for _, t := range l.strs("types") {
				audit = audit || l.b("enabled") && t == "audit"
			}
		}
		r.flag("logged", audit)
		enc := false
		for _, e := range k.list("encryptionConfig") {
			for _, t := range e.strs("resources") {
				enc = enc || t == "secrets"
			}
		}
		r.flag("secrets_encrypted", enc)
		c.s.Resources = append(c.s.Resources, r)
	}
}

func (c *awsCollector) functions(ctx context.Context, region string) {
	marker, count := "", 0
	for page := 0; page < maxPages; page++ {
		p := "/2015-03-31/functions/"
		if marker != "" {
			p += "?Marker=" + url.QueryEscape(marker)
		}
		v, err := c.rest(ctx, "lambda", region, p)
		if !c.s.done("functions", "Functions in "+region, err) {
			return
		}
		for _, f := range v.list("Functions") {
			if count++; count > maxFunctions {
				c.s.gap("Functions in "+region, fmt.Errorf("the first %d were read", maxFunctions))
				c.s.Read["functions"] = false
				return
			}
			// The settings of a function can hold secrets. They are not kept.
			r := Resource{ID: f.s("FunctionArn"), Kind: ResFunction, Name: f.s("FunctionName"), Region: region}
			r.attr("role", f.s("Role"))
			r.attr("runtime", f.s("Runtime"))
			u, err := c.rest(ctx, "lambda", region, "/2021-10-31/functions/"+url.PathEscape(r.Name)+"/urls")
			urls := u.list("FunctionUrlConfigs")
			if notFound(err) {
				if u, err = c.rest(ctx, "lambda", region, "/2021-10-31/functions/"+url.PathEscape(r.Name)+"/url"); err == nil {
					urls = []jv{u}
				}
			}
			if err == nil {
				for _, x := range urls {
					r.attr("host", strings.TrimSuffix(strings.TrimPrefix(x.s("FunctionUrl"), "https://"), "/"))
					r.flag("url_open", x.s("AuthType") == "NONE")
				}
			} else if !notFound(err) {
				c.s.done("functions", "Web addresses of functions in "+region, err)
			}
			if r.is("url_open") {
				r.Ports = []Port{{From: 443, To: 443, Proto: "tcp", Source: "0.0.0.0/0"}}
			}
			c.s.Resources = append(c.s.Resources, r)
		}
		if marker = v.s("NextMarker"); marker == "" {
			return
		}
	}
}

func (c *awsCollector) keys(ctx context.Context, region string) {
	marker := ""
	for page := 0; page < maxPages; page++ {
		in := map[string]any{"Limit": 100}
		if marker != "" {
			in["Marker"] = marker
		}
		v, err := c.target(ctx, "kms", region, "TrentService.ListKeys", in)
		if !c.s.done("keys", "Encryption keys in "+region, err) {
			return
		}
		for _, k := range v.list("Keys") {
			id := k.s("KeyId")
			d, err := c.target(ctx, "kms", region, "TrentService.DescribeKey", map[string]any{"KeyId": id})
			if err != nil {
				continue // the key's own policy keeps readers out
			}
			m := d.at("KeyMetadata")
			if m.s("KeyManager") != "CUSTOMER" || m.s("KeyState") != "Enabled" || m.s("Origin") == "EXTERNAL" {
				continue
			}
			r := Resource{ID: m.s("Arn"), Kind: ResKey, Name: orElse(m.s("Description"), id), Region: region}
			if spec := orElse(m.s("KeySpec"), m.s("CustomerMasterKeySpec")); spec == "SYMMETRIC_DEFAULT" {
				if ro, err := c.target(ctx, "kms", region, "TrentService.GetKeyRotationStatus", map[string]any{"KeyId": id}); err == nil {
					r.flag("rotated", ro.b("KeyRotationEnabled"))
				}
			}
			c.s.Resources = append(c.s.Resources, r)
		}
		if marker = v.s("NextMarker"); marker == "" || !v.b("Truncated") {
			return
		}
	}
}

func (c *awsCollector) secrets(ctx context.Context, region string) {
	token := ""
	for page := 0; page < maxPages; page++ {
		in := map[string]any{"MaxResults": 100}
		if token != "" {
			in["NextToken"] = token
		}
		v, err := c.target(ctx, "secretsmanager", region, "secretsmanager.ListSecrets", in)
		if !c.s.done("secrets", "Stored secrets in "+region, err) {
			return
		}
		for _, x := range v.list("SecretList") {
			tags := map[string]string{}
			for _, t := range x.list("Tags") {
				tags[t.s("Key")] = t.s("Value")
			}
			r := Resource{ID: x.s("ARN"), Kind: ResSecret, Name: x.s("Name"), Region: region, Tags: tags}
			r.flag("rotated", x.b("RotationEnabled"))
			changed := x.t("LastChangedDate")
			if changed.IsZero() {
				changed = x.t("CreatedDate")
			}
			r.attr("changed", ts(changed))
			c.s.Resources = append(c.s.Resources, r)
		}
		if token = v.s("NextToken"); token == "" {
			return
		}
	}
}

func (c *awsCollector) trails(ctx context.Context) {
	v, err := c.target(ctx, "cloudtrail", c.home, "CloudTrail_20131101.DescribeTrails", map[string]any{"includeShadowTrails": true})
	if !c.s.done("audit", "The record of changes (CloudTrail)", err) {
		return
	}
	on, checked := false, false
	for _, t := range v.list("trailList") {
		st, err := c.target(ctx, "cloudtrail", orElse(t.s("HomeRegion"), c.home), "CloudTrail_20131101.GetTrailStatus", map[string]any{"Name": orElse(t.s("TrailARN"), t.s("Name"))})
		if err != nil {
			c.s.done("audit", "Whether the record of changes is running", err)
			continue
		}
		if st.b("IsLogging") && t.b("IsMultiRegionTrail") {
			on = true
			checked = checked || t.b("LogFileValidationEnabled")
		}
	}
	if c.s.Read["audit"] {
		c.account().flag("audit_log", on)
		if on {
			c.account().flag("audit_log_protected", checked)
		}
	}
}

// reach works out who can get at what.
func (c *awsCollector) reach() {
	s := c.s
	node := s.AccountNode()
	var data []*Resource
	for i := range s.Resources {
		r := &s.Resources[i]
		switch r.Kind {
		case ResBucket, ResSecret:
			data = append(data, r)
		case ResServer, ResFunction, ResCluster:
			if role := r.Attrs["role"]; role != "" {
				s.access(r.ID, role, LevelRunsAs, "programs on it use the rights of this role")
			}
		}
	}
	openEdges(s)
	c.sideways()
	limited := false
	for i := range s.Identities {
		id := &s.Identities[i]
		switch {
		case id.Admin:
			s.access(id.ID, node, LevelAdmin, "administrator through "+joinAnd(id.AdminVia, 2))
		case len(id.Escalate) > 0:
			s.access(id.ID, node, LevelAdmin, "can make itself administrator: it may "+id.Escalate[0])
		}
		r, ok := c.rights[id.ID]
		if !ok || id.Admin {
			continue
		}
		for _, d := range data {
			if len(s.Access) > 50000 {
				limited = true
				break
			}
			switch d.Kind {
			case ResBucket:
				if via, ok := c.bucketCan(r, id.ID, "s3:PutObject", d.ID); ok {
					s.access(id.ID, d.ID, LevelWrite, "allowed by "+via)
				}
				if via, ok := c.bucketCan(r, id.ID, "s3:GetObject", d.ID); ok {
					s.access(id.ID, d.ID, LevelRead, "allowed by "+via)
				}
			case ResSecret:
				if via, ok := r.can("secretsmanager:GetSecretValue", d.ID); ok {
					s.access(id.ID, d.ID, LevelRead, "allowed by "+via)
				}
			}
		}
	}
	if limited {
		s.gap("Who can reach which bucket and secret", errors.New("the list was cut at 50000 entries"))
	}
	for _, d := range data {
		s.access(node, d.ID, LevelAdmin, "everything in the account")
	}
	for i := range s.Resources {
		if r := &s.Resources[i]; r.Kind == ResDatabase || r.Critical && r.Kind != ResAccount {
			s.access(node, r.ID, LevelAdmin, "everything in the account")
		}
	}
	c.trusts()
}

func (c *awsCollector) bucketCan(r rights, id, action, bucket string) (string, bool) {
	obj := bucket + "/kestiro-probe"
	if via, ok := r.can(action, obj); ok {
		// A refusal in the bucket's own policy still wins.
		for i := range c.bucketPolicy[bucket] {
			st := &c.bucketPolicy[bucket][i]
			if !st.allow && st.cond.isNil() && st.covers(action, obj) && (hasAnyone(st.principals) || anyWild(st.principals, id)) {
				return "", false
			}
		}
		return via, true
	}
	for i := range c.bucketPolicy[bucket] {
		st := &c.bucketPolicy[bucket][i]
		if st.allow && st.covers(action, obj) {
			for _, p := range st.principals {
				if p == id {
					return "the bucket's own policy", true
				}
			}
		}
	}
	return "", false
}

// openEdges joins the internet to everything that is open to it.
func openEdges(s *Snapshot) {
	for i := range s.Resources {
		r := &s.Resources[i]
		if r.Public != "" {
			s.access(Internet, r.ID, r.Public, "open to everyone: "+orElse(r.PublicWhy, "no sign-in is needed"))
		}
		if len(r.Ports) > 0 && r.Kind != ResFirewall {
			s.access(Internet, r.ID, LevelNetwork, "reachable from the internet on "+portsText(r.Ports, 4))
		}
	}
}

func portsText(ps []Port, limit int) string {
	var l []string
	for _, p := range ps {
		switch {
		case p.From == 0 && p.To >= 65535:
			l = append(l, "every port")
		case p.From == p.To:
			l = append(l, "port "+strconv.Itoa(p.From)+portName(p.From))
		default:
			l = append(l, fmt.Sprintf("ports %d to %d", p.From, p.To))
		}
	}
	return joinAnd(uniqSorted(l), limit)
}

// sideways joins servers to the databases whose firewall lets them in.
func (c *awsCollector) sideways() {
	byGroup := map[string][]*Resource{}
	for i := range c.s.Resources {
		if r := &c.s.Resources[i]; r.Kind == ResServer {
			for _, g := range strings.Split(r.Attrs["groups"], ",") {
				byGroup[g] = append(byGroup[g], r)
			}
		}
	}
	for i := range c.s.Resources {
		d := &c.s.Resources[i]
		if d.Kind != ResDatabase {
			continue
		}
		port, _ := strconv.Atoi(d.Attrs["port"])
		for _, g := range strings.Split(d.Attrs["groups"], ",") {
			for _, ru := range c.groups[g] {
				if port < ru.from || port > ru.to {
					continue
				}
				for _, from := range ru.fromGroups {
					for _, srv := range byGroup[from] {
						c.s.access(srv.ID, d.ID, LevelNetwork, "the firewall lets it reach the database on port "+d.Attrs["port"])
					}
				}
			}
		}
	}
}

// trusts reads who may use each role: people and programs of this account,
// other companies, and other sign-in systems.
func (c *awsCollector) trusts() {
	s := c.s
	for i := range s.Identities {
		role := &s.Identities[i]
		if role.Kind != IDRole {
			continue
		}
		for _, st := range c.trust[role.ID] {
			if !st.allow {
				continue
			}
			for _, p := range st.principals {
				switch {
				case p == "*":
					if limits(st.cond) {
						continue
					}
					role.Trust = "anyone"
					s.access(Internet, role.ID, LevelAssume, "anyone with an AWS account may use this role")
				case strings.HasPrefix(p, "service:"):
				case strings.HasPrefix(p, "federated:"):
					c.federated(role, strings.TrimPrefix(p, "federated:"), st)
				case accountOf(p) == c.acc.Ref:
					for from, r := range c.rights {
						if from == role.ID {
							continue
						}
						if p == from {
							s.access(from, role.ID, LevelAssume, "the role trusts it by name")
						} else if strings.HasSuffix(p, ":root") || p == c.acc.Ref {
							if via, ok := r.can("sts:AssumeRole", role.ID); ok {
								s.access(from, role.ID, LevelAssume, "allowed by "+via)
							}
						}
					}
				case accountOf(p) != "":
					acct := accountOf(p)
					g := Grant{Key: "role:" + role.Name + ":" + acct, Supplier: awsSuppliers[acct], App: "Role " + role.Name, Kind: "role", Level: c.level(role), Admin: role.Admin,
						Created: role.Created, LastUsed: role.LastActive, Scopes: []string{"AWS account " + acct}, Reaches: []string{role.ID},
						Revoke: "In the AWS console open IAM, Roles, " + role.Name + ", and delete the role, or remove account " + acct + " under Trust relationships."}
					if g.Supplier == "" {
						g.Supplier = "AWS account " + acct
					}
					if !limits(st.cond) {
						g.Note = "It does not ask for an external ID, so another customer of this supplier could trick the supplier into using it."
					}
					s.Grants = append(s.Grants, g)
				}
			}
		}
	}
}

func (c *awsCollector) level(role *Identity) string {
	if role.Admin || len(role.Escalate) > 0 {
		return LevelAdmin
	}
	r := c.rights[role.ID]
	for _, st := range r.sts {
		if !st.allow {
			continue
		}
		for _, a := range st.actions {
			_, verb, _ := strings.Cut(strings.ToLower(a), ":")
			if st.notActions || verb == "" || !(strings.HasPrefix(verb, "get") || strings.HasPrefix(verb, "list") || strings.HasPrefix(verb, "describe") || strings.HasPrefix(verb, "lookup") || strings.HasPrefix(verb, "batchget") || strings.HasPrefix(verb, "simulate") || strings.HasPrefix(verb, "generate")) {
				return LevelWrite
			}
		}
	}
	return LevelRead
}

func (c *awsCollector) federated(role *Identity, provider string, st statement) {
	name := provider[strings.Index(provider, "/")+1:]
	open := true
	var subs []string
	if ops, ok := st.cond.v.(map[string]any); ok {
		for _, v := range ops {
			keys, _ := v.(map[string]any)
			for k, val := range keys {
				if strings.HasSuffix(strings.ToLower(k), ":sub") || strings.HasSuffix(strings.ToLower(k), ":job_workflow_ref") {
					for _, x := range (jv{val}).strs("") {
						subs = append(subs, x)
						if strings.Trim(strings.TrimPrefix(x, "repo:"), "*:/") != "" {
							open = false
						}
					}
				}
			}
		}
	}
	if strings.Contains(name, "token.actions.githubusercontent.com") {
		g := Grant{Key: "oidc:" + role.Name, Supplier: "GitHub", App: "GitHub Actions through role " + role.Name, Kind: "role", Scopes: subs, Level: c.level(role), Admin: role.Admin,
			Created: role.Created, LastUsed: role.LastActive, Reaches: []string{role.ID}, Revoke: "In the AWS console open IAM, Roles, " + role.Name + ", and delete the role or change its trust relationship."}
		if open {
			role.Trust = "any GitHub repository"
			g.Note = "It does not say which repository may use it, so any repository on GitHub can."
			c.s.access(Internet, role.ID, LevelAssume, "any repository on GitHub may use this role")
		}
		c.s.Grants = append(c.s.Grants, g)
	}
}

// adminEvents are the changes that give somebody more rights.
var adminEvents = []string{"AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy", "AddUserToGroup", "CreateLoginProfile"}

func (c *awsCollector) events(ctx context.Context, o Options) {
	since := o.since(c.acc)
	seen := map[string]bool{}
	add := func(region, key, value string) error {
		token := ""
		for page := 0; page < 10; page++ {
			in := map[string]any{"StartTime": since.Unix(), "EndTime": c.now().Unix(), "MaxResults": 50,
				"LookupAttributes": []any{map[string]any{"AttributeKey": key, "AttributeValue": value}}}
			if token != "" {
				in["NextToken"] = token
			}
			v, err := c.target(ctx, "cloudtrail", region, "CloudTrail_20131101.LookupEvents", in)
			if err != nil {
				return err
			}
			for _, e := range v.list("Events") {
				if id := e.s("EventId"); id != "" && !seen[id] {
					seen[id] = true
					c.event(e)
				}
			}
			if token = v.s("NextToken"); token == "" {
				return nil
			}
			// AWS allows two of these a second.
			if err := sleep(ctx, 500*time.Millisecond); err != nil {
				return err
			}
		}
		return nil
	}
	names := append([]string{"ConsoleLogin"}, adminEvents...)
	regions := []string{"us-east-1"}
	if c.home != "us-east-1" {
		regions = append(regions, c.home)
	}
	if c.partition != "aws" {
		regions = []string{c.home}
	}
	for _, r := range regions {
		for _, n := range names {
			if err := add(r, "EventName", n); err != nil {
				c.s.done("events", "The log of sign-ins and changes", err)
				return
			}
		}
	}
	for _, ag := range c.acc.Config.Agents {
		name := ag[strings.LastIndex(ag, "/")+1:]
		if err := add(c.home, "Username", name); err != nil {
			c.s.done("events", "What the agents did", err)
			return
		}
	}
	c.s.done("events", "", nil)
}

func (c *awsCollector) event(e jv) {
	d, err := parseJSON([]byte(e.s("CloudTrailEvent")))
	if err != nil {
		return
	}
	who := d.s("userIdentity/arn")
	if t := d.s("userIdentity/type"); t == "AssumedRole" {
		who = orElse(d.s("userIdentity/sessionContext/sessionIssuer/arn"), who)
	}
	ev := Event{At: orTime(d.t("eventTime"), e.t("EventTime")), Kind: EvUse, Identity: orElse(who, e.s("Username")), Name: orElse(e.s("Username"), d.s("userIdentity/userName")),
		IP: d.s("sourceIPAddress"), Client: clip(d.s("userAgent"), 200), Detail: d.s("eventName")}
	switch n := d.s("eventName"); {
	case n == "ConsoleLogin":
		ev.Kind = EvSignIn
		if d.s("responseElements/ConsoleLogin") == "Failure" {
			ev.Kind = EvSignInFail
		}
	case d.s("errorCode") != "":
		return
	default:
		p := d.at("requestParameters")
		target := orElse(p.s("userName"), p.s("roleName"))
		for _, a := range adminEvents {
			if a != n {
				continue
			}
			what := orElse(p.s("policyArn"), p.s("groupName"))
			if n == "PutUserPolicy" || n == "PutRolePolicy" {
				what = p.s("policyDocument")
			}
			if !c.givesAdmin(n, what) {
				return
			}
			c.s.Events = append(c.s.Events, Event{At: ev.At, Kind: EvAdminGrant, Identity: orElse(c.findName(target), target), Name: target, IP: ev.IP, Client: ev.Client, Actor: orElse(ev.Name, who), Detail: grantText(n, what)})
			return
		}
	}
	c.s.Events = append(c.s.Events, ev)
}

func grantText(event, what string) string {
	switch event {
	case "AddUserToGroup":
		return "was added to the group " + what
	case "PutUserPolicy", "PutRolePolicy":
		return "was given a policy of its own with administrator rights"
	}
	return "was given " + what[strings.LastIndex(what, "/")+1:]
}

// givesAdmin decides whether a change made somebody an administrator.
func (c *awsCollector) givesAdmin(event, what string) bool {
	switch event {
	case "PutUserPolicy", "PutRolePolicy":
		r := rights{sts: parsePolicy(what, "")}
		_, ok := r.admin(c.acc.Ref, c.partition)
		return ok || len(r.escalate(c.acc.Ref, c.partition)) > 0
	case "AddUserToGroup":
		for _, id := range c.s.Identities {
			for _, v := range id.AdminVia {
				if strings.HasSuffix(v, "group "+what) || strings.Contains(v, "(group "+what+")") {
					return true
				}
			}
		}
		return false
	case "CreateLoginProfile":
		return false
	}
	n := what[strings.LastIndex(what, "/")+1:]
	return n == "AdministratorAccess" || n == "IAMFullAccess" || n == "PowerUserAccess"
}

func (c *awsCollector) findName(name string) string {
	for _, i := range c.s.Identities {
		if i.Name == name {
			return i.ID
		}
	}
	return ""
}

func orTime(a, b time.Time) time.Time {
	if a.IsZero() {
		return b
	}
	return a
}
