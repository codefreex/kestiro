// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

// One set of checks reads cloud resources from CloudFormation and CDK output,
// ARM and Bicep, Terraform files and plans, and Pulumi programs and output.
// They name the same settings in different spelling (PubliclyAccessible,
// publicly_accessible, publiclyAccessible), so names are compared without
// case and separators.

func cfn(typ, props string) string {
	return "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Thing:\n    Type: " + typ + "\n    Properties:\n      " + strings.ReplaceAll(props, "\n", "\n      ") + "\n"
}

func bicep(typ, props string) string {
	return "resource thing '" + typ + "@2023-05-01' = {\n  name: 'thing'\n  properties: {\n    " + strings.ReplaceAll(props, "\n", "\n    ") + "\n  }\n}\n"
}

const (
	cfnFile   = "infra/stack.yaml"
	bicepFile = "infra/main.bicep"
)

var (
	rCloudPublicStorage = cfgRule("config.cloud-public-storage", "CWE-732", core.SevHigh, true,
		"Cloud storage is open to the public",
		"A storage bucket or container is readable (or writable) by anyone, or the setting that blocks public access is switched off.",
		"Remove the public access and keep the block on public access switched on. Serve public files through a CDN with access to one private bucket.",
		cvssNetHigh, cfnFile, cfn("AWS::S3::Bucket", "AccessControl: PublicRead"), cfn("AWS::S3::Bucket", "AccessControl: Private"))
	rCloudOpenFirewall = cfgRule("config.cloud-open-firewall", "CWE-284", core.SevHigh, true,
		"Firewall open to the whole internet",
		"A firewall rule lets any address on the internet reach a management or database port, or every port.",
		"Allow only the addresses that need access, or use a VPN, a bastion or the provider's session service.",
		cvssNetHigh, cfnFile,
		cfn("AWS::EC2::SecurityGroup", "SecurityGroupIngress:\n  - IpProtocol: tcp\n    FromPort: 22\n    ToPort: 22\n    CidrIp: 0.0.0.0/0"),
		cfn("AWS::EC2::SecurityGroup", "SecurityGroupIngress:\n  - IpProtocol: tcp\n    FromPort: 443\n    ToPort: 443\n    CidrIp: 0.0.0.0/0"))
	rCloudPublicDB = cfgRule("config.cloud-public-database", "CWE-668", core.SevHigh, true,
		"Cloud database reachable from the internet",
		"The database has a public address, or accepts connections from every address. A leaked or guessed password is then enough to get in.",
		"Keep the database in a private network and connect through the application or a VPN.",
		cvssNetHigh, cfnFile, cfn("AWS::RDS::DBInstance", "PubliclyAccessible: true"), cfn("AWS::RDS::DBInstance", "PubliclyAccessible: false"))
	rCloudUnencrypted = cfgRule("config.cloud-unencrypted-storage", "CWE-311", core.SevMedium, true,
		"Cloud storage without encryption",
		"Encryption at rest is switched off for this disk, database or cache, so a copied disk or backup can be read.",
		"Switch encryption on. For an existing database or disk this usually needs a copy from an encrypted snapshot.",
		cvssLocalLow, cfnFile, cfn("AWS::RDS::DBInstance", "StorageEncrypted: false"), cfn("AWS::RDS::DBInstance", "StorageEncrypted: true"))
	rCloudSecret = cfgRule("config.cloud-secret-in-template", "CWE-798", core.SevHigh, true,
		"Secret written into an infrastructure template",
		"A password, key or token has its value in the template. Everyone who can read the repository or the deployment history can see it.",
		"Keep the value in a secret store and refer to it, then change the secret that was exposed.",
		cvssSecret, cfnFile, cfn("AWS::RDS::DBInstance", "MasterUserPassword: Tr0ub4dor-and-3"), cfn("AWS::RDS::DBInstance", "MasterUserPassword: '{{resolve:secretsmanager:db:SecretString:password}}'"))
	rCloudSecretParam = cfgRule("config.cloud-secret-parameter-visible", "CWE-532", core.SevMedium, true,
		"Password parameter is shown in the deployment history",
		"A template parameter for a password or key is an ordinary text, so its value is stored in clear in the deployment history and shown in the cloud console.",
		"CloudFormation: set NoEcho: true. Bicep: put @secure() above the parameter. ARM: use the type securestring.",
		cvssInfoLeak, bicepFile, "param adminPassword string\n", "@secure()\nparam adminPassword string\n")
	rCloudWildcard = cfgRule("config.cloud-wildcard-permissions", "CWE-269", core.SevHigh, true,
		"Cloud permissions allow everything",
		"A policy allows every action, or lets any account take on a role. Whoever gets hold of these permissions controls the account.",
		"List only the actions, resources and accounts that are needed.",
		cvssNetHigh, cfnFile,
		cfn("AWS::IAM::Policy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Action: '*'\n      Resource: '*'"),
		cfn("AWS::IAM::Policy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Action: s3:GetObject\n      Resource: arn:aws:s3:::acme-files/*"))
	rCloudOpenPolicy = cfgRule("config.cloud-policy-open-to-everyone", "CWE-732", core.SevHigh, true,
		"Access policy lets everyone in",
		"The policy of this queue, topic, key, function or registry allows any account in the world, without a condition.",
		"Name the accounts or services that need access, or add a condition such as aws:SourceArn.",
		cvssNetHigh, cfnFile,
		cfn("AWS::SQS::QueuePolicy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Principal: '*'\n      Action: sqs:SendMessage\n      Resource: '*'"),
		cfn("AWS::SQS::QueuePolicy", "PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Principal: '*'\n      Action: sqs:SendMessage\n      Resource: '*'\n      Condition:\n        ArnEquals:\n          aws:SourceArn: arn:aws:sns:eu-west-1:111122223333:orders"))
	rCloudHTTP = cfgRule("config.cloud-plain-http", "CWE-319", core.SevMedium, true,
		"Cloud service accepts unencrypted traffic",
		"The service answers over plain HTTP without sending visitors to HTTPS, so passwords and data can be read or changed on the way.",
		"Allow HTTPS only, and redirect HTTP to HTTPS.",
		cvssNetMedium, bicepFile, bicep("Microsoft.Storage/storageAccounts", "supportsHttpsTrafficOnly: false"), bicep("Microsoft.Storage/storageAccounts", "supportsHttpsTrafficOnly: true"))
	rCloudTLS = cfgRule("config.cloud-old-tls", "CWE-326", core.SevMedium, true,
		"Cloud service accepts old TLS versions",
		"TLS 1.0 and 1.1 (or SSL 3) are allowed. They have known weaknesses and are refused by current browsers.",
		"Require TLS 1.2 or newer.",
		cvssNetMedium, bicepFile, bicep("Microsoft.Storage/storageAccounts", "minimumTlsVersion: 'TLS1_0'"), bicep("Microsoft.Storage/storageAccounts", "minimumTlsVersion: 'TLS1_2'"))
	rCloudOpenFunction = cfgRule("config.cloud-function-without-sign-in", "CWE-306", core.SevMedium, false,
		"Cloud function or API can be called without signing in",
		"Anyone who knows the address can call this function or API method. That may be intended for a public website, but not for an internal one.",
		"Require IAM or an authorizer, or check the caller in the code. If it is meant to be public, limit how often it can be called.",
		cvssNetMedium, cfnFile, cfn("AWS::Lambda::Url", "AuthType: NONE\nTargetFunctionArn: !Ref Fn"), cfn("AWS::Lambda::Url", "AuthType: AWS_IAM\nTargetFunctionArn: !Ref Fn"))
	rCloudMetadata = cfgRule("config.cloud-instance-metadata-v1", "CWE-918", core.SevMedium, true,
		"Server allows the old metadata service",
		"The server answers version 1 of the metadata service, which needs no session. A request-forgery flaw in any program on it can then read the server's cloud keys.",
		"Set HttpTokens to required (IMDSv2).",
		cvssNetMedium, cfnFile, cfn("AWS::EC2::Instance", "MetadataOptions:\n  HttpTokens: optional"), cfn("AWS::EC2::Instance", "MetadataOptions:\n  HttpTokens: required"))
	rCloudNoLog = cfgRule("config.cloud-audit-log-off", "CWE-778", core.SevMedium, true,
		"Cloud audit log is switched off",
		"The audit trail does not record, or changes to its files cannot be noticed. After an attack there is no record of what was done.",
		"Switch logging and log file validation on.",
		cvssLocalLow, cfnFile, cfn("AWS::CloudTrail::Trail", "IsLogging: false\nS3BucketName: logs"), cfn("AWS::CloudTrail::Trail", "IsLogging: true\nS3BucketName: logs"))
	rCloudKeyRotation = cfgRule("config.cloud-key-rotation-off", "CWE-324", core.SevLow, true,
		"Encryption key is never renewed",
		"Automatic renewal of this key is switched off, so one leaked key stays useful for ever.",
		"Set EnableKeyRotation to true.",
		cvssLocalLow, cfnFile, cfn("AWS::KMS::Key", "EnableKeyRotation: false"), cfn("AWS::KMS::Key", "EnableKeyRotation: true"))
	rCloudCluster = cfgRule("config.cloud-cluster-open-to-internet", "CWE-668", core.SevMedium, true,
		"Kubernetes control plane reachable from the internet",
		"The cluster's management address accepts connections from every address, or uses the old access model without roles.",
		"Limit the allowed addresses or make the address private, and use role-based access.",
		cvssNetMedium, cfnFile, cfn("AWS::EKS::Cluster", "ResourcesVpcConfig:\n  PublicAccessCidrs:\n    - 0.0.0.0/0"), cfn("AWS::EKS::Cluster", "ResourcesVpcConfig:\n  PublicAccessCidrs:\n    - 203.0.113.0/24"))
	rCloudPrivileged = cfgRule("config.cloud-privileged-container", "CWE-250", core.SevHigh, true,
		"Cloud container runs privileged",
		"The container has full access to the machine it runs on. A flaw in the application then gives an attacker that machine and the containers next to it.",
		"Remove Privileged, and add only the Linux capabilities the program needs.",
		cvssNetHigh, cfnFile, cfn("AWS::ECS::TaskDefinition", "ContainerDefinitions:\n  - Name: app\n    Image: acme/app:1.2\n    Privileged: true"), cfn("AWS::ECS::TaskDefinition", "ContainerDefinitions:\n  - Name: app\n    Image: acme/app:1.2\n    Privileged: false"))
)

func init() {
	register(rCloudPublicStorage, rCloudOpenFirewall, rCloudPublicDB, rCloudUnencrypted, rCloudSecret, rCloudSecretParam, rCloudWildcard, rCloudOpenPolicy,
		rCloudHTTP, rCloudTLS, rCloudOpenFunction, rCloudMetadata, rCloudNoLog, rCloudKeyRotation, rCloudCluster, rCloudPrivileged)
}

// plainName drops case and separators.
func plainName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 32
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			return r
		}
		return -1
	}, s)
}

// cloudRes is one resource of a template.
type cloudRes struct {
	typ, name string
	props     *yaml.Node
	terraform bool
}

type cloudCheck struct {
	where place
	hits  []Hit
}

func (c *cloudCheck) add(r *Rule, n *yaml.Node, title string, sev core.Severity) *Hit {
	file, line, text := c.where(n)
	c.hits = append(c.hits, Hit{Rule: r, File: file, Line: line, Snippet: text, Title: title, Severity: sev})
	return &c.hits[len(c.hits)-1]
}

func (c *cloudCheck) secret(n *yaml.Node, v string) {
	file, line, text := c.where(n)
	c.hits = append(c.hits, Hit{Rule: rCloudSecret, File: file, Line: line, Snippet: maskValue(text, v)})
}

// off and on read a no or yes in any of the languages.
func off(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && (strings.EqualFold(n.Value, "false") || strings.EqualFold(n.Value, "disabled") || strings.EqualFold(n.Value, "no"))
}

func on(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && (strings.EqualFold(n.Value, "true") || strings.EqualFold(n.Value, "enabled") || strings.EqualFold(n.Value, "yes"))
}

// values lists the plain values of a value or list.
func values(n *yaml.Node) []string {
	var out []string
	for _, s := range scalars(n) {
		out = append(out, s.Value)
	}
	return out
}

func anyAddress(n *yaml.Node, azure bool) bool {
	for _, v := range values(n) {
		switch strings.ToLower(v) {
		case "0.0.0.0/0", "::/0":
			return true
		case "*", "internet", "any", "0.0.0.0":
			if azure {
				return true
			}
		}
	}
	return false
}

var (
	oldTLSRe       = regexp.MustCompile(`(?i)^(?:TLS_?1_[01]|TLS1[01]|1\.[01]|TLSv1(?:\.1)?(?:_2016)?|SSLv3|ELBSecurityPolicy-(?:2015-05|2016-08|TLS-1-[01]-.*|FS-2018-06|FS-1-1-.*)|Policy-Min-TLS-1-0-.*|TLS_1_[01])$`)
	cloudNotSecret = regexp.MustCompile(`(?:name|arn|ids?|type|policy|required|ttl|length|url|uri|endpoint|validity|units?|source|path|version|expiration|file|ref|days|enabled|rotation|alias|spec|usage|format|algorithm|mode|status|description|prefix|suffix|header|scope|store|provider|issuer|audience|count|limit|output|location|region|username|user)$`)
	azureTypeRe    = regexp.MustCompile(`(?i)^(?:microsoft\.|azurerm_|azure)`)
	cloudRefRe     = regexp.MustCompile(`^(?:var|local|data|module|each|self|\w+)\.[\w.\[\]"*-]+$`)
)

// cloudSecret says whether a setting holds a secret as plain text.
func cloudSecret(name string, v *yaml.Node) bool {
	if v == nil || v.Kind != yaml.ScalarNode || strings.HasPrefix(v.Tag, "!") && !strings.HasPrefix(v.Tag, "!!") || v.Tag == "!!bool" || v.Tag == "!!int" {
		return false
	}
	val := v.Value
	if cloudNotSecret.MatchString(plainName(name)) || strings.HasPrefix(val, "[") || strings.HasPrefix(val, "arn:") || strings.HasPrefix(val, "alias/") || strings.ContainsAny(val, " ()\n") || strings.Contains(val, "::") {
		return false
	}
	if v.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) == 0 && cloudRefRe.MatchString(val) {
		return false // a reference
	}
	return literalSecret(name, val) && !looksLikeCode(val)
}

// cloudChecker looks at one resource.
type cloudChecker struct {
	*cloudCheck
	r              cloudRes
	typ            string
	azure, storage bool
}

func (c *cloudCheck) resource(r cloudRes) {
	if r.props == nil {
		return
	}
	cc := &cloudChecker{cloudCheck: c, r: r, typ: plainName(r.typ), azure: azureTypeRe.MatchString(r.typ)}
	cc.storage = cc.has("s3", "bucket", "storage", "blob", "spaces")
	cc.walk(r.props, "", 0)
}

// has says whether the type of the resource contains one of the words.
func (c *cloudChecker) has(words ...string) bool {
	for _, w := range words {
		if strings.Contains(c.typ, w) {
			return true
		}
	}
	return false
}

func (c *cloudChecker) named(s string) string {
	if c.r.name == "" {
		return s
	}
	return clipTitle(s + ": " + c.r.name)
}

func (c *cloudChecker) walk(n *yaml.Node, parent string, depth int) {
	if n == nil || depth > 40 {
		return
	}
	if n.Kind == yaml.SequenceNode {
		for _, it := range n.Content {
			c.walk(it, parent, depth+1)
		}
		return
	}
	if n.Kind != yaml.MappingNode {
		return
	}
	at := map[string]*yaml.Node{}
	eachPair(n, func(k, v *yaml.Node) { at[plainName(k.Value)] = v })
	c.statement(at)
	c.firewall(at, parent)
	if start, end := at["startipaddress"], at["endipaddress"]; start != nil && end != nil && start.Value == "0.0.0.0" && end.Value == "255.255.255.255" {
		c.add(rCloudPublicDB, end, c.named("Database accepts connections from every address"), "")
	}
	eachPair(n, func(k, v *yaml.Node) {
		key := plainName(k.Value)
		c.setting(key, k, v, at)
		if cloudSecret(k.Value, v) {
			c.secret(v, v.Value)
		}
		c.walk(v, key, depth+1)
	})
	// A listener on plain HTTP that does not send visitors to HTTPS.
	if p := at["protocol"]; p != nil && c.has("listener") && !c.has("rule") && p.Value == "HTTP" && !nodeHasFold(n, "redirect") && at["port"] != nil {
		c.add(rCloudHTTP, p, c.named("Load balancer serves plain HTTP"), "").Label = core.LabelLead
	}
}

// setting checks one named value.
func (c *cloudChecker) setting(key string, k, v *yaml.Node, at map[string]*yaml.Node) {
	val := strings.ToLower(v.Value)
	switch key {
	case "acl", "accesscontrol", "predefinedacl", "cannedacl":
		if p := plainName(val); c.storage && (p == "publicread" || p == "publicreadwrite") {
			c.add(rCloudPublicStorage, k, "", "")
		}
	case "blockpublicacls", "blockpublicpolicy", "ignorepublicacls", "restrictpublicbuckets":
		if off(v) {
			c.add(rCloudPublicStorage, k, c.named("Block on public access is switched off"), core.SevMedium)
		}
	case "allowblobpublicaccess", "allownesteditemstobepublic":
		if on(v) {
			c.add(rCloudPublicStorage, k, c.named("Storage account allows public containers"), core.SevMedium)
		}
	case "publicaccess", "containeraccesstype":
		if c.storage && (val == "blob" || val == "container") {
			c.add(rCloudPublicStorage, k, "", "")
		}
	case "member", "members":
		for _, m := range scalars(v) {
			if m.Value != "allUsers" && m.Value != "allAuthenticatedUsers" {
				continue
			}
			switch {
			case c.storage:
				c.add(rCloudPublicStorage, m, "", "")
			case c.has("function", "run", "endpoint"):
				c.add(rCloudOpenFunction, m, "", "")
			default:
				c.add(rCloudOpenPolicy, m, "", "")
			}
		}
	case "publiclyaccessible":
		if on(v) {
			c.add(rCloudPublicDB, k, "", "")
		}
	case "authorizednetworks":
		if c.has("sql", "database") && nodeHasFold(v, "0.0.0.0/0") {
			c.add(rCloudPublicDB, k, c.named("Database accepts connections from every address"), "")
		}
	case "storageencrypted", "encrypted", "atrestencryptionenabled", "encryptionatrestenabled":
		if off(v) {
			c.add(rCloudUnencrypted, k, "", "")
		}
	case "encryptionatrestoptions", "encryptatrest":
		for _, name := range []string{"Enabled", "enabled"} {
			if e := yget(v, name); off(e) {
				c.add(rCloudUnencrypted, e, "", "")
			}
		}
	case "supportshttpstrafficonly", "enablehttpstrafficonly", "httpstrafficonlyenabled", "httpsonly", "enforcehttps":
		if off(v) {
			c.add(rCloudHTTP, k, "", "")
		}
	case "viewerprotocolpolicy":
		if val == "allow-all" {
			c.add(rCloudHTTP, k, c.named("Website can be opened over plain HTTP"), "")
		}
	case "minimumtlsversion", "mintlsversion", "minimumprotocolversion", "sslpolicy", "tlssecuritypolicy", "securitypolicy", "tlspolicy", "minimaltlsversion":
		if v.Kind == yaml.ScalarNode && oldTLSRe.MatchString(v.Value) {
			c.add(rCloudTLS, k, "", "")
		}
	case "authtype", "authorizationtype", "authorization":
		if val != "none" {
			return
		}
		if c.has("lambdaurl", "functionurl", "serverlessfunction") {
			c.add(rCloudOpenFunction, k, "", "")
		} else if c.has("apigatewaymethod") && !strings.EqualFold(yvalue(at["httpmethod"]), "OPTIONS") && !on(at["apikeyrequired"]) {
			c.add(rCloudOpenFunction, k, "", core.SevLow)
		}
	case "httptokens":
		if val == "optional" {
			c.add(rCloudMetadata, k, "", "")
		}
	case "islogging", "enablelogging":
		if off(v) && c.has("trail") {
			c.add(rCloudNoLog, k, "", "")
		}
	case "enablelogfilevalidation":
		if off(v) {
			c.add(rCloudNoLog, k, "Changes to the audit log files cannot be noticed", core.SevLow)
		}
	case "enablekeyrotation":
		if off(v) {
			c.add(rCloudKeyRotation, k, "", "")
		}
	case "publicaccesscidrs":
		if anyAddress(v, false) {
			c.add(rCloudCluster, k, "", "")
		}
	case "enablelegacyabac":
		if on(v) {
			c.add(rCloudCluster, k, c.named("Cluster uses the old access model without roles"), core.SevHigh)
		}
	case "privileged":
		if on(v) && c.has("taskdefinition", "jobdefinition", "container") {
			c.add(rCloudPrivileged, k, "", "")
		}
	}
}

func nodeHasFold(n *yaml.Node, v string) bool {
	if n == nil {
		return false
	}
	if n.Kind == yaml.ScalarNode {
		return strings.EqualFold(n.Value, v)
	}
	for _, c := range n.Content {
		if nodeHasFold(c, v) {
			return true
		}
	}
	return false
}

func first(at map[string]*yaml.Node, names ...string) *yaml.Node {
	for _, n := range names {
		if v := at[n]; v != nil {
			return v
		}
	}
	return nil
}

// statement checks one statement of an access policy.
func (c *cloudChecker) statement(at map[string]*yaml.Node) {
	actions, principal, resources := first(at, "action", "actions"), first(at, "principal", "principals"), first(at, "resource", "resources")
	if effect := at["effect"]; effect != nil {
		if !strings.EqualFold(effect.Value, "Allow") {
			return
		}
	} else if !c.r.terraform || !c.has("policydocument") || actions == nil && at["notactions"] == nil {
		return // Terraform statements allow when they do not say
	}
	allRes := slices.Contains(values(resources), "*")
	conditional := first(at, "condition", "conditions") != nil
	if principal == nil {
		for _, a := range scalars(actions) {
			if a.Value == "*" && (allRes || resources == nil) {
				c.add(rCloudWildcard, a, "", "")
			} else if a.Value == "iam:*" && allRes {
				c.add(rCloudWildcard, a, "Policy allows every change to users and permissions", "")
			}
		}
		if na := first(at, "notaction", "notactions"); na != nil && allRes && !conditional {
			c.add(rCloudWildcard, na, "Policy allows everything except a short list", core.SevMedium)
		}
		return
	}
	if conditional {
		return
	}
	everyone := principal.Value == "*"
	eachPair(principal, func(k, v *yaml.Node) {
		if n := plainName(k.Value); (n == "aws" || n == "identifiers") && slices.Contains(values(v), "*") {
			everyone = true
		}
	})
	switch {
	case !everyone:
	case c.has("role") || slices.Contains(values(actions), "sts:AssumeRole"):
		c.add(rCloudWildcard, principal, "Any account in the world can take on this role", "")
	case c.storage:
		c.add(rCloudPublicStorage, principal, "Bucket policy lets everyone in", "")
	default:
		c.add(rCloudOpenPolicy, principal, "", "")
	}
}

// firewall checks one firewall rule.
func (c *cloudChecker) firewall(at map[string]*yaml.Node, parent string) {
	if !c.has("securitygroup", "firewall", "networksecurity", "securityrule") || strings.Contains(parent, "egress") || c.has("egress") {
		return
	}
	if c.r.terraform && (strings.HasPrefix(c.typ, "awssecuritygroup") || c.typ == "awsvpcsecuritygroupingressrule" || c.typ == "googlecomputefirewall") {
		return // terraformHits
	}
	if d := strings.ToLower(yvalue(at["direction"])); d == "outbound" || d == "egress" || strings.EqualFold(yvalue(at["access"]), "Deny") || strings.EqualFold(yvalue(at["type"]), "egress") {
		return
	}
	var from *yaml.Node
	for _, k := range []string{"cidrip", "cidripv6", "cidrblocks", "ipv6cidrblocks", "cidripv4", "sourceranges", "sourceaddressprefix", "sourceaddressprefixes"} {
		if v := at[k]; v != nil && anyAddress(v, c.azure) {
			from = v
		}
	}
	if from == nil {
		return
	}
	proto := strings.ToLower(yvalue(at["ipprotocol"]) + yvalue(at["protocol"]))
	all, name := proto == "-1" || proto == "all", ""
	port := func(s string) {
		if s == "*" {
			all = true
			return
		}
		a, b, ok := strings.Cut(s, "-")
		x, err := strconv.Atoi(strings.TrimSpace(a))
		y := x
		if err == nil && ok {
			y, err = strconv.Atoi(strings.TrimSpace(b))
		}
		if err != nil {
			return
		}
		all = all || x <= 0 && y >= 65535
		for _, sp := range sensitivePorts {
			if sp >= x && sp <= y && name == "" {
				name = strconv.Itoa(sp)
			}
		}
	}
	if f, t := at["fromport"], at["toport"]; f != nil && !strings.HasPrefix(f.Value, "-") {
		if t == nil {
			t = f
		}
		port(f.Value + "-" + t.Value)
	}
	for _, k := range []string{"destinationportrange", "destinationportranges", "portrange", "ports"} {
		for _, v := range values(at[k]) {
			port(v)
		}
	}
	if al := first(at, "allow", "allowed", "allows"); al != nil { // Google
		items := []*yaml.Node{al}
		if al.Kind == yaml.SequenceNode {
			items = al.Content
		}
		for _, it := range items {
			if it.Kind != yaml.MappingNode {
				continue
			}
			ps := yget(it, "ports")
			if p := strings.ToLower(yvalue(yget(it, "protocol")) + yvalue(yget(it, "IPProtocol"))); ps == nil && (p == "all" || p == "tcp") {
				all = true
			}
			for _, v := range values(ps) {
				port(v)
			}
		}
	}
	switch {
	case all && proto != "icmp":
		c.add(rCloudOpenFirewall, from, "Firewall open to the whole internet on all ports", "")
	case name != "":
		c.add(rCloudOpenFirewall, from, "Firewall open to the whole internet on port "+name, "")
	}
}

func eachPair(n *yaml.Node, f func(k, v *yaml.Node)) {
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			f(n.Content[i], n.Content[i+1])
		}
	}
}
