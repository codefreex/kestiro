// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/rotate"
)

// awsReads are the only calls of the form-based AWS services that may leave.
// AssumeRole hands out the short-lived credentials of the read-only role, and
// GenerateCredentialReport makes AWS write a list for the reader; neither
// changes anything in the account.
var awsReads = map[string]bool{
	"GetCallerIdentity": true, "AssumeRole": true,
	"GetAccountSummary": true, "GetAccountPasswordPolicy": true, "GenerateCredentialReport": true, "GetCredentialReport": true,
	"GetAccountAuthorizationDetails": true, "ListVirtualMFADevices": true, "ListAccessKeys": true, "SimulatePrincipalPolicy": true,
	"DescribeRegions": true, "DescribeInstances": true, "DescribeSecurityGroups": true, "DescribeVolumes": true,
	"DescribeSnapshots": true, "DescribeFlowLogs": true, "DescribeVpcs": true, "GetEbsEncryptionByDefault": true,
	"DescribeDBInstances": true, "DescribeDBSnapshots": true, "DescribeDBSnapshotAttributes": true,
	"DescribeLoadBalancers": true, "DescribeTargetGroups": true, "DescribeTargetHealth": true,
}

// awsTargets are the reads of the JSON services.
var awsTargets = map[string]bool{
	"CloudTrail_20131101.DescribeTrails": true, "CloudTrail_20131101.GetTrailStatus": true, "CloudTrail_20131101.LookupEvents": true,
	"TrentService.ListKeys": true, "TrentService.DescribeKey": true, "TrentService.GetKeyRotationStatus": true,
	"secretsmanager.ListSecrets": true,
}

// awsPaths are the reads of the path-based services other than S3.
var awsPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/clusters(/[A-Za-z0-9_-]+)?$`),
	regexp.MustCompile(`^/2015-03-31/functions/?$`),
	regexp.MustCompile(`^/2021-10-31/functions/[^/]+/urls?$`),
	regexp.MustCompile(`^/v20180820/configuration/publicAccessBlock$`),
}

// s3Reads are the settings of a bucket that are read.
var s3Reads = []string{"location", "tagging", "acl", "policy", "policyStatus", "publicAccessBlock", "encryption", "logging", "versioning"}

type awsCall struct {
	service, region string
	object          bool // reads the content of one stored file, for the search for personal data
}

type awsCallKey struct{}

func awsAllow(sample bool) func(*http.Request, []byte) error {
	return func(req *http.Request, body []byte) error {
		c, _ := req.Context().Value(awsCallKey{}).(awsCall)
		switch {
		case c.service == "s3":
			if req.Method != http.MethodGet {
				return ErrNotARead
			}
			q := req.URL.Query()
			parts := strings.SplitN(strings.TrimPrefix(req.URL.Path, "/"), "/", 2)
			if len(parts) == 2 && parts[1] != "" {
				if c.object && sample && len(q) == 0 {
					return nil
				}
				return ErrNotARead
			}
			if len(q) == 0 {
				return nil // the list of buckets
			}
			for _, k := range s3Reads {
				if q.Has(k) {
					return nil
				}
			}
			if q.Get("list-type") == "2" && sample {
				return nil
			}
			return ErrNotARead
		case req.Method == http.MethodGet:
			for _, re := range awsPaths {
				if re.MatchString(req.URL.EscapedPath()) {
					return nil
				}
			}
			return ErrNotARead
		case req.Method == http.MethodPost && req.Header.Get("X-Amz-Target") != "":
			if awsTargets[req.Header.Get("X-Amz-Target")] {
				return nil
			}
			return ErrNotARead
		case req.Method == http.MethodPost && req.URL.Path == "/":
			f, err := url.ParseQuery(string(body))
			if err == nil && len(f["Action"]) == 1 && awsReads[f.Get("Action")] {
				return nil
			}
		}
		return ErrNotARead
	}
}

type awsCreds struct {
	id, secret, token string
	expires           time.Time
	source            string
}

// awsClient makes signed reads in one account.
type awsClient struct {
	*Client
	base      string // "" is AWS itself
	partition string
	home      string // region for calls that need any region
	acc       Account
	secret    string
	getenv    func(string) string
	now       func() time.Time

	mu    sync.Mutex
	creds awsCreds
}

func newAWS(a Account, secret string, o Options) (*awsClient, error) {
	x := &awsClient{acc: a, secret: secret, getenv: o.getenv(), now: o.now(), partition: "aws", home: "us-east-1"}
	if len(a.Config.Regions) > 0 {
		x.home = a.Config.Regions[0]
	}
	if strings.HasPrefix(x.home, "us-gov-") {
		x.partition = "aws-us-gov"
	} else if strings.HasPrefix(x.home, "cn-") {
		x.partition = "aws-cn"
	}
	if a.Config.BaseURL != "" {
		b, err := checkBase(a.Config.BaseURL)
		if err != nil {
			return nil, err
		}
		x.base = b
	}
	x.Client = &Client{HTTP: o.http(), Allow: awsAllow(a.Config.SampleData), Sign: x.sign, Every: o.every(40)}
	return x, nil
}

// host is the address of a service in a region.
func (x *awsClient) host(service, region string) string {
	if x.base != "" {
		return x.base
	}
	suffix := "amazonaws.com"
	if x.partition == "aws-cn" {
		suffix = "amazonaws.com.cn"
	}
	switch service {
	case "iam":
		switch x.partition {
		case "aws-cn":
			return "https://iam.cn-north-1.amazonaws.com.cn"
		case "aws-us-gov":
			return "https://iam.us-gov.amazonaws.com"
		}
		return "https://iam.amazonaws.com"
	case "s3control":
		return "https://" + x.acc.Ref + ".s3-control." + region + "." + suffix
	}
	return "https://" + service + "." + region + "." + suffix
}

func (x *awsClient) sign(ctx context.Context, req *http.Request, body []byte) error {
	c, _ := ctx.Value(awsCallKey{}).(awsCall)
	cr, err := x.credentials(ctx)
	if err != nil {
		return err
	}
	if c.service == "s3" || c.service == "s3control" {
		sum := sha256.Sum256(body)
		req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	}
	signAWS(req, body, cr, c, x.now())
	return nil
}

func signAWS(req *http.Request, body []byte, cr awsCreds, c awsCall, now time.Time) {
	svc := c.service
	if svc == "s3control" {
		svc = "s3"
	}
	rotate.SignV4(req, body, cr.id, cr.secret, cr.token, c.region, svc, now)
}

func with(ctx context.Context, service, region string) context.Context {
	return context.WithValue(ctx, awsCallKey{}, awsCall{service: service, region: region})
}

// query calls a form-based service.
func (x *awsClient) query(ctx context.Context, service, region, version, action string, kv ...string) (*xn, error) {
	f := url.Values{"Action": {action}, "Version": {version}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	signRegion := region
	if service == "iam" {
		signRegion = map[string]string{"aws-cn": "cn-north-1", "aws-us-gov": "us-gov-west-1"}[x.partition]
		signRegion = orElse(signRegion, "us-east-1")
	}
	b, _, err := x.Do(with(ctx, service, signRegion), http.MethodPost, x.host(service, region)+"/",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(f.Encode()))
	if err != nil {
		return nil, err
	}
	n, err := parseXML(b)
	if err != nil {
		return nil, errors.New("the answer from AWS could not be read")
	}
	return n, nil
}

// target calls a JSON service.
func (x *awsClient) target(ctx context.Context, service, region, target string, in any) (jv, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return jv{}, err
	}
	b, _, err := x.Do(with(ctx, service, region), http.MethodPost, x.host(service, region)+"/",
		map[string]string{"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": target}, body)
	if err != nil {
		return jv{}, err
	}
	return parseJSON(b)
}

// rest calls a path-based JSON service.
func (x *awsClient) rest(ctx context.Context, service, region, path string) (jv, error) {
	b, _, err := x.Do(with(ctx, service, region), http.MethodGet, x.host(service, region)+path, nil, nil)
	if err != nil {
		return jv{}, err
	}
	return parseJSON(b)
}

// s3 reads a setting of a bucket. path is "" for the list of buckets.
func (x *awsClient) s3(ctx context.Context, region, bucket, query string) ([]byte, error) {
	u := x.host("s3", region) + "/"
	if bucket != "" {
		u += url.PathEscape(bucket)
	}
	if query != "" {
		u += "?" + query
	}
	b, _, err := x.Do(with(ctx, "s3", region), http.MethodGet, u, nil, nil)
	return b, err
}

func (x *awsClient) credentials(ctx context.Context) (awsCreds, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.creds.id != "" && (x.creds.expires.IsZero() || x.now().Before(x.creds.expires.Add(-2*time.Minute))) {
		return x.creds, nil
	}
	base, err := x.baseCreds(ctx)
	if err != nil {
		return awsCreds{}, err
	}
	if x.acc.Config.RoleARN == "" {
		x.creds = base
		return base, nil
	}
	cr, err := x.assume(ctx, base, x.acc.Config.RoleARN, x.acc.Config.ExternalID)
	if err != nil {
		return awsCreds{}, err
	}
	x.creds = cr
	return cr, nil
}

// assume exchanges credentials for the short-lived ones of the read-only role.
func (x *awsClient) assume(ctx context.Context, base awsCreds, role, external string) (awsCreds, error) {
	f := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {role}, "RoleSessionName": {"kestiro-read-only"}, "DurationSeconds": {"3600"}}
	if external != "" {
		f.Set("ExternalId", external)
	}
	body := []byte(f.Encode())
	c := &Client{HTTP: x.HTTP, Allow: awsAllow(false), Sign: func(_ context.Context, req *http.Request, body []byte) error {
		signAWS(req, body, base, awsCall{service: "sts", region: x.home}, x.now())
		return nil
	}}
	b, _, err := c.Do(with(ctx, "sts", x.home), http.MethodPost, x.host("sts", x.home)+"/", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, body)
	if err != nil {
		if s := statusOf(err); s == 403 || s == 400 {
			return awsCreds{}, fmt.Errorf("AWS did not let Kestiro use the role %s. Check that the role exists, that it trusts the identity you are signed in with, and that its external ID is the one Kestiro shows: %w", role, err)
		}
		return awsCreds{}, err
	}
	n, err := parseXML(b)
	if err != nil {
		return awsCreds{}, errors.New("the answer from AWS could not be read")
	}
	r := n.at("AssumeRoleResult/Credentials")
	if r.s("AccessKeyId") == "" {
		return awsCreds{}, errors.New("AWS returned no credentials for the role")
	}
	return awsCreds{id: r.s("AccessKeyId"), secret: r.s("SecretAccessKey"), token: r.s("SessionToken"), expires: parseTime(r.s("Expiration")), source: "role"}, nil
}

// baseCreds finds the person's own AWS sign-in on this computer, the way the
// AWS tools do.
func (x *awsClient) baseCreds(ctx context.Context) (awsCreds, error) {
	if x.secret != "" {
		id, sec, ok := strings.Cut(x.secret, "|")
		if !ok || id == "" || sec == "" {
			// Never fall back to another sign-in than the one that was given.
			return awsCreds{}, errors.New("the stored access key has no key ID or no secret key; give it again")
		}
		return awsCreds{id: id, secret: sec, source: "key store"}, nil
	}
	profile := x.acc.Config.Profile
	if profile == "" {
		if id, sec := x.getenv("AWS_ACCESS_KEY_ID"), x.getenv("AWS_SECRET_ACCESS_KEY"); id != "" && sec != "" {
			return awsCreds{id: id, secret: sec, token: x.getenv("AWS_SESSION_TOKEN"), source: "environment"}, nil
		}
		profile = orElse(x.getenv("AWS_PROFILE"), "default")
	}
	if cr, ok := x.fileCreds(profile); ok {
		return cr, nil
	}
	if cr, err := x.cliCreds(ctx, profile); err == nil {
		return cr, nil
	}
	return awsCreds{}, fmt.Errorf("no AWS sign-in was found on this computer for the profile %q. Sign in with the AWS command line (aws sso login or aws configure), or name another profile", profile)
}

func (x *awsClient) fileCreds(profile string) (awsCreds, bool) {
	home, _ := os.UserHomeDir()
	files := []struct{ path, section string }{
		{orElse(x.getenv("AWS_SHARED_CREDENTIALS_FILE"), filepath.Join(home, ".aws", "credentials")), profile},
		{orElse(x.getenv("AWS_CONFIG_FILE"), filepath.Join(home, ".aws", "config")), "profile " + profile},
	}
	for _, f := range files {
		sec := iniSection(f.path, f.section)
		if sec == nil && profile == "default" {
			sec = iniSection(f.path, "default")
		}
		if sec["aws_access_key_id"] != "" && sec["aws_secret_access_key"] != "" {
			return awsCreds{id: sec["aws_access_key_id"], secret: sec["aws_secret_access_key"], token: sec["aws_session_token"], source: "profile " + profile}, true
		}
	}
	return awsCreds{}, false
}

func iniSection(path, name string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out map[string]string
	in := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' {
			in = strings.TrimSpace(strings.Trim(l, "[]")) == name
			if in && out == nil {
				out = map[string]string{}
			}
			continue
		}
		if k, v, ok := strings.Cut(l, "="); in && ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

// cliCreds asks the AWS command line, which knows single sign-on and other
// ways to sign in.
func (x *awsClient) cliCreds(ctx context.Context, profile string) (awsCreds, error) {
	out, err := runTool(ctx, "aws", "configure", "export-credentials", "--profile", profile, "--format", "process")
	if err != nil {
		return awsCreds{}, err
	}
	v, err := parseJSON(out)
	if err != nil || v.s("AccessKeyId") == "" {
		return awsCreds{}, errors.New("the AWS command line gave no credentials")
	}
	return awsCreds{id: v.s("AccessKeyId"), secret: v.s("SecretAccessKey"), token: v.s("SessionToken"), expires: v.t("Expiration"), source: "profile " + profile}, nil
}

// runTool runs a vendor's own command line tool. Tests replace it.
var runTool = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	bin, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("%s is not installed", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s did not answer; are you signed in with it?", name)
	}
	return out, nil
}
