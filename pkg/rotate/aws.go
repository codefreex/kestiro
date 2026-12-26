// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// AWS rotates IAM user access keys: it creates a new key for the same IAM
// user, checks it, and after the stores are updated deactivates and deletes
// the old key, then confirms STS rejects it. By default the leaked key
// itself makes the IAM calls (users usually may manage their own keys);
// Options.AWSActor can name an administrator key instead.
type AWS struct {
	opts        Options
	replacement *Credential
}

func (a *AWS) Name() string    { return "aws" }
func (a *AWS) Label() string   { return "AWS" }
func (a *AWS) CanCreate() bool { return true }
func (a *AWS) APIRevoke() bool { return true }

func (a *AWS) iam() string { return base(a.opts.Endpoints.AWSIAM, "https://iam.amazonaws.com") }
func (a *AWS) sts() string { return base(a.opts.Endpoints.AWSSTS, "https://sts.amazonaws.com") }

type awsError struct {
	Code    string `xml:"Error>Code"`
	Message string `xml:"Error>Message"`
}

// query sends a signed Query API request (form-encoded POST).
func (a *AWS) query(ctx context.Context, endpoint, service string, cred Credential, params url.Values) (int, []byte, error) {
	body := params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	SignV4(req, []byte(body), cred.ID, cred.Value, "", "us-east-1", service, a.opts.now())
	code, b, err := httpDo(a.opts.client(), req)
	return code, b, err
}

func httpDo(hc *http.Client, req *http.Request) (int, []byte, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("could not reach %s", req.URL.Host)
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for len(buf) < 1<<20 {
		n, rerr := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if rerr != nil {
			break
		}
	}
	return resp.StatusCode, buf, nil
}

var errCodeRe = regexp.MustCompile(`<Code>([A-Za-z.]{1,80})</Code>`)

func awsErr(b []byte) awsError {
	var e awsError
	_ = xml.Unmarshal(b, &e)
	if e.Code == "" { // some servers put it one level deeper
		if m := errCodeRe.FindSubmatch(b); m != nil {
			e.Code = string(m[1])
		}
	}
	return e
}

// Check calls STS GetCallerIdentity with the key.
func (a *AWS) Check(ctx context.Context, c Credential) (Status, error) {
	if c.ID == "" || c.Value == "" {
		return Status{}, fmt.Errorf("an AWS check needs both the access key ID and the secret access key")
	}
	code, b, err := a.query(ctx, a.sts(), "sts", c, url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}})
	if err != nil {
		return Status{}, err
	}
	if code == http.StatusOK {
		var r struct {
			Arn     string `xml:"GetCallerIdentityResult>Arn"`
			Account string `xml:"GetCallerIdentityResult>Account"`
		}
		_ = xml.Unmarshal(b, &r)
		return Status{Live: true, Account: r.Arn, Detail: "AWS accepted the key", HTTPStatus: code}, nil
	}
	e := awsErr(b)
	switch e.Code {
	case "InvalidClientTokenId", "ExpiredToken":
		// The key ID is unknown, deactivated or deleted.
		return Status{Live: false, Detail: "AWS rejected the key (" + e.Code + ")", HTTPStatus: code}, nil
	case "AccessDenied":
		// GetCallerIdentity is never denied by policy, except an explicit
		// deny on the whole key; treat it as working.
		return Status{Live: true, Detail: "AWS knows the key but denied the request", HTTPStatus: code}, nil
	case "SignatureDoesNotMatch":
		// The key ID exists but the secret paired with it is not its secret
		// (for example the wrong line of a file with several keys). That
		// says nothing about whether the key works, so it is never read as
		// "rejected": a live key would otherwise be reported dead.
		return Status{}, fmt.Errorf("the secret access key does not belong to the access key ID %s, so AWS could not say whether the key works", c.ID)
	}
	return Status{}, fmt.Errorf("AWS answered %d %s", code, e.Code)
}

// userName finds the IAM user that owns c.
func (a *AWS) userName(ctx context.Context, c Credential) (string, error) {
	if c.Owner != "" {
		return c.Owner, nil
	}
	st, err := a.Check(ctx, c)
	if err != nil {
		return "", err
	}
	if !st.Live {
		return "", fmt.Errorf("the key no longer works, so its owner cannot be looked up")
	}
	arn := st.Account
	i := strings.Index(arn, ":user/")
	if i < 0 {
		if strings.HasSuffix(arn, ":root") {
			return "", fmt.Errorf("this is the account's root key; rotate it in the AWS console and stop using root keys")
		}
		return "", fmt.Errorf("this key does not belong to an IAM user (%s)", arn)
	}
	name := arn[i+len(":user/"):]
	if j := strings.LastIndex(name, "/"); j >= 0 {
		name = name[j+1:]
	}
	return name, nil
}

func (a *AWS) actor(fallback Credential) Credential {
	if a.opts.AWSActor != nil && a.opts.AWSActor.ID != "" {
		return *a.opts.AWSActor
	}
	return fallback
}

// Create calls IAM CreateAccessKey for the old key's user.
func (a *AWS) Create(ctx context.Context, old Credential) (Credential, error) {
	user, err := a.userName(ctx, old)
	if err != nil {
		return Credential{}, err
	}
	code, b, err := a.query(ctx, a.iam(), "iam", a.actor(old), url.Values{"Action": {"CreateAccessKey"}, "Version": {"2010-05-08"}, "UserName": {user}})
	if err != nil {
		return Credential{}, err
	}
	if code != http.StatusOK {
		e := awsErr(b)
		if e.Code == "LimitExceeded" {
			return Credential{}, fmt.Errorf("the IAM user %s already has two access keys; delete an unused one first", user)
		}
		return Credential{}, fmt.Errorf("AWS refused to create a key (%d %s)", code, e.Code)
	}
	var r struct {
		ID     string `xml:"CreateAccessKeyResult>AccessKey>AccessKeyId"`
		Secret string `xml:"CreateAccessKeyResult>AccessKey>SecretAccessKey"`
		User   string `xml:"CreateAccessKeyResult>AccessKey>UserName"`
	}
	if err := xml.Unmarshal(b, &r); err != nil || r.ID == "" || r.Secret == "" {
		return Credential{}, fmt.Errorf("AWS sent an answer Kestiro could not read")
	}
	return Credential{Provider: "aws", Kind: old.Kind, ID: r.ID, Value: r.Secret, Owner: user}, nil
}

func (a *AWS) CreateHelp(Credential) string {
	return "Create a new access key for the same IAM user in the AWS console, then pass it with --new-from-env <VARIABLE>"
}

// Revoke deactivates, then deletes, the old key. The new key (or the
// administrator key) makes the calls, since the old one is going away.
func (a *AWS) Revoke(ctx context.Context, old Credential) error {
	user := old.Owner
	if user == "" {
		var err error
		if user, err = a.userName(ctx, old); err != nil {
			return err
		}
	}
	actor := a.actor(old)
	if a.opts.AWSActor == nil && a.replacement != nil {
		actor = *a.replacement
	}
	for _, action := range []url.Values{
		{"Action": {"UpdateAccessKey"}, "Version": {"2010-05-08"}, "UserName": {user}, "AccessKeyId": {old.ID}, "Status": {"Inactive"}},
		{"Action": {"DeleteAccessKey"}, "Version": {"2010-05-08"}, "UserName": {user}, "AccessKeyId": {old.ID}},
	} {
		code, b, err := a.query(ctx, a.iam(), "iam", actor, action)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			e := awsErr(b)
			if e.Code == "NoSuchEntity" {
				return nil // already gone
			}
			return fmt.Errorf("AWS refused %s (%d %s)", action.Get("Action"), code, e.Code)
		}
	}
	return nil
}

func (a *AWS) RevokeHelp(old Credential) string {
	return "Deactivate and delete the old access key " + old.Masked() + " in the AWS console (IAM, Users, Security credentials)."
}

// Undo deletes a replacement that was never put into use.
func (a *AWS) Undo(ctx context.Context, created Credential) error {
	actor := a.actor(created)
	code, b, err := a.query(ctx, a.iam(), "iam", actor, url.Values{"Action": {"DeleteAccessKey"}, "Version": {"2010-05-08"},
		"UserName": {created.Owner}, "AccessKeyId": {created.ID}})
	if err != nil {
		return err
	}
	if code != http.StatusOK && awsErr(b).Code != "NoSuchEntity" {
		return fmt.Errorf("AWS answered %d", code)
	}
	return nil
}

// UseReplacement tells the adapter which key to use for the IAM calls that
// revoke the old one (called by the engine after Create).
func (a *AWS) UseReplacement(c Credential) { a.replacement = &c }

// SignV4 signs req with AWS Signature Version 4. body is the exact request
// body. It sets X-Amz-Date, Host, X-Amz-Security-Token (when token is set)
// and Authorization.
func SignV4(req *http.Request, body []byte, keyID, secret, token, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	if token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	}
	host := req.URL.Host
	req.Host = host

	// Canonical headers: host plus every x-amz-* and content-type header.
	hdr := map[string]string{"host": host}
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			hdr[lk] = strings.Join(strings.Fields(strings.Join(vs, ",")), " ")
		}
	}
	names := make([]string, 0, len(hdr))
	for k := range hdr {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, k := range names {
		ch.WriteString(k + ":" + hdr[k] + "\n")
	}
	signed := strings.Join(names, ";")

	uri := req.URL.EscapedPath()
	if uri == "" {
		uri = "/"
	}
	payload := sha256.Sum256(body)
	canonical := strings.Join([]string{req.Method, uri, canonicalQuery(req.URL.Query()), ch.String(), signed, hex.EncodeToString(payload[:])}, "\n")
	crHash := sha256.Sum256([]byte(canonical))
	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(crHash[:])

	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keyID+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

// awsEscape is RFC 3986 percent-encoding (spaces as %20, ~ unescaped).
func awsEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
