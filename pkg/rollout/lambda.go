// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Lambda moves traffic between two versions behind an alias of an AWS Lambda
// function.
// https://docs.aws.amazon.com/lambda/latest/api/API_UpdateAlias.html
type Lambda struct {
	Region, Function, Alias, Version string
	Public                           string
	MaxErrors                        float64 // for the errors that CloudWatch counts
	API                              *api

	cloudwatch string
	keys       AWSKeys
	old, rev   string
	since      time.Time
}

// AWSKeys sign requests to AWS.
type AWSKeys struct{ ID, Secret, Session string }

// NewLambda needs keys that may use lambda:GetAlias, lambda:UpdateAlias,
// lambda:GetFunctionConfiguration and cloudwatch:GetMetricStatistics.
func NewLambda(keys AWSKeys, region, function, alias, version, public string) (*Lambda, error) {
	if keys.ID == "" || keys.Secret == "" {
		return nil, errors.New("AWS keys are needed")
	}
	if region == "" || strings.Trim(region, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return nil, errors.New("name the AWS region, for example eu-central-1")
	}
	l := &Lambda{Region: region, Function: function, Alias: alias, Version: version, Public: public, MaxErrors: 0.01, keys: keys,
		cloudwatch: "https://monitoring." + region + ".amazonaws.com"}
	l.API = &api{platform: "AWS Lambda", base: "https://lambda." + region + ".amazonaws.com", header: http.Header{}, client: &http.Client{Timeout: 30 * time.Second},
		sign: func(r *http.Request, body []byte) error {
			signAWS(r, body, keys, region, "lambda", time.Now())
			return nil
		}}
	return l, nil
}

type lambdaAlias struct {
	Version string `json:"FunctionVersion"`
	Rev     string `json:"RevisionId"`
	Routing *struct {
		Weights map[string]float64 `json:"AdditionalVersionWeights"`
	} `json:"RoutingConfig"`
}

// Name implements Target.
func (l *Lambda) Name() string { return "Lambda function " + l.Function + ":" + l.Alias }

func (l *Lambda) path() string {
	return "/2015-03-31/functions/" + url.PathEscape(l.Function) + "/aliases/" + url.PathEscape(l.Alias)
}

func (l *Lambda) alias(ctx context.Context) (a lambdaAlias, err error) {
	return a, l.API.do(ctx, http.MethodGet, l.path(), nil, &a)
}

// Versions implements Target.
func (l *Lambda) Versions(ctx context.Context) (string, string, error) {
	if l.Version == "" || strings.Trim(l.Version, "0123456789") != "" {
		return "", "", errors.New("name the number of a published version")
	}
	a, err := l.alias(ctx)
	if err != nil {
		return "", "", err
	}
	if a.Version == "$LATEST" {
		return "", "", errors.New("the alias points to $LATEST, which cannot share traffic. Point it to a published version first")
	}
	if a.Routing != nil && len(a.Routing.Weights) > 0 {
		return "", "", errors.New("traffic is already split between two versions; finish or end that first")
	}
	l.old, l.rev = a.Version, a.Rev
	return a.Version, l.Version, nil
}

// Shares implements Target.
func (l *Lambda) Shares(want []int) []int { return steps(want) }

// Start implements Target.
func (l *Lambda) Start(context.Context) error { return nil }

func (l *Lambda) set(ctx context.Context, version string, weights map[string]float64, rev string) error {
	in := map[string]any{"FunctionVersion": version, "RoutingConfig": map[string]any{"AdditionalVersionWeights": weights}, "Description": "Kestiro rollout"}
	if rev != "" {
		in["RevisionId"] = rev
	}
	var a lambdaAlias
	if err := l.API.do(ctx, http.MethodPut, l.path(), in, &a); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusPreconditionFailed {
			return errors.New("somebody else has changed the alias in the meantime")
		}
		return err
	}
	l.rev = a.Rev
	return nil
}

// Shift implements Target.
func (l *Lambda) Shift(ctx context.Context, percent int) error {
	if l.since.IsZero() {
		l.since = time.Now()
	}
	if percent >= 100 {
		return l.set(ctx, l.Version, map[string]float64{}, l.rev)
	}
	return l.set(ctx, l.old, map[string]float64{l.Version: float64(percent) / 100}, l.rev)
}

// Healthy implements Target with the state of the version and the errors that
// AWS counts for it. The counts arrive about a minute late.
func (l *Lambda) Healthy(ctx context.Context) error {
	var c struct {
		State  string `json:"State"`
		Reason string `json:"StateReason"`
	}
	if err := l.API.do(ctx, http.MethodGet, "/2015-03-31/functions/"+url.PathEscape(l.Function)+"/configuration?Qualifier="+url.QueryEscape(l.Version), nil, &c); err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return err
		}
		return ErrNotReady
	}
	switch c.State {
	case "Failed":
		return fmt.Errorf("AWS reports the version as failed: %s", clip(c.Reason, 200))
	case "Pending":
		return ErrNotReady
	}
	if l.since.IsZero() {
		return nil
	}
	calls, err := l.count(ctx, "Invocations")
	if err != nil || calls < leastSent {
		return nil //nolint:nilerr // no counts: the requests and checks decide
	}
	bad, err := l.count(ctx, "Errors")
	if err == nil && bad > 1 && bad/calls > l.MaxErrors {
		return fmt.Errorf("%.0f of %.0f calls of the new version failed (the limit is %g%%)", bad, calls, 100*l.MaxErrors)
	}
	return nil
}

// count adds up a CloudWatch metric of the new version since the start.
func (l *Lambda) count(ctx context.Context, metric string) (float64, error) {
	q := url.Values{"Action": {"GetMetricStatistics"}, "Version": {"2010-08-01"}, "Namespace": {"AWS/Lambda"}, "MetricName": {metric},
		"StartTime": {l.since.UTC().Truncate(time.Minute).Format(time.RFC3339)}, "EndTime": {time.Now().UTC().Add(time.Minute).Format(time.RFC3339)},
		"Period": {"60"}, "Statistics.member.1": {"Sum"},
		"Dimensions.member.1.Name": {"FunctionName"}, "Dimensions.member.1.Value": {l.Function},
		"Dimensions.member.2.Name": {"Resource"}, "Dimensions.member.2.Value": {l.Function + ":" + l.Alias},
		"Dimensions.member.3.Name": {"ExecutedVersion"}, "Dimensions.member.3.Value": {l.Version}}
	body := []byte(q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.cloudwatch+"/", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	signAWS(req, body, l.keys, l.Region, "monitoring", time.Now())
	resp, err := l.API.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("CloudWatch answers with status %d", resp.StatusCode)
	}
	var d struct {
		Points []struct {
			Sum float64 `xml:"Sum"`
		} `xml:"GetMetricStatisticsResult>Datapoints>member"`
	}
	if err := xml.Unmarshal(b, &d); err != nil {
		return 0, err
	}
	total := 0.0
	for _, p := range d.Points {
		total += p.Sum
	}
	return total, nil
}

// Reach implements Target: a function has no address for each version.
func (l *Lambda) Reach(context.Context) (old, new *Address, err error) { return nil, nil, nil }

// Back implements Target. It does not ask for the revision it knows: the old
// version must come back in any case.
func (l *Lambda) Back(ctx context.Context) error {
	return l.set(ctx, l.old, map[string]float64{}, "")
}

// Remember implements Target.
func (l *Lambda) Remember() map[string]string { return map[string]string{"old": l.old} }

// Recall implements Target.
func (l *Lambda) Recall(m map[string]string) { l.old = m["old"] }

// signAWS adds a Signature Version 4.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
func signAWS(r *http.Request, body []byte, k AWSKeys, region, service string, now time.Time) {
	date := now.UTC().Format("20060102T150405Z")
	sum := sha256.Sum256(body)
	r.Header.Set("X-Amz-Date", date)
	if k.Session != "" {
		r.Header.Set("X-Amz-Security-Token", k.Session)
	}
	h := map[string]string{"host": r.URL.Host}
	for n, v := range r.Header {
		if n = strings.ToLower(n); n == "content-type" || strings.HasPrefix(n, "x-amz-") {
			h[n] = strings.TrimSpace(strings.Join(v, ","))
		}
	}
	var names []string
	for n := range h {
		names = append(names, n)
	}
	sort.Strings(names)
	var lines strings.Builder
	for _, n := range names {
		lines.WriteString(n + ":" + h[n] + "\n")
	}
	signed := strings.Join(names, ";")
	// AWS wants each part of the path escaped once more.
	parts := strings.Split(r.URL.EscapedPath(), "/")
	for i, p := range parts {
		parts[i] = awsEscape(p)
	}
	p := strings.Join(parts, "/")
	if p == "" {
		p = "/"
	}
	query := strings.ReplaceAll(r.URL.Query().Encode(), "+", "%20")
	canonical := strings.Join([]string{r.Method, p, query, lines.String(), signed, hex.EncodeToString(sum[:])}, "\n")
	scope := date[:8] + "/" + region + "/" + service + "/aws4_request"
	csum := sha256.Sum256([]byte(canonical))
	mac := func(key []byte, s string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(s))
		return m.Sum(nil)
	}
	key := mac(mac(mac(mac([]byte("AWS4"+k.Secret), date[:8]), region), service), "aws4_request")
	sig := mac(key, "AWS4-HMAC-SHA256\n"+date+"\n"+scope+"\n"+hex.EncodeToString(csum[:]))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+k.ID+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(sig))
}

func awsEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
