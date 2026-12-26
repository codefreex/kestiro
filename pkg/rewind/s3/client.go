// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package s3 is a small client for object storage that speaks the S3
// language: Amazon S3, MinIO, Cloudflare R2, Wasabi, Backblaze B2, Google
// Cloud Storage with HMAC keys and others. It has only what Recovery needs:
// listing objects and their versions, reading, writing, copying and
// removing them, and reading how a bucket is protected.
package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config says where the storage is and how to sign in.
type Config struct {
	// Endpoint is the address of the service, for example
	// https://s3.eu-central-1.amazonaws.com or https://minio.example.com.
	// Plain http is accepted for this computer only. Empty means Amazon S3
	// in Region.
	Endpoint string
	Region   string
	Bucket   string
	Key      string
	Secret   string
	// Token goes with temporary keys.
	Token string
	// HostStyle puts the bucket in the host name (bucket.s3.amazonaws.com).
	// Amazon needs it for new buckets; the others take either.
	HostStyle bool
	HTTP      *http.Client
	Now       func() time.Time
}

// Client talks to one bucket.
type Client struct {
	c    Config
	base *url.URL
}

// New checks the configuration and builds a client.
func New(c Config) (*Client, error) {
	if c.Region = strings.TrimSpace(c.Region); c.Region == "" {
		c.Region = "us-east-1"
	}
	if c.Endpoint = strings.TrimSpace(c.Endpoint); c.Endpoint == "" {
		c.Endpoint = "https://s3." + c.Region + ".amazonaws.com"
		c.HostStyle = !strings.Contains(c.Bucket, ".")
	}
	if !strings.Contains(c.Endpoint, "://") {
		c.Endpoint = "https://" + c.Endpoint
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("the address of the storage is not valid")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	local := host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, errors.New("the address of the storage must use https, so that files are not sent in clear text")
	}
	if !ValidBucket(c.Bucket) {
		return nil, fmt.Errorf("%q is not a valid bucket name", c.Bucket)
	}
	if c.Key == "" || c.Secret == "" {
		return nil, errors.New("the storage needs an access key and its secret")
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 10 * time.Minute}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	u.RawQuery, u.Fragment, u.Path = "", "", strings.TrimRight(u.Path, "/")
	return &Client{c: c, base: u}, nil
}

// ValidBucket reports whether s can be a bucket name.
func ValidBucket(s string) bool {
	if len(s) < 3 || len(s) > 63 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return s[0] != '-' && s[0] != '.' && !strings.Contains(s, "..")
}

// Bucket is the name of the bucket.
func (c *Client) Bucket() string { return c.c.Bucket }

// Host is the host name of the service.
func (c *Client) Host() string { return c.base.Host }

// Error is an answer that is not a success.
type Error struct {
	Status  int
	Code    string
	Message string
	Op      string
}

func (e *Error) Error() string {
	switch {
	case e.Status == http.StatusForbidden || e.Status == http.StatusUnauthorized:
		return fmt.Sprintf("the storage refused to %s (%s): check what the access key may do", e.Op, e.code())
	case e.Status >= 500 || e.Status == http.StatusTooManyRequests:
		return fmt.Sprintf("the storage could not %s now (%s); try again later", e.Op, e.code())
	case e.Message != "":
		return fmt.Sprintf("the storage could not %s: %s (%s)", e.Op, e.Message, e.code())
	}
	return fmt.Sprintf("the storage could not %s (%s)", e.Op, e.code())
}

func (e *Error) code() string {
	if e.Code != "" {
		return e.Code
	}
	return "HTTP " + strconv.Itoa(e.Status)
}

// ErrNotFound means that there is no such object, version or setting.
var ErrNotFound = errors.New("not found in the storage")

// IsRefused reports that the key may not do what was asked.
func IsRefused(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Status == http.StatusForbidden || e.Status == http.StatusUnauthorized)
}

// NotSupported reports that the service does not have the feature.
func NotSupported(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Status == http.StatusNotImplemented || e.Status == http.StatusMethodNotAllowed || e.Code == "NotImplemented")
}

// URL is the address of a key ("" for the bucket).
func (c *Client) URL(key string, q url.Values) *url.URL {
	u := *c.base
	if c.c.HostStyle {
		u.Host = c.c.Bucket + "." + u.Host
		u.Path += "/" + key
	} else {
		u.Path += "/" + c.c.Bucket
		if key != "" {
			u.Path += "/" + key
		}
	}
	u.RawPath = escape(u.Path, true)
	u.RawQuery = canonicalQuery(q, "")
	return &u
}

// Send signs and sends a request. body may be nil; size is its length, -1
// when it is not known. The caller closes the answer's body.
func (c *Client) Send(ctx context.Context, method, key string, q url.Values, h http.Header, body io.Reader, size int64, payload string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.URL(key, q).String(), body)
	if err != nil {
		return nil, errors.New("the address of the object is not valid")
	}
	req.URL = c.URL(key, q)
	if body != nil {
		req.ContentLength = size
		if size == 0 {
			req.Body = http.NoBody
		}
	}
	for k, vs := range h {
		req.Header[k] = append([]string(nil), vs...)
	}
	req.Header.Set("User-Agent", "kestiro-recovery")
	if payload == "" {
		payload = EmptyHash
	}
	Sign(req, c.c.Key, c.c.Secret, c.c.Token, c.c.Region, payload, c.c.Now())
	resp, err := c.c.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which names the object
		}
		return nil, fmt.Errorf("the storage at %s could not be reached: %w", c.base.Host, err)
	}
	return resp, nil
}

// do sends a request without a stream and reads the whole answer. Reading
// and removing the same thing twice does no harm, so those are tried again
// when the service is busy.
func (c *Client) do(ctx context.Context, op, method, key string, q url.Values, h http.Header, body []byte) (*http.Response, []byte, error) {
	payload := EmptyHash
	if body != nil {
		s := sha256.Sum256(body)
		payload = hex.EncodeToString(s[:])
	}
	for try := 0; ; try++ {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		resp, err := c.Send(ctx, method, key, q, h, rd, int64(len(body)), payload)
		if err != nil {
			return nil, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("read the storage's answer: %w", err)
		}
		if (resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusInternalServerError) && try < 4 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(time.Duration(200<<try) * time.Millisecond):
			}
			continue
		}
		if err := answer(op, resp.StatusCode, b); err != nil {
			return resp, b, err
		}
		return resp, b, nil
	}
}

func answer(op string, status int, body []byte) error {
	if status >= 200 && status < 300 {
		return nil
	}
	e := &Error{Status: status, Op: op}
	var x struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	if xml.Unmarshal(body, &x) == nil {
		e.Code, e.Message = x.Code, x.Message
	}
	if len(e.Message) > 200 {
		e.Message = e.Message[:200]
	}
	if status == http.StatusNotFound && e.Code != "NoSuchBucket" {
		return fmt.Errorf("%w (%s)", ErrNotFound, op)
	}
	return e
}

// Object is one object or one version of it.
type Object struct {
	Key     string
	Version string // "" or "null" where versions are not kept
	Latest  bool
	// Removed marks the note a removal leaves when versions are kept.
	Removed  bool
	Size     int64
	ETag     string
	Modified time.Time
}

type listed struct {
	Key          string    `xml:"Key"`
	VersionID    string    `xml:"VersionId"`
	IsLatest     bool      `xml:"IsLatest"`
	LastModified time.Time `xml:"LastModified"`
	ETag         string    `xml:"ETag"`
	Size         int64     `xml:"Size"`
}

func (l listed) object(removed bool) Object {
	return Object{Key: l.Key, Version: l.VersionID, Latest: l.IsLatest, Removed: removed, Size: l.Size, ETag: strings.Trim(l.ETag, `"`), Modified: l.LastModified.UTC()}
}

// List calls fn for every object whose key starts with prefix. fn returning
// ErrStop ends the listing.
func (c *Client) List(ctx context.Context, prefix string, fn func(Object) error) error {
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}, "max-keys": {"1000"}}
	for {
		_, b, err := c.do(ctx, "list the objects", http.MethodGet, "", q, nil, nil)
		if err != nil {
			return err
		}
		var out struct {
			Contents []listed `xml:"Contents"`
			More     bool     `xml:"IsTruncated"`
			Next     string   `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(b, &out); err != nil {
			return errors.New("the storage's list of objects cannot be read")
		}
		for _, o := range out.Contents {
			x := o.object(false)
			x.Latest = true
			if err := fn(x); err != nil {
				if errors.Is(err, ErrStop) {
					return nil
				}
				return err
			}
		}
		if !out.More || out.Next == "" {
			return nil
		}
		q.Set("continuation-token", out.Next)
	}
}

// ErrStop ends a listing early.
var ErrStop = errors.New("stop")

// Versions calls fn for every version whose key starts with prefix, by key
// and newest first.
func (c *Client) Versions(ctx context.Context, prefix string, fn func(Object) error) error {
	q := url.Values{"versions": {""}, "prefix": {prefix}, "max-keys": {"1000"}}
	for {
		_, b, err := c.do(ctx, "list the versions", http.MethodGet, "", q, nil, nil)
		if err != nil {
			return err
		}
		// Versions and removals are mixed in one ordered list.
		dec := xml.NewDecoder(bytes.NewReader(b))
		var page []Object
		more, nextKey, nextVersion := false, "", ""
		for {
			t, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return errors.New("the storage's list of versions cannot be read")
			}
			se, ok := t.(xml.StartElement)
			if !ok {
				continue
			}
			text := func() string {
				var s string
				_ = dec.DecodeElement(&s, &se)
				return s
			}
			switch se.Name.Local {
			case "Version", "DeleteMarker":
				var l listed
				if err := dec.DecodeElement(&l, &se); err != nil {
					return errors.New("the storage's list of versions cannot be read")
				}
				page = append(page, l.object(se.Name.Local == "DeleteMarker"))
			case "IsTruncated":
				more = text() == "true"
			case "NextKeyMarker":
				nextKey = text()
			case "NextVersionIdMarker":
				nextVersion = text()
			}
		}
		for _, o := range page {
			if err := fn(o); err != nil {
				if errors.Is(err, ErrStop) {
					return nil
				}
				return err
			}
		}
		if !more || nextKey == "" {
			return nil
		}
		q.Set("key-marker", nextKey)
		q.Del("version-id-marker")
		if nextVersion != "" {
			q.Set("version-id-marker", nextVersion)
		}
	}
}

// History returns the versions of one key, newest first.
func (c *Client) History(ctx context.Context, key string) ([]Object, error) {
	var out []Object
	err := c.Versions(ctx, key, func(o Object) error {
		if o.Key != key {
			if o.Key > key {
				return ErrStop
			}
			return nil
		}
		out = append(out, o)
		return nil
	})
	return out, err
}

func version(v string) url.Values {
	if v == "" {
		return nil
	}
	return url.Values{"versionId": {v}}
}

// Head reads about an object ("" for its newest version). ErrNotFound means
// that it is not there or was removed.
func (c *Client) Head(ctx context.Context, key, ver string) (Object, http.Header, error) {
	resp, _, err := c.do(ctx, "look at an object", http.MethodHead, key, version(ver), nil, nil)
	if err != nil {
		return Object{Key: key}, nil, err
	}
	return fromHeader(key, resp), resp.Header, nil
}

func fromHeader(key string, resp *http.Response) Object {
	at, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	size := resp.ContentLength
	if n, err := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64); err == nil {
		size = n
	}
	return Object{Key: key, Version: resp.Header.Get("X-Amz-Version-Id"), Size: size, ETag: strings.Trim(resp.Header.Get("Etag"), `"`), Modified: at.UTC()}
}

// Get opens an object. The caller closes it.
func (c *Client) Get(ctx context.Context, key, ver string) (io.ReadCloser, Object, http.Header, error) {
	resp, err := c.Send(ctx, http.MethodGet, key, version(ver), nil, nil, 0, "")
	if err != nil {
		return nil, Object{}, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		return nil, Object{}, nil, answer("read an object", resp.StatusCode, b)
	}
	return resp.Body, fromHeader(key, resp), resp.Header, nil
}

// Put writes an object and returns its new version.
func (c *Client) Put(ctx context.Context, key string, body io.Reader, size int64, h http.Header) (Object, error) {
	if h == nil {
		h = http.Header{}
	}
	payload := Unsigned
	if size == 0 {
		payload = EmptyHash
	}
	resp, err := c.Send(ctx, http.MethodPut, key, nil, h, body, size, payload)
	if err != nil {
		return Object{}, err
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if err := answer("write an object", resp.StatusCode, b); err != nil {
		return Object{}, err
	}
	o := fromHeader(key, resp)
	o.Size = size
	return o, nil
}

// MostCopied is the largest object one request may copy.
const MostCopied = 5 << 30

// Copy makes one version of an object its newest one again, with its
// content type and own notes. It returns the new version.
func (c *Client) Copy(ctx context.Context, key, ver string) (Object, error) {
	src := "/" + c.c.Bucket + "/" + escape(key, true)
	if ver != "" {
		src += "?versionId=" + url.QueryEscape(ver)
	}
	h := http.Header{"X-Amz-Copy-Source": {src}}
	if ver == "" || ver == "null" {
		h.Set("X-Amz-Metadata-Directive", "COPY")
	}
	resp, b, err := c.do(ctx, "put back an object", http.MethodPut, key, nil, h, nil)
	if err != nil {
		return Object{}, err
	}
	// A copy can fail after the answer has started.
	if bytes.Contains(b, []byte("<Error>")) {
		return Object{}, answer("put back an object", http.StatusInternalServerError, b)
	}
	o := Object{Key: key, Version: resp.Header.Get("X-Amz-Version-Id"), Latest: true}
	var x struct {
		ETag string `xml:"ETag"`
	}
	if xml.Unmarshal(b, &x) == nil {
		o.ETag = strings.Trim(x.ETag, `"`)
	}
	return o, nil
}

// Delete removes an object. Where versions are kept and ver is empty, the
// object is only marked as removed; the mark's version is returned.
func (c *Client) Delete(ctx context.Context, key, ver string) (string, error) {
	resp, _, err := c.do(ctx, "remove an object", http.MethodDelete, key, version(ver), nil, nil)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	return resp.Header.Get("X-Amz-Version-Id"), nil
}

// Protection is how a bucket keeps its objects from being lost.
type Protection struct {
	// Versions is "on", "paused" or "off".
	Versions string `json:"versions"`
	// Lock is "compliance" (nobody can shorten it), "governance" (some
	// people can) or "" when new objects are not locked.
	Lock     string `json:"lock,omitempty"`
	LockDays int    `json:"lock_days,omitempty"`
	// CanLock says that single objects can be locked.
	CanLock bool `json:"can_lock,omitempty"`
	// OldVersionDays is after how many days a rule removes old versions; 0
	// when there is none or it cannot be read.
	OldVersionDays int `json:"old_version_days,omitempty"`
	// Unknown names what the key may not read.
	Unknown []string `json:"unknown,omitempty"`
}

// Protection reads the bucket's settings.
func (c *Client) Protection(ctx context.Context) (Protection, error) {
	p := Protection{Versions: "off"}
	_, b, err := c.do(ctx, "read the bucket's settings", http.MethodGet, "", url.Values{"versioning": {""}}, nil, nil)
	switch {
	case IsRefused(err):
		p.Versions, p.Unknown = "unknown", append(p.Unknown, "versions")
	case NotSupported(err):
	case err != nil:
		return p, err
	default:
		var x struct {
			Status string `xml:"Status"`
		}
		_ = xml.Unmarshal(b, &x)
		switch x.Status {
		case "Enabled":
			p.Versions = "on"
		case "Suspended":
			p.Versions = "paused"
		}
	}
	_, b, err = c.do(ctx, "read the bucket's lock", http.MethodGet, "", url.Values{"object-lock": {""}}, nil, nil)
	var e *Error
	switch {
	case err == nil:
		var x struct {
			Enabled string `xml:"ObjectLockEnabled"`
			Mode    string `xml:"Rule>DefaultRetention>Mode"`
			Days    int    `xml:"Rule>DefaultRetention>Days"`
			Years   int    `xml:"Rule>DefaultRetention>Years"`
		}
		_ = xml.Unmarshal(b, &x)
		p.CanLock = x.Enabled == "Enabled"
		p.Lock, p.LockDays = strings.ToLower(x.Mode), x.Days+365*x.Years
	case IsRefused(err):
		p.Unknown = append(p.Unknown, "lock")
	case errors.Is(err, ErrNotFound), errors.As(err, &e) && e.Status < 500, NotSupported(err):
	default:
		return p, err
	}
	_, b, err = c.do(ctx, "read the bucket's clean-up rules", http.MethodGet, "", url.Values{"lifecycle": {""}}, nil, nil)
	switch {
	case err == nil:
		var x struct {
			Rules []struct {
				Status string `xml:"Status"`
				Days   int    `xml:"NoncurrentVersionExpiration>NoncurrentDays"`
			} `xml:"Rule"`
		}
		_ = xml.Unmarshal(b, &x)
		for _, r := range x.Rules {
			if r.Status == "Enabled" && r.Days > 0 && (p.OldVersionDays == 0 || r.Days < p.OldVersionDays) {
				p.OldVersionDays = r.Days
			}
		}
	case IsRefused(err):
		p.Unknown = append(p.Unknown, "clean-up rules")
	}
	return p, nil
}

// KeepVersions turns on keeping versions. It changes the bucket, so only a
// person's request leads here.
func (c *Client) KeepVersions(ctx context.Context) error {
	body := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)
	sum := md5.Sum(body)
	_, _, err := c.do(ctx, "turn on versions", http.MethodPut, "", url.Values{"versioning": {""}}, http.Header{"Content-Md5": {base64.StdEncoding.EncodeToString(sum[:])}}, body)
	return err
}

// LockedUntil says until when a version cannot be removed; zero when it can
// be removed now, or the key may not read that.
func (c *Client) LockedUntil(ctx context.Context, key, ver string) (time.Time, error) {
	q := url.Values{"retention": {""}}
	if ver != "" {
		q.Set("versionId", ver)
	}
	_, b, err := c.do(ctx, "read an object's lock", http.MethodGet, key, q, nil, nil)
	var e *Error
	if errors.Is(err, ErrNotFound) || errors.As(err, &e) && e.Status < 500 {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	var x struct {
		Until time.Time `xml:"RetainUntilDate"`
	}
	_ = xml.Unmarshal(b, &x)
	return x.Until.UTC(), nil
}
