// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package placetest has small servers for tests that answer as the published
// interfaces of S3, Stripe and WordPress say, with a state of their own.
package placetest

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind/s3"
)

// Version is one version of an object, or the note of its removal.
type Version struct {
	ID      string
	Data    []byte
	Header  http.Header
	Removed bool
	At      time.Time
	Until   time.Time // locked until
}

func (v *Version) etag() string { s := md5.Sum(v.Data); return hex.EncodeToString(s[:]) }

// S3 is a storage service with one key.
type S3 struct {
	URL, Key, Secret string

	mu       sync.Mutex
	n        int
	Objects  map[string]map[string][]*Version // bucket, key: newest first
	Versions map[string]bool                  // buckets that keep versions
	LockDays map[string]int
	OldDays  map[string]int
	// Refuse answers 403 to requests it returns true for.
	Refuse func(r *http.Request, bucket, key string) bool
	Now    func() time.Time
}

// NewS3 starts a storage service with the given buckets.
func NewS3(t *testing.T, buckets ...string) *S3 {
	s := &S3{Key: "AKIDTEST", Secret: "storage-secret", Objects: map[string]map[string][]*Version{}, Versions: map[string]bool{}, LockDays: map[string]int{}, OldDays: map[string]int{}, Now: time.Now}
	for _, b := range buckets {
		s.Objects[b] = map[string][]*Version{}
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Put stores an object as if somebody else did.
func (s *S3) Put(bucket, key, data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.add(bucket, key, &Version{Data: []byte(data), Header: http.Header{"Content-Type": {"text/plain"}}})
}

// Remove removes an object as if somebody else did.
func (s *S3) Remove(bucket, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remove(bucket, key)
}

// Get is the current content of an object.
func (s *S3) Get(bucket, key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.Objects[bucket][key]
	if len(l) == 0 || l[0].Removed {
		return "", false
	}
	return string(l[0].Data), true
}

func (s *S3) add(bucket, key string, v *Version) {
	s.n++
	if v.At = s.Now(); v.ID == "" {
		v.ID = fmt.Sprintf("v%06d", s.n)
	}
	if d := s.LockDays[bucket]; d > 0 {
		v.Until = v.At.AddDate(0, 0, d)
	}
	if !s.Versions[bucket] {
		v.ID = "null"
		s.Objects[bucket][key] = []*Version{v}
		return
	}
	s.Objects[bucket][key] = append([]*Version{v}, s.Objects[bucket][key]...)
}

func (s *S3) remove(bucket, key string) *Version {
	if !s.Versions[bucket] {
		delete(s.Objects[bucket], key)
		return nil
	}
	v := &Version{Removed: true}
	s.add(bucket, key, v)
	v.Until = time.Time{}
	return v
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, code)
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (s *S3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	sig, err := s3.ReadSignature(r)
	if err == nil {
		err = sig.Check(r, s.Secret, s.Now())
	}
	if err != nil {
		fail(w, 403, "SignatureDoesNotMatch")
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	all, ok := s.Objects[bucket]
	if !ok {
		fail(w, 404, "NoSuchBucket")
		return
	}
	if s.Refuse != nil && s.Refuse(r, bucket, key) {
		fail(w, 403, "AccessDenied")
		return
	}
	q := r.URL.Query()
	if key == "" {
		s.bucket(w, r, bucket, all, q)
		return
	}
	at := func(ver string) *Version {
		for i, v := range all[key] {
			if ver == "" && i == 0 || ver != "" && v.ID == ver {
				return v
			}
		}
		return nil
	}
	head := func(v *Version) {
		for k, l := range v.Header {
			w.Header()[k] = l
		}
		w.Header().Set("Etag", `"`+v.etag()+`"`)
		w.Header().Set("Last-Modified", v.At.UTC().Format(http.TimeFormat))
		if s.Versions[bucket] {
			w.Header().Set("X-Amz-Version-Id", v.ID)
		}
	}
	switch {
	case q.Has("retention"):
		v := at(q.Get("versionId"))
		if v == nil || v.Until.IsZero() {
			fail(w, 404, "NoSuchObjectLockConfiguration")
			return
		}
		fmt.Fprintf(w, "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>", v.Until.UTC().Format(time.RFC3339))
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		v := at(q.Get("versionId"))
		if v == nil || v.Removed {
			fail(w, 404, "NoSuchKey")
			return
		}
		head(v)
		w.Header().Set("Content-Length", strconv.Itoa(len(v.Data)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(v.Data)
		}
	case r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "":
		src, ver, _ := strings.Cut(r.Header.Get("X-Amz-Copy-Source"), "?versionId=")
		src, _ = url.PathUnescape(src)
		b, k, _ := strings.Cut(strings.TrimPrefix(src, "/"), "/")
		var from *Version
		for i, v := range s.Objects[b][k] {
			if ver == "" && i == 0 || v.ID == ver {
				from = v
				break
			}
		}
		if from == nil || from.Removed {
			fail(w, 404, "NoSuchVersion")
			return
		}
		v := &Version{Data: from.Data, Header: from.Header}
		s.add(bucket, key, v)
		head(v)
		fmt.Fprintf(w, "<CopyObjectResult><ETag>&#34;%s&#34;</ETag><LastModified>%s</LastModified></CopyObjectResult>", v.etag(), v.At.UTC().Format(time.RFC3339))
	case r.Method == http.MethodPut:
		body := io.Reader(r.Body)
		if s3.Streaming(r.Header.Get("X-Amz-Content-Sha256")) {
			body = s3.Unchunk(r.Body, 1<<30)
		}
		b, err := io.ReadAll(body)
		if err != nil {
			fail(w, 400, "IncompleteBody")
			return
		}
		h := http.Header{}
		for k, l := range r.Header {
			if strings.HasPrefix(k, "X-Amz-Meta-") || strings.HasPrefix(k, "Content-") && k != "Content-Length" && k != "Content-Md5" {
				h[k] = l
			}
		}
		v := &Version{Data: b, Header: h}
		s.add(bucket, key, v)
		head(v)
	case r.Method == http.MethodDelete && q.Get("versionId") != "":
		for i, v := range all[key] {
			if v.ID != q.Get("versionId") {
				continue
			}
			if v.Until.After(s.Now()) {
				fail(w, 403, "AccessDenied")
				return
			}
			if all[key] = append(all[key][:i:i], all[key][i+1:]...); len(all[key]) == 0 {
				delete(all, key)
			}
			break
		}
		w.WriteHeader(204)
	case r.Method == http.MethodDelete:
		if v := s.remove(bucket, key); v != nil {
			w.Header().Set("X-Amz-Version-Id", v.ID)
			w.Header().Set("X-Amz-Delete-Marker", "true")
		}
		w.WriteHeader(204)
	default:
		fail(w, 405, "MethodNotAllowed")
	}
}

func (s *S3) bucket(w http.ResponseWriter, r *http.Request, bucket string, all map[string][]*Version, q url.Values) {
	w.Header().Set("Content-Type", "application/xml")
	switch {
	case q.Has("versioning") && r.Method == http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		s.Versions[bucket] = strings.Contains(string(b), "<Status>Enabled</Status>")
		return
	case q.Has("versioning"):
		st := ""
		if s.Versions[bucket] {
			st = "<Status>Enabled</Status>"
		}
		fmt.Fprintf(w, "<VersioningConfiguration>%s</VersioningConfiguration>", st)
		return
	case q.Has("object-lock"):
		if s.LockDays[bucket] == 0 {
			fail(w, 404, "ObjectLockConfigurationNotFoundError")
			return
		}
		fmt.Fprintf(w, "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>%d</Days></DefaultRetention></Rule></ObjectLockConfiguration>", s.LockDays[bucket])
		return
	case q.Has("lifecycle"):
		if s.OldDays[bucket] == 0 {
			fail(w, 404, "NoSuchLifecycleConfiguration")
			return
		}
		fmt.Fprintf(w, "<LifecycleConfiguration><Rule><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>%d</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>", s.OldDays[bucket])
		return
	case r.Method == http.MethodPost && q.Has("delete"):
		var in struct {
			Objects []struct{ Key, VersionId string } `xml:"Object"`
		}
		b, _ := io.ReadAll(r.Body)
		if xml.Unmarshal(b, &in) != nil {
			fail(w, 400, "MalformedXML")
			return
		}
		fmt.Fprint(w, "<DeleteResult>")
		for _, o := range in.Objects {
			s.remove(bucket, o.Key)
			fmt.Fprintf(w, "<Deleted><Key>%s</Key></Deleted>", esc(o.Key))
		}
		fmt.Fprint(w, "</DeleteResult>")
		return
	case r.Method != http.MethodGet:
		fail(w, 405, "MethodNotAllowed")
		return
	}
	var keys []string
	for k := range all {
		if strings.HasPrefix(k, q.Get("prefix")) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	shown := func(k string) string {
		if q.Get("encoding-type") == "url" {
			return esc(url.QueryEscape(k))
		}
		return esc(k)
	}
	const page = 1000
	if q.Has("versions") {
		from := q.Get("key-marker")
		n := 0
		var b strings.Builder
		next := ""
		for _, k := range keys {
			if from != "" && k <= from {
				continue
			}
			if n >= page {
				break
			}
			for i, v := range all[k] {
				n++
				tag := "Version"
				if v.Removed {
					tag = "DeleteMarker"
				}
				fmt.Fprintf(&b, "<%s><Key>%s</Key><VersionId>%s</VersionId><IsLatest>%t</IsLatest><LastModified>%s</LastModified>", tag, shown(k), v.ID, i == 0, v.At.UTC().Format("2006-01-02T15:04:05.000Z"))
				if !v.Removed {
					fmt.Fprintf(&b, "<ETag>&#34;%s&#34;</ETag><Size>%d</Size>", v.etag(), len(v.Data))
				}
				fmt.Fprintf(&b, "</%s>", tag)
			}
			next = k
		}
		more := len(keys) > 0 && next != "" && next < keys[len(keys)-1]
		fmt.Fprintf(w, "<ListVersionsResult><EncodingType>%s</EncodingType><IsTruncated>%t</IsTruncated>", q.Get("encoding-type"), more)
		if more {
			fmt.Fprintf(w, "<NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>null</NextVersionIdMarker>", shown(next))
		}
		fmt.Fprintf(w, "%s</ListVersionsResult>", b.String())
		return
	}
	from := q.Get("continuation-token")
	n, next, more := 0, "", false
	var b strings.Builder
	for _, k := range keys {
		if from != "" && k <= from || all[k][0].Removed {
			continue
		}
		if n++; n > page {
			more = true
			break
		}
		v := all[k][0]
		fmt.Fprintf(&b, "<Contents><Key>%s</Key><LastModified>%s</LastModified><ETag>&#34;%s&#34;</ETag><Size>%d</Size></Contents>", shown(k), v.At.UTC().Format("2006-01-02T15:04:05.000Z"), v.etag(), len(v.Data))
		next = k
	}
	fmt.Fprintf(w, "<ListBucketResult><EncodingType>%s</EncodingType><IsTruncated>%t</IsTruncated>", q.Get("encoding-type"), more)
	if more {
		fmt.Fprintf(w, "<NextContinuationToken>%s</NextContinuationToken>", esc(next))
	}
	fmt.Fprintf(w, "%s</ListBucketResult>", b.String())
}
