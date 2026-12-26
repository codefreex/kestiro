// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/rewind/s3"
)

// Object storage (REC-014). A bucket that keeps versions has everything a
// recovery needs: a removed object comes back by taking the note of its
// removal away, and an overwritten one by copying its old version on top.
// Where a bucket keeps no versions, Kestiro keeps its own copies, up to a
// limit.

// Options of a bucket.
const (
	OptionBucket = "bucket"
	OptionRegion = "region"
	OptionPrefix = "prefix"
	// OptionHostStyle puts the bucket in the host name.
	OptionHostStyle = "host_style"
)

// Limits of one bucket.
const (
	maxObjectCopy   = 100 << 20
	maxObjectCopies = 2 << 30
	maxObjects      = 300_000
)

// contentHeaders go with an object when it is written back.
var contentHeaders = []string{"Content-Type", "Content-Encoding", "Content-Disposition", "Content-Language", "Cache-Control"}

func (s StoreSource) bucketConfig(c *http.Client) (*s3.Client, error) {
	return s3.New(s3.Config{Endpoint: s.URL, Region: s.Options[OptionRegion], Bucket: s.Options[OptionBucket], Key: s.Key, Secret: s.Secret, Token: s.Token,
		HostStyle: s.Options[OptionHostStyle] == "true", HTTP: c})
}

// Bucket is a recorded bucket. It implements StoreConnector.
type Bucket struct {
	l      *Local
	name   string
	prefix string
	c      *s3.Client
}

func (l *Local) bucket(s StoreSource, c *http.Client) (*Bucket, error) {
	if l == nil {
		return nil, errors.New("this storage is not recorded on this computer")
	}
	cl, err := s.bucketConfig(c)
	if err != nil {
		return nil, err
	}
	return &Bucket{l: l, name: s.Name, prefix: s.Options[OptionPrefix], c: cl}, nil
}

// Client is the bucket's client.
func (b *Bucket) Client() *s3.Client { return b.c }

// Kind is storage.
func (b *Bucket) Kind() StoreKind { return StoreBucket }

// Currency: objects cost nothing here.
func (b *Bucket) Currency(context.Context) (string, error) { return "USD", nil }

func objectRow(content string, o s3.Object) Row {
	return Row{"content": content, "size": json.Number(strconv.FormatInt(o.Size, 10)), "version_id": o.Version, "date_modified": o.Modified.UTC().Format(time.RFC3339Nano)}
}

// contentOf names the content of an object: its tag, or the tag of the
// version it is a copy of.
func (b *Bucket) contentOf(ctx context.Context, key, etag string) (string, error) {
	var c string
	err := b.l.db.QueryRowContext(ctx, `SELECT content FROM rewind_object_names WHERE source = ? AND key = ? AND version = ? ORDER BY at DESC LIMIT 1`, b.name, key, "etag:"+etag).Scan(&c)
	if err == nil {
		return c, nil
	}
	if strings.Contains(err.Error(), "no rows") {
		return etag, nil
	}
	return "", fmt.Errorf("read what is known of an object: %w", err)
}

// sameContent notes that an object with this tag has the content of another.
func (b *Bucket) sameContent(ctx context.Context, key, etag, content string) error {
	if etag == content {
		return nil
	}
	_, err := b.l.db.ExecContext(ctx, `INSERT OR REPLACE INTO rewind_object_names(source, key, version, content, at) VALUES (?,?,?,?,?)`,
		b.name, key, "etag:"+etag, content, b.l.now().UTC().Format(timeFormat))
	if err != nil {
		return fmt.Errorf("note an object: %w", err)
	}
	return nil
}

func (b *Bucket) check(object, key string) error {
	if err := StoreBucket.check(object); err != nil {
		return err
	}
	if key == "" || !strings.HasPrefix(key, b.prefix) {
		return &refusedErr{"the object is outside the part of the bucket that is recorded"}
	}
	return nil
}

// Get reads about an object; its content stays where it is.
func (b *Bucket) Get(ctx context.Context, object, key string) (Row, bool, error) {
	if err := b.check(object, key); err != nil {
		return nil, false, err
	}
	o, _, err := b.c.Head(ctx, key, "")
	if errors.Is(err, s3.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	content, err := b.contentOf(ctx, key, o.ETag)
	if err != nil {
		return nil, false, err
	}
	return objectRow(content, o), true, nil
}

// List calls fn for every object.
func (b *Bucket) List(ctx context.Context, object string, fn func(id string, r Row) error) error {
	if err := StoreBucket.check(object); err != nil {
		return err
	}
	n := 0
	return b.c.List(ctx, b.prefix, func(o s3.Object) error {
		if n++; n > maxObjects {
			return fmt.Errorf("the bucket has more than %d objects; choose a folder in it", maxObjects)
		}
		content, err := b.contentOf(ctx, o.Key, o.ETag)
		if err != nil {
			return err
		}
		return fn(o.Key, objectRow(content, o))
	})
}

type foundCopy struct {
	marker  string // remove this note of a removal, and the object is back
	version string // copy this version
	copy    string // write this kept copy
	headers http.Header
}

// find looks for content that an object once had.
func (b *Bucket) find(ctx context.Context, key, content string) (*foundCopy, []s3.Object, error) {
	hist, err := b.c.History(ctx, key)
	if err != nil && !s3.NotSupported(err) && !s3.IsRefused(err) {
		return nil, nil, err
	}
	for i, v := range hist {
		if v.Removed {
			continue
		}
		c, err := b.contentOf(ctx, key, v.ETag)
		if err != nil {
			return nil, nil, err
		}
		if c != content {
			continue
		}
		if i == 1 && hist[0].Removed {
			return &foundCopy{marker: hist[0].Version}, hist, nil
		}
		if v.Size <= s3.MostCopied {
			return &foundCopy{version: v.Version}, hist, nil
		}
	}
	var own, headers string
	err = b.l.db.QueryRowContext(ctx, `SELECT copy, headers FROM rewind_object_names WHERE source = ? AND key = ? AND version = 'copy' AND content = ?`, b.name, key, content).Scan(&own, &headers)
	if err == nil && b.l.hasCopy(own) {
		f := &foundCopy{copy: own}
		_ = json.Unmarshal([]byte(headers), &f.headers)
		return f, hist, nil
	}
	return nil, hist, nil
}

// Kept says why content cannot be put back.
func (b *Bucket) Kept(ctx context.Context, _, key string, r Row) (string, error) {
	content, _ := r["content"].(string)
	f, hist, err := b.find(ctx, key, content)
	if err != nil {
		return "", err
	}
	if f != nil {
		return "", nil
	}
	if versioned(hist) {
		return "the bucket no longer has that version, and Kestiro has no copy of it.", nil
	}
	return "the bucket keeps no old versions, and Kestiro has no copy of it. Turn on versions for this bucket.", nil
}

func versioned(hist []s3.Object) bool {
	for _, o := range hist {
		if o.Version != "" && o.Version != "null" {
			return true
		}
	}
	return false
}

// save keeps a copy of an object as it is now.
func (b *Bucket) save(ctx context.Context, key string) error {
	r, o, h, err := b.c.Get(ctx, key, "")
	if errors.Is(err, s3.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer r.Close()
	if o.Size > maxObjectCopy {
		return &refusedErr{fmt.Sprintf("%s is larger than %d MB and the bucket keeps no old versions, so it could not be brought back", key, maxObjectCopy>>20)}
	}
	content, err := b.contentOf(ctx, key, o.ETag)
	if err != nil {
		return err
	}
	kept, _, err := b.l.keepCopy(ctx, r)
	if err != nil {
		return err
	}
	keep := http.Header{}
	for k, v := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") {
			keep[k] = v
		}
	}
	for _, k := range contentHeaders {
		if v := h.Get(k); v != "" {
			keep.Set(k, v)
		}
	}
	hb, _ := json.Marshal(keep)
	if _, err := b.l.db.ExecContext(ctx, `INSERT OR REPLACE INTO rewind_object_names(source, key, version, content, copy, headers, at) VALUES (?,?,'copy',?,?,?,?)`,
		b.name, key, content, kept, string(hb), b.l.now().UTC().Format(timeFormat)); err != nil {
		return fmt.Errorf("note a kept copy: %w", err)
	}
	return nil
}

// secure makes sure that what an object holds now can come back after it is
// overwritten or removed.
func (b *Bucket) secure(ctx context.Context, key string) error {
	hist, err := b.c.History(ctx, key)
	if err != nil && !s3.NotSupported(err) && !s3.IsRefused(err) {
		return err
	}
	if len(hist) == 0 || hist[0].Removed || hist[0].Version != "" && hist[0].Version != "null" {
		if err == nil {
			return nil
		}
	}
	return b.save(ctx, key)
}

func (b *Bucket) restore(ctx context.Context, key, content string) error {
	cur, ok, err := b.Get(ctx, ObjectObjects, key)
	if err != nil {
		return err
	}
	if ok && cur["content"] == content {
		return nil
	}
	f, _, err := b.find(ctx, key, content)
	if err != nil {
		return err
	}
	if f == nil {
		return &refusedErr{"no old version or copy of it is kept"}
	}
	if f.marker != "" {
		_, err := b.c.Delete(ctx, key, f.marker)
		return refusedByStorage(err)
	}
	if ok {
		if err := b.secure(ctx, key); err != nil {
			return err
		}
	}
	if f.version != "" {
		o, err := b.c.Copy(ctx, key, f.version)
		if err != nil {
			return refusedByStorage(err)
		}
		return b.sameContent(ctx, key, o.ETag, content)
	}
	r, err := b.l.openCopy(f.copy)
	if err != nil {
		return err
	}
	defer r.Close()
	var size int64
	if err := b.l.db.QueryRowContext(ctx, `SELECT size FROM rewind_copies WHERE content = ?`, f.copy).Scan(&size); err != nil {
		return fmt.Errorf("read a kept copy: %w", err)
	}
	o, err := b.c.Put(ctx, key, r, size, f.headers)
	if err != nil {
		return refusedByStorage(err)
	}
	return b.sameContent(ctx, key, o.ETag, content)
}

func refusedByStorage(err error) error {
	if err != nil && s3.IsRefused(err) {
		return &refusedErr{err.Error()}
	}
	return err
}

// Put gives an object an earlier content.
func (b *Bucket) Put(ctx context.Context, object, key string, fields Row, _ string) error {
	if err := b.check(object, key); err != nil {
		return err
	}
	content, _ := fields["content"].(string)
	if content == "" {
		return nil
	}
	return b.restore(ctx, key, content)
}

// Create puts a removed object back.
func (b *Bucket) Create(ctx context.Context, object string, fields Row, _ string) (string, error) {
	key := idString(fields["id"])
	if err := b.check(object, key); err != nil {
		return "", err
	}
	content, _ := fields["content"].(string)
	return key, b.restore(ctx, key, content)
}

// Delete removes an object. Where the bucket keeps no versions, a copy is
// kept first.
func (b *Bucket) Delete(ctx context.Context, object, key, _ string) error {
	if err := b.check(object, key); err != nil {
		return err
	}
	if err := b.secure(ctx, key); err != nil {
		return err
	}
	_, err := b.c.Delete(ctx, key, "")
	return refusedByStorage(err)
}

// ---------------------------------------------------------------- looking

// outsideSession groups changes that did not come through Kestiro by the
// hour, so that a person can choose and undo them.
func outsideSession(at time.Time) string { return "outside-" + at.UTC().Format("2006-01-02T15") }

// lookAtBucket records what changed since the last look. Changes belong to
// the given session, or to the hour they were made in.
func (c *StoreCapture) lookAtBucket(ctx context.Context, b *Bucket, session string) (*SnapshotReport, error) {
	rep := &SnapshotReport{Source: c.Src.Name, Objects: map[string]int{}}
	listedAt := c.now()
	all := map[string][]s3.Object{} // newest first
	var keys []string
	n := 0
	err := b.c.Versions(ctx, b.prefix, func(o s3.Object) error {
		if n++; n > maxObjects {
			return fmt.Errorf("the bucket has more than %d objects and versions; choose a folder in it", maxObjects)
		}
		if _, ok := all[o.Key]; !ok {
			keys = append(keys, o.Key)
		}
		all[o.Key] = append(all[o.Key], o)
		return nil
	})
	keeps := err == nil && func() bool {
		for _, l := range all {
			if versioned(l) {
				return true
			}
		}
		return false
	}()
	if err != nil && !s3.NotSupported(err) && !s3.IsRefused(err) {
		return rep, err
	}
	if !keeps {
		all, keys = map[string][]s3.Object{}, nil
		if err := b.c.List(ctx, b.prefix, func(o s3.Object) error {
			if len(all) > maxObjects {
				return fmt.Errorf("the bucket has more than %d objects; choose a folder in it", maxObjects)
			}
			all[o.Key], keys = []s3.Object{o}, append(keys, o.Key)
			return nil
		}); err != nil {
			return rep, err
		}
	}
	known := map[string]Row{}
	rows, err := c.l.db.QueryContext(ctx, `SELECT object_id, data_sealed FROM rewind_store_rows WHERE source = ? AND object = ?`, c.Src.Name, ObjectObjects)
	if err != nil {
		return rep, err
	}
	for rows.Next() {
		var id, sealed string
		if err := rows.Scan(&id, &sealed); err != nil {
			rows.Close()
			return rep, err
		}
		s, err := c.l.open(sealed)
		if err != nil {
			rows.Close()
			return rep, err
		}
		if known[id], err = decodeRow([]byte(s)); err != nil {
			rows.Close()
			return rep, err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	first := len(known) == 0
	if first {
		var before int
		if err := c.l.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rewind_store_changes WHERE source = ?`, c.Src.Name).Scan(&before); err != nil {
			return rep, err
		}
		first = before == 0
	}
	cutoff := listedAt.Add(-c.keep())
	record := func(o Observation, at time.Time) error {
		o.Object, o.listedAt, o.at = ObjectObjects, listedAt, at
		switch {
		case session != "":
			o.SessionID, o.Actor = session, ActorAgent
		case o.SessionID == "" && !first:
			o.SessionID, o.Actor = outsideSession(at), c.Unattributed
		case o.Actor == "":
			o.Actor = c.Unattributed
		}
		ok, err := c.Observe(ctx, o)
		if ok {
			rep.Changes++
			if o.Deleted {
				rep.Removed++
			}
		}
		return err
	}
	var copied int64
	for _, key := range keys {
		l := all[key]
		if !l[0].Removed {
			rep.Objects[ObjectObjects]++
		}
		was, had := known[key]
		if had && !l[0].Removed && was["version_id"] == l[0].Version {
			if content, err := b.contentOf(ctx, key, l[0].ETag); err != nil {
				return rep, err
			} else if content == was["content"] {
				continue
			}
		}
		// What is new since the last look, oldest first.
		var fresh []s3.Object
		switch {
		case !keeps:
			fresh = l
		case had:
			for _, v := range l {
				if v.Version == was["version_id"] {
					break
				}
				fresh = append([]s3.Object{v}, fresh...)
			}
		default:
			for _, v := range l {
				fresh = append([]s3.Object{v}, fresh...)
				if v.Modified.Before(cutoff) {
					break // how it was when the history begins
				}
			}
		}
		for i, v := range fresh {
			at := v.Modified
			if !keeps {
				at = listedAt
			}
			o := Observation{ID: key, Deleted: v.Removed}
			if !v.Removed {
				content, err := b.contentOf(ctx, key, v.ETag)
				if err != nil {
					return rep, err
				}
				o.Row = objectRow(content, v)
			}
			// The state a first look starts from is nobody's change, and that
			// an object was made is not known to be an accident.
			if first && keeps && i > 0 {
				o.SessionID, o.Actor = outsideSession(at), c.Unattributed
			}
			if err := record(o, at); err != nil {
				return rep, err
			}
		}
		if !keeps && !l[0].Removed && l[0].Size <= maxObjectCopy && copied+l[0].Size <= maxObjectCopies {
			copied += l[0].Size
			if err := b.save(ctx, key); err != nil && !refusal(err) {
				return rep, err
			}
		}
	}
	for _, id := range sortedKeys(known) {
		if _, ok := all[id]; ok {
			continue
		}
		if err := record(Observation{ID: id, Deleted: true}, listedAt); err != nil {
			return rep, err
		}
	}
	return rep, c.l.SaveCheckup(ctx, Checkup{Kind: CleanupStore, Name: c.Src.Name, CheckedAt: c.now(), Recording: true})
}
