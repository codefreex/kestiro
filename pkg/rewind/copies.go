// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
	"github.com/klauspost/compress/zstd"
)

// Copies of files and stored objects, taken before an agent changes them
// (REC-014). A copy is named by its content, so the same content is kept
// once, however many files and moments have it. Copies are compressed and
// sealed with this computer's key: a folder can hold secrets, and a copy must
// not be easier to read than the file was. The name is a keyed hash for the
// same reason.

func init() {
	store.Register("rewind", 10, `ALTER TABLE rewind_file_index ADD COLUMN number TEXT NOT NULL DEFAULT '';`)
	store.Register("rewind", 8, `ALTER TABLE rewind_store_changes ADD COLUMN step TEXT NOT NULL DEFAULT '';`)
	store.Register("rewind", 7, `
CREATE TABLE rewind_copies(
	content TEXT PRIMARY KEY,
	size INTEGER NOT NULL,
	stored INTEGER NOT NULL,
	used_at TEXT NOT NULL
);
CREATE TABLE rewind_file_index(
	source TEXT NOT NULL,
	path TEXT NOT NULL,
	kind TEXT NOT NULL,
	size INTEGER NOT NULL,
	modified INTEGER NOT NULL,
	mode INTEGER NOT NULL,
	content TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	seen_at INTEGER NOT NULL,
	PRIMARY KEY(source, path)
) WITHOUT ROWID;
CREATE TABLE rewind_file_calls(
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	source TEXT NOT NULL,
	session_id TEXT NOT NULL,
	call_key TEXT NOT NULL,
	what TEXT NOT NULL,
	paths TEXT NOT NULL,
	at TEXT NOT NULL
);
CREATE INDEX rewind_file_calls_source ON rewind_file_calls(source, id);
CREATE TABLE rewind_folder_state(
	source TEXT PRIMARY KEY,
	looked_at TEXT NOT NULL,
	files INTEGER NOT NULL DEFAULT 0,
	bytes INTEGER NOT NULL DEFAULT 0,
	waiting INTEGER NOT NULL DEFAULT 0,
	left_out TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE rewind_object_names(
	source TEXT NOT NULL,
	key TEXT NOT NULL,
	version TEXT NOT NULL,
	content TEXT NOT NULL,
	copy TEXT NOT NULL DEFAULT '',
	headers TEXT NOT NULL DEFAULT '{}',
	at TEXT NOT NULL,
	PRIMARY KEY(source, key, version, content)
);`)
}

const (
	copyMagic = "KCP1"
	copyChunk = 64 << 10
)

// ErrNoCopy means that no copy of the content is kept.
var ErrNoCopy = errors.New("no copy of this content is kept")

// copiesDir is where copies live: ~/.kestiro/recovery/copies.
func copiesDir() (string, error) {
	home, err := store.Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "recovery", "copies"), nil
}

func (l *Local) copyPath(content string) (string, error) {
	dir, err := copiesDir()
	if err != nil {
		return "", err
	}
	if len(content) != 64 {
		return "", ErrNoCopy
	}
	if _, err := hex.DecodeString(content); err != nil {
		return "", ErrNoCopy
	}
	return filepath.Join(dir, content[:2], content), nil
}

// contentOf names content without keeping it.
func (l *Local) contentOf(r io.Reader) (content string, size int64, err error) {
	h := hmac.New(sha256.New, l.key)
	size, err = io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil)), size, err
}

func (l *Local) aead(salt []byte) (cipher.AEAD, error) {
	m := hmac.New(sha256.New, l.key)
	m.Write([]byte("copy"))
	m.Write(salt)
	block, err := aes.NewCipher(m.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func chunkNonce(size int, n uint64, last bool) []byte {
	b := make([]byte, size)
	binary.BigEndian.PutUint64(b[size-9:], n)
	if last {
		b[size-1] = 1
	}
	return b
}

type sealWriter struct {
	w    io.Writer
	a    cipher.AEAD
	buf  []byte
	n    uint64
	out  int64
	lens [4]byte
}

func (s *sealWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		if len(s.buf) == copyChunk {
			if err := s.flush(false); err != nil {
				return 0, err
			}
		}
		k := min(copyChunk-len(s.buf), len(p))
		s.buf, p = append(s.buf, p[:k]...), p[k:]
	}
	return total, nil
}

func (s *sealWriter) flush(last bool) error {
	b := s.a.Seal(nil, chunkNonce(s.a.NonceSize(), s.n, last), s.buf, nil)
	s.n++
	s.buf = s.buf[:0]
	binary.BigEndian.PutUint32(s.lens[:], uint32(len(b)))
	if _, err := s.w.Write(s.lens[:]); err != nil {
		return err
	}
	_, err := s.w.Write(b)
	s.out += int64(len(b)) + 4
	return err
}

type openReader struct {
	r    *bufio.Reader
	a    cipher.AEAD
	n    uint64
	buf  []byte
	done bool
}

func (o *openReader) Read(p []byte) (int, error) {
	for len(o.buf) == 0 {
		if o.done {
			return 0, io.EOF
		}
		var lens [4]byte
		if _, err := io.ReadFull(o.r, lens[:]); err != nil {
			return 0, errors.New("a kept copy is damaged")
		}
		n := binary.BigEndian.Uint32(lens[:])
		if n > copyChunk+64 {
			return 0, errors.New("a kept copy is damaged")
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(o.r, b); err != nil {
			return 0, errors.New("a kept copy is damaged")
		}
		_, err := o.r.Peek(1)
		o.done = err != nil
		if o.buf, err = o.a.Open(nil, chunkNonce(o.a.NonceSize(), o.n, o.done), b, nil); err != nil {
			return 0, errors.New("a kept copy is damaged or was sealed on another computer")
		}
		o.n++
	}
	n := copy(p, o.buf)
	o.buf = o.buf[n:]
	return n, nil
}

// keptCopy is a copy that was just made.
type keptCopy struct {
	content      string
	size, stored int64
}

// keepCopy reads r to its end, keeps a copy unless one exists, and notes it.
func (l *Local) keepCopy(ctx context.Context, r io.Reader) (content string, size int64, err error) {
	k, err := l.makeCopy(ctx, r)
	if err != nil {
		return "", 0, err
	}
	return k.content, k.size, l.noteCopies(ctx, l.db, []keptCopy{k})
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// noteCopies notes that copies are needed from now on.
func (l *Local) noteCopies(ctx context.Context, q execer, list []keptCopy) error {
	now := l.now().UTC().Format(timeFormat)
	for _, k := range list {
		if _, err := q.ExecContext(ctx, `INSERT INTO rewind_copies(content, size, stored, used_at) VALUES (?,?,?,?)
			ON CONFLICT(content) DO UPDATE SET used_at = excluded.used_at`, k.content, k.size, k.stored, now); err != nil {
			return fmt.Errorf("note a kept copy: %w", err)
		}
	}
	return nil
}

// makeCopy keeps a copy without noting it.
func (l *Local) makeCopy(ctx context.Context, r io.Reader) (k keptCopy, err error) {
	content, size, stored, err := l.writeCopy(ctx, r)
	return keptCopy{content, size, stored}, err
}

func (l *Local) writeCopy(ctx context.Context, r io.Reader) (content string, size, stored int64, err error) {
	dir, err := copiesDir()
	if err != nil {
		return "", 0, 0, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "new-*")
	if err != nil {
		return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
	}
	defer func() {
		tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", 0, 0, err
	}
	a, err := l.aead(salt)
	if err != nil {
		return "", 0, 0, err
	}
	bw := bufio.NewWriterSize(tmp, 256<<10)
	_, _ = bw.WriteString(copyMagic)
	_, _ = bw.Write(salt)
	sw := &sealWriter{w: bw, a: a, buf: make([]byte, 0, copyChunk)}
	zw, err := zstd.NewWriter(sw, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return "", 0, 0, err
	}
	h := hmac.New(sha256.New, l.key)
	size, err = io.Copy(io.MultiWriter(h, zw), ctxReader{ctx, r})
	if err != nil {
		zw.Close()
		return "", 0, 0, err
	}
	if err := zw.Close(); err != nil {
		return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
	}
	if err := sw.flush(true); err != nil {
		return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
	}
	content = hex.EncodeToString(h.Sum(nil))
	p, err := l.copyPath(content)
	if err != nil {
		return "", 0, 0, err
	}
	if _, err := os.Stat(p); err != nil {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
		}
		if err := os.Rename(tmp.Name(), p); err != nil {
			if _, e := os.Stat(p); e != nil { // another process was not first
				return "", 0, 0, fmt.Errorf("keep a copy: %w", err)
			}
		}
	}
	return content, size, sw.out + int64(len(copyMagic)+len(salt)), nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

type copyReader struct {
	*zstd.Decoder
	f *os.File
}

func (c copyReader) Close() error {
	c.Decoder.Close()
	return c.f.Close()
}

// openCopy opens a kept copy.
func (l *Local) openCopy(content string) (io.ReadCloser, error) {
	p, err := l.copyPath(content)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCopy
	}
	if err != nil {
		return nil, fmt.Errorf("open a kept copy: %w", err)
	}
	br := bufio.NewReaderSize(f, 256<<10)
	head := make([]byte, len(copyMagic)+16)
	if _, err := io.ReadFull(br, head); err != nil || string(head[:len(copyMagic)]) != copyMagic {
		f.Close()
		return nil, errors.New("a kept copy is damaged")
	}
	a, err := l.aead(head[len(copyMagic):])
	if err != nil {
		f.Close()
		return nil, err
	}
	zr, err := zstd.NewReader(&openReader{r: br, a: a}, zstd.WithDecoderConcurrency(1))
	if err != nil {
		f.Close()
		return nil, err
	}
	return copyReader{zr, f}, nil
}

func (l *Local) hasCopy(content string) bool {
	p, err := l.copyPath(content)
	if err != nil {
		return false
	}
	_, err = os.Stat(p)
	return err == nil
}

// CopiesKept is how many copies there are and the room they take.
func (l *Local) CopiesKept(ctx context.Context) (n, bytes int64, err error) {
	err = l.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(stored), 0) FROM rewind_copies`).Scan(&n, &bytes)
	if err != nil {
		return 0, 0, fmt.Errorf("count the kept copies: %w", err)
	}
	return n, bytes, nil
}

// dropOldCopies removes copies that no folder has as its current content and
// that no recorded change needed for as long as the longest history is kept.
func (l *Local) dropOldCopies(ctx context.Context) error {
	var days int
	if err := l.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(retention_days), 14) FROM rewind_store_sources WHERE kind IN ('files','storage')`).Scan(&days); err != nil {
		return err
	}
	cutoff := l.now().Add(-time.Duration(days+1) * 24 * time.Hour).UTC().Format(timeFormat)
	rows, err := l.db.QueryContext(ctx, `SELECT content FROM rewind_copies c WHERE used_at < ? AND NOT EXISTS (SELECT 1 FROM rewind_file_index i WHERE i.content = c.content) LIMIT 50000`, cutoff)
	if err != nil {
		return err
	}
	var gone []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			rows.Close()
			return err
		}
		gone = append(gone, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range gone {
		p, err := l.copyPath(c)
		if err != nil {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			continue // in use; the next clean-up gets it
		}
		if _, err := l.db.ExecContext(ctx, `DELETE FROM rewind_copies WHERE content = ?`, c); err != nil {
			return err
		}
	}
	_, err = l.db.ExecContext(ctx, `DELETE FROM rewind_object_names WHERE at < ? AND copy <> '' AND NOT EXISTS (SELECT 1 FROM rewind_copies c WHERE c.content = copy)`, cutoff)
	return err
}
