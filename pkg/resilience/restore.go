// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // storage names its objects by it
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/rewind/s3"
)

// maxTestBytes is the largest backup that is restored as a test.
const maxTestBytes = 50 << 30

// RestoreResult is a restore test: what was restored, and how long it took.
type RestoreResult struct {
	Copy   Copy   `json:"copy"`
	Passed bool   `json:"passed"`
	Image  string `json:"image,omitempty"`
	// How long each part took. TotalMS is the recovery time: from the start
	// of fetching the backup to the last check.
	FetchMS int64 `json:"fetch_ms"`
	StartMS int64 `json:"start_ms"`
	LoadMS  int64 `json:"load_ms"`
	CheckMS int64 `json:"check_ms"`
	TotalMS int64 `json:"total_ms"`

	Tables []TableRows `json:"tables,omitempty"`
	Rows   int64       `json:"rows"`
	Files  int         `json:"files"`
	// Compared is how many files were compared with the originals.
	Compared int      `json:"compared"`
	Problems []string `json:"problems"`
	Notes    []string `json:"notes"`
	// Manual tests were done by a person, who told Kestiro the time.
	Manual bool `json:"manual,omitempty"`
}

// TableRows is a restored table next to the one in use.
type TableRows struct {
	Name string `json:"name"`
	Rows int64  `json:"rows"`
	// Live is the number of rows in the database in use; -1 when the table
	// is not there, nil when it was not compared.
	Live *int64 `json:"live"`
}

func (e *Engine) restoreDue(it Item) bool {
	c, err := parseConfig(it.Kind, it.Config)
	if err != nil {
		return false
	}
	b, ok := c.(*Backup)
	if !ok || b.TestEveryDays == 0 || b.Holds == HoldsCloud {
		return false
	}
	if it.Restore == nil {
		return true
	}
	wait := time.Duration(b.TestEveryDays) * 24 * time.Hour
	if it.Restore.Status == StatusFailed {
		wait = min(wait, 6*time.Hour)
	}
	return e.now().Sub(it.Restore.StartedAt) >= wait
}

// TestRestore restores the newest backup into a throwaway place, checks it,
// measures the time, and removes everything again.
func (e *Engine) TestRestore(ctx context.Context, ref, by string) (*Run, error) {
	it, err := e.Item(ctx, KindBackup, ref)
	if err != nil {
		return nil, err
	}
	c, err := parseConfig(it.Kind, it.Config)
	if err != nil {
		return nil, err
	}
	b, ok := c.(*Backup)
	if !ok {
		return nil, core.Usage("only backups can be restored as a test")
	}
	if b.Holds == HoldsCloud {
		return nil, core.Usage("Kestiro does not start databases in your cloud account, because that costs money. Restore the newest backup there by hand and tell Kestiro how long it took: kestiro backups tested %s --minutes N", it.Name)
	}
	if !e.lock(it.ID) {
		return nil, ErrBusy
	}
	r := &Run{ItemID: it.ID, What: "restore", StartedAt: e.now(), By: by}
	res := &RestoreResult{Problems: []string{}, Notes: []string{}}
	err = e.testRestore(ctx, b, res)
	e.unlock(it.ID)
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	switch {
	case err != nil:
		r.Status, r.Summary = StatusFailed, plain(err)
	case len(res.Problems) > 0:
		r.Status, r.Summary = StatusAttention, res.Problems[0]
	default:
		res.Passed = true
		r.Status = StatusOK
		what := plural(res.Files, "file", "files")
		if len(res.Tables) > 0 {
			what = fmt.Sprintf("%s with %s", plural(len(res.Tables), "table", "tables"), plural(int(res.Rows), "row", "rows"))
		}
		r.Summary = fmt.Sprintf("Restored %s in %s.", what, Took(res.TotalMS))
	}
	r.FinishedAt = time.Time{}
	if serr := e.saveRun(ctx, r, res); serr != nil {
		return nil, serr
	}
	// The answers of the check use the newest test.
	if _, cerr := e.Check(ctx, it.ID, by); cerr != nil && err == nil && !errors.Is(cerr, ErrBusy) {
		return r, cerr
	}
	return r, err
}

// Tested keeps a restore test that a person did by hand.
func (e *Engine) Tested(ctx context.Context, ref, by, note string, took time.Duration, passed bool) (*Run, error) {
	it, err := e.Item(ctx, KindBackup, ref)
	if err != nil {
		return nil, err
	}
	if took <= 0 || took > 31*24*time.Hour {
		return nil, core.Usage("say how long the restore took, in minutes")
	}
	res := &RestoreResult{Manual: true, Passed: passed, TotalMS: took.Milliseconds(), Problems: []string{}, Notes: []string{}}
	if note != "" {
		res.Notes = append(res.Notes, note)
	}
	r := &Run{ItemID: it.ID, What: "restore", StartedAt: e.now(), By: by, Status: StatusOK, Summary: fmt.Sprintf("Restored by hand in %s.", tookText(took))}
	if !passed {
		r.Status, r.Summary = StatusAttention, "Restored by hand, but the result was not usable."
		res.Problems = append(res.Problems, r.Summary)
	}
	if err := e.saveRun(ctx, r, res); err != nil {
		return nil, err
	}
	_, err = e.Check(ctx, it.ID, by)
	return r, err
}

func tookText(d time.Duration) string { return Took(d.Milliseconds()) }

func (e *Engine) testRestore(ctx context.Context, b *Backup, res *RestoreResult) error {
	if b.Holds == HoldsObjects {
		return e.testObjects(ctx, b, res)
	}
	list, err := e.copies(ctx, b)
	if err != nil {
		return err
	}
	var c *Copy
	for i := range list {
		if !list[i].Unfinished {
			c = &list[i]
			break
		}
	}
	if c == nil {
		return errors.New("there is no backup to restore")
	}
	res.Copy = *c
	if c.Size == 0 {
		res.Problems = append(res.Problems, c.Name+" is empty.")
		return nil
	}
	if c.Size > maxTestBytes {
		return fmt.Errorf("%s is %s; Kestiro tests backups of up to %s", c.Name, size(c.Size), size(maxTestBytes))
	}
	if b.Holds != HoldsFiles {
		if err := e.Databases.Ready(ctx); err != nil {
			return err
		}
	}
	if err := mkdir(filepath.Join(e.Home, "readiness")); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Join(e.Home, "readiness"), "restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if b.Holds == HoldsFiles {
		return e.testFiles(ctx, b, *c, tmp, res)
	}
	return e.testDatabase(ctx, b, *c, tmp, res)
}

// fetch copies a backup to this computer and returns the file.
func (e *Engine) fetch(ctx context.Context, b *Backup, c Copy, tmp string) (string, error) {
	e.say("Fetching %s (%s)", c.Name, size(c.Size))
	r, err := e.open(ctx, b, c)
	if err != nil {
		return "", fmt.Errorf("%s cannot be read: %w", c.Name, err)
	}
	defer r.Close()
	p := filepath.Join(tmp, "backup")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(f, &ctxReader{ctx, io.LimitReader(r, maxTestBytes+1)})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("fetching %s stopped: %w", c.Name, err)
	}
	if n != c.Size {
		return "", fmt.Errorf("%s changed while it was read", c.Name)
	}
	return p, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, context.Cause(c.ctx)
	}
	return c.r.Read(p)
}

var errEncrypted = errors.New("this backup is encrypted, so Kestiro cannot restore it here; test it by hand and record the result with kestiro backups tested")

// unpacked opens a file and takes the compression off.
func unpacked(p string) (*bufio.Reader, func(), error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(f, 1<<16)
	h, _ := br.Peek(32)
	closer := func() { f.Close() }
	switch {
	case bytes.HasPrefix(h, []byte{0x1f, 0x8b}):
		z, err := gzip.NewReader(br)
		if err != nil {
			f.Close()
			return nil, nil, fmt.Errorf("the backup is damaged: %w", err)
		}
		return bufio.NewReaderSize(z, 1<<16), closer, nil
	case bytes.HasPrefix(h, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		z, err := zstd.NewReader(br)
		if err != nil {
			f.Close()
			return nil, nil, fmt.Errorf("the backup is damaged: %w", err)
		}
		return bufio.NewReaderSize(z, 1<<16), func() { z.Close(); f.Close() }, nil
	case bytes.HasPrefix(h, []byte("BZh")):
		return bufio.NewReaderSize(bzip2.NewReader(br), 1<<16), closer, nil
	case bytes.HasPrefix(h, []byte("age-encryption.org")), bytes.HasPrefix(h, []byte("-----BEGIN PGP")), bytes.HasPrefix(h, []byte("Salted__")), len(h) > 1 && (h[0] == 0x85 || h[0] == 0x8c):
		f.Close()
		return nil, nil, errEncrypted
	case bytes.HasPrefix(h, []byte{0xfd, '7', 'z', 'X', 'Z'}):
		f.Close()
		return nil, nil, errors.New("Kestiro does not open xz files; use gzip or zstd for the backup, or test it by hand")
	}
	return br, closer, nil
}

var (
	pgVersion = regexp.MustCompile(`Dumped (?:from database|by pg_dump) version (\d+)(?:\.(\d+))?`)
	pgCustom  = regexp.MustCompile(`(\d{1,2})\.\d+(?:\.\d+)?`)
	myVersion = regexp.MustCompile(`(?m)^-- Server version\s+(\d+)\.(\d+)`)
	mariaDump = regexp.MustCompile(`(?i)mariadb`)
	noRole    = regexp.MustCompile(`role "([^"]+)" does not exist`)
)

// engineOf works out from the start of a dump which database made it.
func engineOf(holds string, head []byte) (image, format string, err error) {
	switch holds {
	case HoldsPostgres:
		major := 0
		format = "sql"
		if bytes.HasPrefix(head, []byte("PGDMP")) {
			format = "custom"
			for _, m := range pgCustom.FindAllSubmatch(head[:min(len(head), 512)], -1) {
				if n, _ := strconv.Atoi(string(m[1])); n >= 9 && n < 40 {
					major = max(major, n)
				}
			}
		} else if bytes.Contains(head[:min(len(head), 512)], []byte("toc.dat")) {
			format = "tar"
		} else if !bytes.Contains(head, []byte("PostgreSQL database")) && !regexp.MustCompile(`(?i)create |copy |insert |set `).Match(head) {
			return "", "", core.Usage("Kestiro does not know this kind of backup. It restores files made by pg_dump and pg_dumpall")
		}
		for _, m := range pgVersion.FindAllSubmatch(head, -1) {
			n, _ := strconv.Atoi(string(m[1]))
			major = max(major, n)
		}
		switch {
		case major == 0:
			major = 17
		case major < 10:
			return fmt.Sprintf("postgres:%d.6-alpine", major), format, nil
		}
		return fmt.Sprintf("postgres:%d-alpine", major), format, nil
	case HoldsMySQL:
		if !regexp.MustCompile(`(?i)create |insert |drop |set |-- mysql|-- mariadb`).Match(head) {
			return "", "", core.Usage("Kestiro does not know this kind of backup. It restores files made by mysqldump and mariadb-dump")
		}
		m := myVersion.FindSubmatch(head)
		if mariaDump.Match(head) {
			if m != nil {
				return fmt.Sprintf("mariadb:%s.%s", m[1], m[2]), "sql", nil
			}
			return "mariadb:11.4", "sql", nil
		}
		if m != nil && string(m[1]) != "5" {
			v := string(m[1]) + "." + string(m[2])
			if v == "8.0" || v == "8.4" || m[1][0] == '9' {
				return "mysql:" + v, "sql", nil
			}
		}
		return "mysql:8.4", "sql", nil
	}
	return "", "", fmt.Errorf("Kestiro cannot restore %s", holds)
}

func (e *Engine) testDatabase(ctx context.Context, b *Backup, c Copy, tmp string, res *RestoreResult) error {
	// What can take long without being part of a recovery comes first: the
	// program of the database.
	begin := time.Now()
	p, err := e.fetch(ctx, b, c, tmp)
	if err != nil {
		return err
	}
	res.FetchMS = time.Since(begin).Milliseconds()
	head, closeHead, err := unpacked(p)
	if err != nil {
		return err
	}
	first := make([]byte, 64<<10)
	n, rerr := io.ReadFull(head, first)
	closeHead()
	if n == 0 {
		res.Problems = append(res.Problems, "The backup cannot be read: "+plain(rerr)+".")
		return nil
	}
	image, format, err := engineOf(b.Holds, first[:n])
	if err != nil {
		return err
	}
	res.Image = orElse(b.Image, image)
	if err := e.Databases.image(ctx, res.Image); err != nil {
		return err
	}
	e.say("Starting a throwaway database (%s)", res.Image)
	t := time.Now()
	db, err := e.startDatabase(ctx, b.Holds, res.Image)
	if err != nil {
		return err
	}
	defer e.Databases.remove(db.name)
	res.StartMS = time.Since(t).Milliseconds()
	e.say("Restoring")
	t = time.Now()
	in, closeIn, err := unpacked(p)
	if err != nil {
		return err
	}
	tail := &tailReader{r: &ctxReader{ctx, in}}
	bad, err := db.load(ctx, tail, format)
	closeIn()
	if err != nil {
		return err
	}
	if tail.err != nil {
		res.Problems = append(res.Problems, "The backup is cut off or damaged: "+plain(tail.err)+".")
	}
	if format == "sql" && tail.err == nil && !tail.complete(b.Holds, first[:n]) {
		res.Problems = append(res.Problems, "The backup ends before its last line, so the job that made it stopped halfway.")
	}
	res.LoadMS = time.Since(t).Milliseconds()
	t = time.Now()
	roles := map[string]bool{}
	var errs []string
	for _, line := range strings.Split(bad, "\n") {
		if m := noRole.FindStringSubmatch(line); m != nil {
			roles[m[1]] = true
			continue
		}
		if isDatabaseError(line) {
			errs = append(errs, strings.TrimSpace(line))
		}
	}
	if len(roles) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("The backup does not hold the database users %s. Create them again after a real recovery, for example with pg_dumpall --roles-only.", strings.Join(sortedKeys(roles), ", ")))
	}
	for i, m := range errs {
		if i == 5 {
			res.Problems = append(res.Problems, fmt.Sprintf("and %d more errors", len(errs)-5))
			break
		}
		res.Problems = append(res.Problems, "The database refused part of it: "+plain(errors.New(m)))
	}
	if res.Tables, err = db.tables(ctx); err != nil {
		return err
	}
	for _, x := range res.Tables {
		res.Rows += x.Rows
	}
	if len(res.Tables) == 0 {
		res.Problems = append(res.Problems, "No table came back.")
	}
	for _, r := range b.Rules {
		n, sample, err := db.rule(ctx, r.SQL)
		switch {
		case err != nil:
			res.Problems = append(res.Problems, fmt.Sprintf("Rule %q could not be checked: %v", r.Name, plain(err)))
		case n > 0:
			res.Problems = append(res.Problems, fmt.Sprintf("Rule %q: %s wrong, for example %s", r.Name, plural(n, "row is", "rows are"), sample))
		}
	}
	res.CheckMS = time.Since(t).Milliseconds()
	res.TotalMS = max(1, res.FetchMS+res.StartMS+res.LoadMS+res.CheckMS)
	if b.Protects != "" {
		if err := e.compareLive(ctx, b, c, res); err != nil {
			res.Notes = append(res.Notes, "It was not compared with the database in use: "+plain(err))
		}
	}
	return nil
}

// tailReader remembers the end of what was read, and why it ended.
type tailReader struct {
	r    io.Reader
	last []byte
	err  error
}

func (t *tailReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.last = append(t.last, p[:n]...)
	if len(t.last) > 4096 {
		t.last = append([]byte{}, t.last[len(t.last)-2048:]...)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		t.err = err
		return n, io.EOF // let the database finish with what there is
	}
	return n, err
}

// complete looks for the last line that the dump programs write.
func (t *tailReader) complete(holds string, head []byte) bool {
	switch {
	case holds == HoldsPostgres && bytes.Contains(head, []byte("-- PostgreSQL database dump\n")), holds == HoldsPostgres && bytes.Contains(head, []byte("-- PostgreSQL database cluster dump\n")):
		return bytes.Contains(t.last, []byte("dump complete"))
	case holds == HoldsMySQL && (bytes.Contains(head, []byte("-- MySQL dump")) || bytes.Contains(head, []byte("-- MariaDB dump"))):
		return bytes.Contains(t.last, []byte("-- Dump completed"))
	}
	return true
}

func isDatabaseError(line string) bool {
	return strings.Contains(line, "ERROR") || strings.HasPrefix(line, "pg_restore: error") || strings.Contains(line, "FATAL")
}

type testDB struct {
	c     Containers
	name  string
	mysql string // the client program of MySQL or MariaDB
}

func (e *Engine) startDatabase(ctx context.Context, holds, image string) (*testDB, error) {
	d := &testDB{c: e.Databases}
	var err error
	var ping []string
	if holds == HoldsPostgres {
		d.name, err = d.c.start(ctx, image, "postgres", "POSTGRES_HOST_AUTH_METHOD=trust")
		ping = []string{"pg_isready", "-h", "127.0.0.1", "-U", "postgres"}
	} else {
		d.name, err = d.c.start(ctx, image, "mysql", "MYSQL_ALLOW_EMPTY_PASSWORD=yes", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD=yes", "MYSQL_ROOT_HOST=%")
	}
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*testDB, error) { d.c.remove(d.name); return nil, err }
	if holds == HoldsMySQL {
		d.mysql = "mysql"
		if _, _, err := d.c.exec(ctx, d.name, nil, "sh", "-c", "command -v mysql"); err != nil {
			d.mysql = "mariadb"
		}
		ping = []string{d.mysql, "-h127.0.0.1", "-uroot", "-N", "-e", "SELECT 1"}
	}
	until := time.Now().Add(3 * time.Minute)
	for {
		if _, _, err := d.c.exec(ctx, d.name, nil, ping...); err == nil {
			break
		}
		if ctx.Err() != nil {
			return fail(context.Cause(ctx))
		}
		if out, _, err := d.c.run(ctx, nil, "inspect", "--format", "{{.State.Running}}", d.name); err != nil || strings.TrimSpace(out) != "true" {
			return fail(errors.New("the throwaway database stopped by itself; the image may not fit this backup"))
		}
		if time.Now().After(until) {
			return fail(errors.New("the throwaway database did not start within three minutes"))
		}
		time.Sleep(250 * time.Millisecond)
	}
	if holds == HoldsPostgres {
		_, bad, err := d.c.exec(ctx, d.name, nil, "createdb", "-h", "127.0.0.1", "-U", "postgres", "restored")
		if err != nil {
			return fail(errors.New(lastLine(bad, err)))
		}
	} else if _, bad, err := d.c.exec(ctx, d.name, nil, d.mysql, "-h127.0.0.1", "-uroot", "-e", "CREATE DATABASE restored"); err != nil {
		return fail(errors.New(lastLine(bad, err)))
	}
	return d, nil
}

// load gives the backup to the database's own program and returns what it
// complained about.
func (d *testDB) load(ctx context.Context, in io.Reader, format string) (string, error) {
	var args []string
	switch {
	case d.mysql != "":
		args = []string{d.mysql, "-h127.0.0.1", "-uroot", "--force", "restored"}
	case format == "custom", format == "tar":
		args = []string{"pg_restore", "-h", "127.0.0.1", "-U", "postgres", "--no-owner", "--no-privileges", "-d", "restored"}
	default:
		args = []string{"psql", "-X", "-q", "-h", "127.0.0.1", "-U", "postgres", "-d", "restored"}
	}
	_, bad, err := d.c.exec(ctx, d.name, in, args...)
	if ctx.Err() != nil {
		return "", context.Cause(ctx)
	}
	if err != nil && strings.TrimSpace(bad) == "" {
		return "", fmt.Errorf("the restore stopped: %w", err)
	}
	return bad, nil
}

func (d *testDB) query(ctx context.Context, database, q string) ([][]string, error) {
	var args []string
	if d.mysql != "" {
		args = []string{d.mysql, "-h127.0.0.1", "-uroot", "-N", "-B", "-e", q}
		if database != "" {
			args = append(args, database)
		}
	} else {
		args = []string{"psql", "-X", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", "postgres", "-d", orElse(database, "restored"), "-c", q}
	}
	out, bad, err := d.c.exec(ctx, d.name, nil, args...)
	if err != nil {
		return nil, errors.New(lastLine(bad, err))
	}
	var rows [][]string
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if l != "" {
			rows = append(rows, strings.Split(strings.TrimRight(l, "\r"), "\t"))
		}
	}
	return rows, nil
}

// databases are those that a restore filled: a dump can name its own.
func (d *testDB) databases(ctx context.Context) ([]string, error) {
	q := `SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname <> 'restored', datname`
	if d.mysql != "" {
		q = `SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ('mysql','sys','performance_schema','information_schema') ORDER BY schema_name <> 'restored', schema_name`
	}
	rows, err := d.query(ctx, "", q)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		out = append(out, r[0])
	}
	return out, nil
}

func (d *testDB) tables(ctx context.Context) ([]TableRows, error) {
	dbs, err := d.databases(ctx)
	if err != nil {
		return nil, err
	}
	var out []TableRows
	for _, name := range dbs {
		if d.mysql == "" {
			rows, err := d.query(ctx, name, `SELECT CASE WHEN n.nspname = 'public' THEN '' ELSE n.nspname || '.' END || c.relname,
				(xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text
				FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' ORDER BY 1`)
			if err != nil {
				return nil, fmt.Errorf("count the restored rows: %w", err)
			}
			for _, r := range rows {
				n, _ := strconv.ParseInt(r[len(r)-1], 10, 64)
				out = append(out, TableRows{Name: r[0], Rows: n})
			}
			continue
		}
		rows, err := d.query(ctx, "", `SELECT table_name FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND table_schema = '`+strings.ReplaceAll(name, "'", "''")+`' ORDER BY table_name`)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			c, err := d.query(ctx, name, "SELECT COUNT(*) FROM `"+strings.ReplaceAll(r[0], "`", "``")+"`")
			if err != nil {
				return nil, fmt.Errorf("count the restored rows: %w", err)
			}
			n, _ := strconv.ParseInt(c[0][0], 10, 64)
			out = append(out, TableRows{Name: r[0], Rows: n})
		}
	}
	return out, nil
}

// rule counts the rows a rule returns, in the database that has them.
func (d *testDB) rule(ctx context.Context, q string) (int, string, error) {
	dbs, err := d.databases(ctx)
	if err != nil {
		return 0, "", err
	}
	var last error
	for _, name := range dbs {
		rows, err := d.query(ctx, name, strings.TrimRight(strings.TrimSpace(q), ";"))
		if err != nil {
			last = err
			continue
		}
		if len(rows) == 0 {
			return 0, "", nil
		}
		return len(rows), strings.Join(rows[0], ", "), nil
	}
	return 0, "", last
}

// compareLive looks whether tables of the database in use are missing in the
// backup, or came back empty.
func (e *Engine) compareLive(ctx context.Context, b *Backup, c Copy, res *RestoreResult) error {
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	src, err := l.Source(ctx, b.Protects)
	if err != nil {
		return err
	}
	q, err := openReader(ctx, src)
	if err != nil {
		return err
	}
	defer q.close()
	live, err := q.counts(ctx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for i := range res.Tables {
		t := &res.Tables[i]
		have[strings.ToLower(t.Name)] = true
		n, ok := live[strings.ToLower(t.Name)]
		if !ok {
			n = -1
		}
		t.Live = &n
		if ok && t.Rows == 0 && n > 0 {
			res.Problems = append(res.Problems, fmt.Sprintf("Table %s came back empty; the database in use has %s.", t.Name, plural(int(n), "row", "rows")))
		} else if ok && n > 20 && t.Rows < n/2 {
			res.Problems = append(res.Problems, fmt.Sprintf("Table %s came back with %d rows; the database in use has %d.", t.Name, t.Rows, n))
		}
	}
	var missing []string
	for name, n := range live {
		if !have[name] && n > 0 && !strings.HasPrefix(name, "kestiro_") && !strings.Contains(name, ".") {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		res.Problems = append(res.Problems, fmt.Sprintf("The backup does not hold the tables %s.", strings.Join(missing[:min(len(missing), 10)], ", ")))
	}
	return nil
}

// ------------------------------------------------------------------- files

func (e *Engine) testFiles(ctx context.Context, b *Backup, c Copy, tmp string, res *RestoreResult) error {
	begin := time.Now()
	out := filepath.Join(tmp, "files")
	if err := mkdir(out); err != nil {
		return err
	}
	// strip is a folder at the top that the archive program added.
	var err error
	if c.Folder {
		err = copyTree(ctx, filepath.Join(b.Folder, filepath.FromSlash(c.Name)), out, res)
		res.LoadMS = time.Since(begin).Milliseconds()
	} else {
		var p string
		if p, err = e.fetch(ctx, b, c, tmp); err != nil {
			return err
		}
		res.FetchMS = time.Since(begin).Milliseconds()
		t := time.Now()
		err = unpack(ctx, p, c.Name, out, res)
		res.LoadMS = time.Since(t).Milliseconds()
	}
	if err != nil {
		if errors.Is(err, errEncrypted) || errors.Is(err, errUnknownArchive) || ctx.Err() != nil {
			return err
		}
		res.Problems = append(res.Problems, "The backup could not be unpacked: "+plain(err)+".")
		return nil
	}
	t := time.Now()
	if res.Files == 0 {
		res.Problems = append(res.Problems, "No file came back.")
		return nil
	}
	if strange, looked := looksEncrypted(ctx, out, 2000); strange >= 5 && strange*5 >= looked {
		res.Problems = append(res.Problems, fmt.Sprintf("%d of %d files that were looked at are unreadable: they look encrypted. An older backup may still be good.", strange, looked))
	}
	if b.Protects != "" {
		if st, err := os.Stat(b.Protects); err == nil && st.IsDir() {
			compareFiles(ctx, b.Protects, out, c.At, res)
		} else {
			res.Notes = append(res.Notes, "It was not compared with the originals: "+b.Protects+" is not there.")
		}
	}
	res.CheckMS = time.Since(t).Milliseconds()
	res.TotalMS = max(1, res.FetchMS+res.LoadMS+res.CheckMS)
	return nil
}

var errUnknownArchive = core.Usage("Kestiro does not know this kind of backup. It restores tar (also with gzip, zstd or bzip2) and zip files, and plain folders")

func unpack(ctx context.Context, p, name, out string, res *RestoreResult) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	head := make([]byte, 4)
	_, _ = io.ReadFull(f, head)
	f.Close()
	var left int64 = maxTestBytes
	put := func(name string, mode fs.FileMode, r io.Reader) error {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		rel := filepath.FromSlash(strings.TrimLeft(strings.ReplaceAll(name, `\`, "/"), "/"))
		if !filepath.IsLocal(rel) {
			return fmt.Errorf("it holds a file outside its own folder: %s", name)
		}
		dst := filepath.Join(out, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		w, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		n, err := io.Copy(w, io.LimitReader(r, left+1))
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if left -= n; left < 0 {
			return fmt.Errorf("unpacked it is larger than %s", size(maxTestBytes))
		}
		res.Files++
		return err
	}
	if bytes.Equal(head, []byte("PK\x03\x04")) {
		z, err := zip.OpenReader(p)
		if err != nil {
			return err
		}
		defer z.Close()
		for _, x := range z.File {
			if x.FileInfo().IsDir() || !x.Mode().IsRegular() {
				continue
			}
			if x.Flags&1 != 0 {
				return errEncrypted
			}
			r, err := x.Open()
			if err != nil {
				return err
			}
			err = put(x.Name, x.Mode(), r)
			r.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	r, done, err := unpacked(p)
	if err != nil {
		return err
	}
	defer done()
	if h, _ := r.Peek(262); len(h) < 262 || string(h[257:262]) != "ustar" {
		return errUnknownArchive
	}
	t := tar.NewReader(r)
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue // links are not followed: they could lead anywhere
		}
		if err := put(h.Name, fs.FileMode(h.Mode), t); err != nil {
			return err
		}
	}
}

func copyTree(ctx context.Context, from, to string, res *RestoreResult) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		r, err := os.Open(p)
		if err != nil {
			return err
		}
		defer r.Close()
		dst := filepath.Join(to, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		w, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err = io.Copy(w, r); err != nil {
			w.Close()
			return err
		}
		res.Files++
		return w.Close()
	})
}

// compareFiles compares the originals that did not change since the backup.
func compareFiles(ctx context.Context, live, restored string, at time.Time, res *RestoreResult) {
	// An archive often holds the folder itself, or the way to it.
	root := restored
	base := filepath.Base(live)
	_ = filepath.WalkDir(restored, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == base {
			root = p
			return filepath.SkipAll
		}
		return nil
	})
	missing, wrong := []string{}, []string{}
	_ = filepath.WalkDir(live, func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return nil
		}
		if d.IsDir() && rewind.LeftOut(d.Name()) {
			return filepath.SkipDir
		}
		st, serr := d.Info()
		if serr != nil || !st.Mode().IsRegular() || !st.ModTime().Before(at.Add(-time.Minute)) || res.Compared >= 5000 {
			return nil
		}
		rel, err := filepath.Rel(live, p)
		if err != nil {
			return nil
		}
		res.Compared++
		other := filepath.Join(root, rel)
		ot, err := os.Stat(other)
		if err != nil {
			missing = append(missing, filepath.ToSlash(rel))
			return nil
		}
		if ot.Size() != st.Size() || hashOf(p) != hashOf(other) {
			wrong = append(wrong, filepath.ToSlash(rel))
		}
		return nil
	})
	sample := func(l []string) string { return strings.Join(l[:min(len(l), 3)], ", ") }
	if len(missing) > 0 {
		res.Problems = append(res.Problems, fmt.Sprintf("%s older than the backup not in it, for example %s.", plural(len(missing), "file is", "files are"), sample(missing)))
	}
	if len(wrong) > 0 {
		res.Problems = append(res.Problems, fmt.Sprintf("%s in the backup than the original, though the original did not change: %s.", plural(len(wrong), "file is different", "files are different"), sample(wrong)))
	}
}

func hashOf(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ------------------------------------------------------------------ storage

// testObjects reads a sample of objects and of their older versions back.
func (e *Engine) testObjects(ctx context.Context, b *Backup, res *RestoreResult) error {
	c, err := e.bucket(ctx, b.Storage)
	if err != nil {
		return err
	}
	var now, old []s3.Object
	seen := 0
	err = c.Versions(ctx, b.Prefix, func(o s3.Object) error {
		if o.Removed || o.Size > 200<<20 {
			return nil
		}
		seen++
		l := &now
		if !o.Latest {
			l = &old
		}
		if len(*l) < 40 {
			*l = append(*l, o)
		} else if i := rand.IntN(seen); i < 40 {
			(*l)[i] = o
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(now)+len(old) == 0 {
		return errors.New("the storage is empty")
	}
	begin := time.Now()
	res.Copy = Copy{Name: c.Bucket(), At: e.now()}
	for _, o := range append(now, old...) {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		r, _, _, err := c.Get(ctx, o.Key, o.Version)
		if err != nil {
			res.Problems = append(res.Problems, fmt.Sprintf("%s could not be read back: %s.", o.Key, plain(err)))
			continue
		}
		h := md5.New() //nolint:gosec // compared with the storage's own tag
		n, err := io.Copy(h, r)
		r.Close()
		tag := strings.Trim(o.ETag, `"`)
		switch {
		case err != nil || n != o.Size:
			res.Problems = append(res.Problems, fmt.Sprintf("%s came back with %d of %d bytes.", o.Key, n, o.Size))
		case len(tag) == 32 && !strings.Contains(tag, "-") && tag != hex.EncodeToString(h.Sum(nil)):
			res.Notes = append(res.Notes, o.Key+" has a tag that is not its checksum; storage that encrypts objects does that.")
		}
		res.Files++
		res.Copy.Size += n
	}
	res.LoadMS = time.Since(begin).Milliseconds()
	res.TotalMS = max(1, res.LoadMS)
	res.Notes = append(res.Notes, fmt.Sprintf("Read back a sample of %s and %s out of %d. The time is for the sample, not for everything.", plural(len(now), "object", "objects"), plural(len(old), "older version", "older versions"), seen))
	return nil
}

// CanRestore says why databases cannot be restored on this computer; nil
// when they can.
func (e *Engine) CanRestore(ctx context.Context) error { return e.Databases.Ready(ctx) }
