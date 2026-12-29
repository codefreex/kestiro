// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/guard/recorder"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/rewind/placetest"
	"github.com/codefreex/kestiro/pkg/store"
)

type kit struct {
	*Engine
	t   *testing.T
	ctx context.Context
	l   *rewind.Local
	dir string
}

func setup(t *testing.T) *kit {
	t.Helper()
	home := t.TempDir()
	t.Setenv("KESTIRO_HOME", home)
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(home, "kestiro.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l, err := rewind.OpenLocal(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	return &kit{Engine: &Engine{DB: db, Findings: findings.New(db, findings.Options{}), Home: home, Approvals: approvals.New(db, approvals.Options{})}, t: t, ctx: ctx, l: l, dir: t.TempDir()}
}

func (k *kit) save(kind Kind, name string, every int, cfg any) Item {
	k.t.Helper()
	it, err := k.Save(k.ctx, kind, name, every, cfg)
	if err != nil {
		k.t.Fatal(err)
	}
	return it
}

func (k *kit) run(it Item) *Run {
	k.t.Helper()
	r, err := k.Check(k.ctx, it.ID, "anna")
	if err != nil {
		k.t.Fatal(err)
	}
	return r
}

func into[T any](t *testing.T, r *Run) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.Result, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (k *kit) open() []findings.Finding {
	k.t.Helper()
	l, err := k.Findings.List(k.ctx, findings.Filter{Sources: []string{"kestiro"}})
	if err != nil {
		k.t.Fatal(err)
	}
	var out []findings.Finding
	for _, f := range l {
		if f.Status == "open" {
			out = append(out, f)
		}
	}
	return out
}

// lite makes a recorded SQLite database.
func (k *kit) lite(name, script string) *sql.DB {
	k.t.Helper()
	p := filepath.Join(k.dir, name+".db")
	if err := k.l.SaveSource(k.ctx, rewind.Source{Name: name, Engine: rewind.SQLite, DSN: p}); err != nil {
		k.t.Fatal(err)
	}
	if err := rewind.CreateSQLite(k.ctx, p); err != nil {
		k.t.Fatal(err)
	}
	t, err := rewind.Open(k.ctx, rewind.SQLite, p, name)
	if err != nil {
		k.t.Fatal(err)
	}
	k.t.Cleanup(func() { t.Close() })
	if _, err := t.DB.Exec(script); err != nil {
		k.t.Fatal(err)
	}
	return t.DB
}

func write(t *testing.T, p, text string, at time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if !at.IsZero() {
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

func test(res BackupResult, id string) Test {
	for _, x := range res.Tests {
		if x.ID == id {
			return x
		}
	}
	return Test{}
}

func tarOf(t *testing.T, to, dir string) {
	t.Helper()
	f, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z := gzip.NewWriter(f)
	w := tar.NewWriter(z)
	if err := w.AddFS(os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
}

// ------------------------------------------------------------------ backups

// The restore test runs later, from another folder, so the folder that is
// backed up is saved with its full path.
func TestREQ_EID010_BackedUpFolderIsSavedWithItsFullPath(t *testing.T) {
	k := setup(t)
	site, box := filepath.Join(k.dir, "site"), filepath.Join(k.dir, "backups")
	write(t, filepath.Join(site, "page.html"), "<h1>Page</h1>", time.Time{})
	write(t, filepath.Join(box, "readme.part"), "x", time.Time{})
	t.Chdir(k.dir)
	it := k.save(KindBackup, "Website", 0, Backup{Holds: HoldsFiles, Protects: "./site", Folder: "./backups"})
	var b Backup
	if err := json.Unmarshal(it.Config, &b); err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(b.Protects) || filepath.Base(b.Protects) != "site" || !filepath.IsAbs(b.Folder) {
		t.Fatalf("saved: %+v", b)
	}
}

func TestREQ_EID010_FileBackupIsCheckedAndRestored(t *testing.T) {
	k := setup(t)
	site, box := filepath.Join(k.dir, "site"), filepath.Join(k.dir, "backups")
	old := time.Now().Add(-72 * time.Hour)
	for i := range 30 {
		write(t, filepath.Join(site, fmt.Sprintf("page%d.html", i)), fmt.Sprintf("<h1>Page %d</h1>", i), old)
	}
	write(t, filepath.Join(box, "readme.part"), "x", time.Now())
	it := k.save(KindBackup, "Website", 0, Backup{Holds: HoldsFiles, Protects: site, Folder: box, Pattern: "*.tar.gz", MaxAgeHours: 26, GoalMinutes: 5})

	// No backup at all.
	res := into[BackupResult](t, k.run(it))
	if x := test(res, "exists"); x.State != Bad || x.Fix == "" {
		t.Fatalf("no backup: %+v", res.Tests)
	}
	if len(k.open()) == 0 {
		t.Fatal("a missing backup must become a finding")
	}

	// An old one, then a good one.
	tarOf(t, filepath.Join(box, "a.tar.gz"), site)
	if err := os.Chtimes(filepath.Join(box, "a.tar.gz"), old, old); err != nil {
		t.Fatal(err)
	}
	res = into[BackupResult](t, k.run(it))
	if test(res, "exists").State != Good || test(res, "recent").State != Bad || test(res, "history").State != Bad || test(res, "restores").State != Unknown {
		t.Fatalf("old backup: %+v", res.Tests)
	}
	tarOf(t, filepath.Join(box, "b.tar.gz"), site)
	r, err := k.TestRestore(k.ctx, it.ID, "anna")
	if err != nil {
		t.Fatal(err)
	}
	rr := into[RestoreResult](t, r)
	if r.Status != StatusOK || !rr.Passed || rr.Files != 30 || rr.Compared != 30 || rr.TotalMS < 0 {
		t.Fatalf("restore: %s %+v", r.Summary, rr)
	}
	it, _ = k.Item(k.ctx, KindBackup, "Website")
	res = into[BackupResult](t, it.Last)
	if res.ProvenAt == nil || test(res, "restores").State != Good || test(res, "goal").State != Good || test(res, "separate").State == Good || test(res, "protected").State != Bad {
		t.Fatalf("after the restore: %+v", res.Tests)
	}
	for _, f := range k.open() {
		if strings.Contains(f.RuleID, "backup-exists") || strings.Contains(f.RuleID, "backup-tested") {
			t.Fatalf("this is repaired and still open: %s", f.RuleID)
		}
	}

	// A backup that is cut off, and one that misses files.
	b, _ := os.ReadFile(filepath.Join(box, "b.tar.gz"))
	write(t, filepath.Join(box, "c.tar.gz"), string(b[:len(b)/2]), time.Now().Add(time.Second))
	if r, err = k.TestRestore(k.ctx, it.ID, "anna"); err != nil || r.Status != StatusAttention {
		t.Fatalf("a cut off backup passed: %v %+v", err, r)
	}
	part := filepath.Join(k.dir, "part")
	write(t, filepath.Join(part, "page1.html"), "<h1>Page 1</h1>", old)
	write(t, filepath.Join(part, "page2.html"), "<h1>changed</h1>", old)
	tarOf(t, filepath.Join(box, "d.tar.gz"), part)
	at := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(box, "d.tar.gz"), at, at)
	r, err = k.TestRestore(k.ctx, it.ID, "anna")
	rr = into[RestoreResult](t, r)
	if err != nil || len(rr.Problems) != 2 || !strings.Contains(rr.Problems[0], "28 files") {
		t.Fatalf("missing files: %v %+v", err, rr)
	}
	it, _ = k.Item(k.ctx, KindBackup, "Website")
	if res = into[BackupResult](t, it.Last); test(res, "restores").State != Bad {
		t.Fatalf("a failed restore must show: %+v", res.Tests)
	}
	if left, _ := filepath.Glob(filepath.Join(k.Home, "readiness", "restore-*")); len(left) != 0 {
		t.Fatalf("the restore left files behind: %v", left)
	}
}

func TestEID010_ArchiveCannotEscape(t *testing.T) {
	k := setup(t)
	p := filepath.Join(k.dir, "x.tar")
	f, _ := os.Create(p)
	w := tar.NewWriter(f)
	_ = w.WriteHeader(&tar.Header{Name: "../../out.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg})
	_, _ = w.Write([]byte("hi"))
	w.Close()
	f.Close()
	out := filepath.Join(k.dir, "in", "side")
	_ = os.MkdirAll(out, 0o755)
	if err := unpack(k.ctx, p, "x.tar", out, &RestoreResult{}); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(k.dir, "out.txt")); err == nil {
		t.Fatal("the archive wrote outside its folder")
	}
}

func (k *kit) bucket(name, bucket string) (*placetest.S3, rewind.StoreSource) {
	k.t.Helper()
	srv := placetest.NewS3(k.t, bucket)
	src := rewind.StoreSource{Name: name, Kind: rewind.StoreBucket, URL: srv.URL, Key: srv.Key, Secret: srv.Secret, Options: map[string]string{rewind.OptionBucket: bucket}}
	if err := k.l.SaveStore(k.ctx, src); err != nil {
		k.t.Fatal(err)
	}
	return srv, src
}

func TestEID010_StorageProtection(t *testing.T) {
	k := setup(t)
	srv, _ := k.bucket("Vault", "vault")
	for i := range 3 {
		srv.Put("vault", fmt.Sprintf("db/%d.sql", i), "-- dump\n")
	}
	it := k.save(KindBackup, "DB", 0, Backup{Holds: HoldsPostgres, Storage: "Vault", Prefix: "db/", Pattern: "*.sql"})
	res := into[BackupResult](t, k.run(it))
	if res.Copies != 3 || test(res, "protected").State != Bad {
		t.Fatalf("storage without versions: %+v", res)
	}
	c, err := k.Engine.bucket(k.ctx, "Vault")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.KeepVersions(k.ctx); err != nil {
		t.Fatal(err)
	}
	res = into[BackupResult](t, k.run(it))
	if x := test(res, "protected"); x.State != Bad || !strings.Contains(x.Detail, "no lock") {
		t.Fatalf("versions without a lock: %+v", x)
	}
	own := k.save(KindBackup, "Files in storage", 0, Backup{Holds: HoldsObjects, Storage: "Vault"})
	srv.Put("vault", "db/1.sql", "-- newer\n")
	r, err := k.TestRestore(k.ctx, own.ID, "anna")
	if err != nil || r.Status != StatusOK || into[RestoreResult](t, r).Files != 4 {
		t.Fatalf("versions: %v %+v", err, r)
	}
}

func TestEID010_ManualRestoreCounts(t *testing.T) {
	k := setup(t)
	k.Cloud = func(ctx context.Context, account, resource string) (CloudBackups, error) {
		return CloudBackups{Copies: []Copy{{Name: "rds:shop-2", At: time.Now().Add(-3 * time.Hour)}, {Name: "rds:shop-1", At: time.Now().Add(-27 * time.Hour)}}, KeepDays: 7, Known: map[string]bool{"elsewhere": true}}, nil
	}
	it := k.save(KindBackup, "RDS", 0, Backup{Holds: HoldsCloud, Account: "aws", Resource: "shop"})
	if _, err := k.TestRestore(k.ctx, it.ID, "anna"); err == nil {
		t.Fatal("a cloud restore must not start by itself")
	}
	if _, err := k.Tested(k.ctx, it.ID, "anna", "restored to a second instance", 25*time.Minute, true); err != nil {
		t.Fatal(err)
	}
	it, _ = k.Item(k.ctx, KindBackup, "RDS")
	res := into[BackupResult](t, it.Last)
	if res.ProvenMS != 25*60000 || test(res, "recent").State != Good || test(res, "separate").State != Bad || test(res, "protected").State != Bad {
		t.Fatalf("%+v", res)
	}
}

// -------------------------------------------------------------- early signs

// noise is random content that does not start like a known kind of file. By
// chance, 1 in some thousand random files does ("MZ", "BM"), and is then not
// counted: TestREQ_EID010_NoiseIsSeen measures that.
func noise(n int) string {
	b := make([]byte, n)
	for {
		_, _ = rand.Read(b)
		if n == 0 {
			return ""
		}
		b[0] = 0x9d
		// Bytes further in can look like a known kind too: a font, for one.
		if http.DetectContentType(b) == "application/octet-stream" {
			return string(b)
		}
	}
}

func TestREQ_EID010_NoiseIsSeen(t *testing.T) {
	const files = 20000
	for _, size := range []int{1024, 4096} {
		missed := 0
		b := make([]byte, size)
		for range files {
			_, _ = rand.Read(b)
			if !scrambled(b) {
				missed++
			}
		}
		if missed > files/500 {
			t.Errorf("%d of %d encrypted files of %d bytes are not seen", missed, files, size)
		}
		if !scrambled([]byte(noise(size))) {
			t.Errorf("the noise of these tests is not seen at %d bytes", size)
		}
	}
}

// encrypt does to harmless test files what extortion software does: the
// content becomes noise and the name gets an ending.
func encrypt(t *testing.T, dir, ending string) int {
	t.Helper()
	n := 0
	var all []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			all = append(all, p)
		}
		return nil
	})
	for _, p := range all {
		if err := os.WriteFile(p, []byte(noise(6000)), 0o644); err != nil {
			t.Fatal(err)
		}
		if ending != "" {
			if err := os.Rename(p, p+ending); err != nil {
				t.Fatal(err)
			}
		}
		n++
	}
	return n
}

func TestREQ_EID010_EncryptionBurstIsSafeAndAskedWithinAMinute(t *testing.T) {
	for _, ending := range []string{"", ".locked"} {
		t.Run("ending"+ending, func(t *testing.T) {
			k := setup(t)
			docs := filepath.Join(k.dir, "documents")
			for i := range 25 {
				write(t, filepath.Join(docs, fmt.Sprintf("d%d", i%3), fmt.Sprintf("report%d.docx.txt", i)), strings.Repeat(fmt.Sprintf("Line %d of the report. ", i), 200), time.Now().Add(-time.Hour))
			}
			stopped := ""
			k.Stop = func(_ context.Context, reason string) error { stopped = reason; return nil }
			it := k.save(KindWatch, "Documents", 0, Watch{Folder: docs, Action: "hold"})
			if b, err := k.Look(k.ctx, it); err != nil || b != nil {
				t.Fatalf("first look: %v %+v", err, b)
			}
			// Normal work does not raise it.
			for i := range 20 {
				write(t, filepath.Join(docs, fmt.Sprintf("new%d.md", i)), "Notes of today", time.Time{})
			}
			if b, err := k.Look(k.ctx, it); err != nil || b != nil {
				t.Fatalf("normal work: %v %+v", err, b)
			}
			start := time.Now()
			n := encrypt(t, docs, ending)
			write(t, filepath.Join(docs, "HOW_TO_RECOVER.txt"), "Your files are encrypted. Buy the decryption key with bitcoin.", time.Time{})
			b, err := k.Look(k.ctx, it)
			if err != nil || b == nil {
				t.Fatalf("the burst was missed: %v", err)
			}
			if time.Since(start) > 60*time.Second || b.SafeMS > 60000 || b.AskedMS > 60000 {
				t.Fatalf("too slow: %d %d", b.SafeMS, b.AskedMS)
			}
			if b.Kind != BurstEncryption || b.Files != n || b.Suffix != ending || b.Note != "HOW_TO_RECOVER.txt" || b.Incident == "" || b.Approval == "" || stopped == "" {
				for name, m := range k.stateOf(it).Files {
					if !m.Noise && name != b.Note {
						t.Logf("not counted: %s", name)
					}
				}
				t.Fatalf("burst: %d files were encrypted: %+v", n, b)
			}
			for _, s := range b.Steps {
				if s.State == "failed" {
					t.Fatalf("step %+v", s)
				}
			}
			rec, err := k.Approvals.Get(k.ctx, b.Approval)
			if err != nil || rec.Kind != "isolate_host" || !rec.Gate || rec.Status != approvals.StatusPending {
				t.Fatalf("approval: %v %+v", err, rec)
			}
			// It is raised once.
			if again, err := k.Look(k.ctx, it); err != nil || again != nil {
				t.Fatalf("raised twice: %v %+v", err, again)
			}
			it, _ = k.Item(k.ctx, KindWatch, "Documents")
			if it.Last == nil || it.Last.Status != StatusAttention {
				t.Fatalf("not kept: %+v", it.Last)
			}
			// Everything can be put back in one go.
			src, _, ok, err := k.l.RecordedFolder(k.ctx, docs)
			if err != nil || !ok {
				t.Fatal("the folder is not recorded")
			}
			c, _ := k.l.StoreCapture(k.ctx, src.Name)
			conn, err := src.Connector(nil)
			if err != nil {
				t.Fatal(err)
			}
			p, err := c.Preview(k.ctx, conn, []string{b.Session}, rewind.PlanOptions{})
			if err != nil || p.Blocked {
				t.Fatalf("plan: %v %+v", err, p)
			}
			if _, err := c.Apply(k.ctx, conn, []string{b.Session}, rewind.ApplyOptions{Digest: p.Digest, ApprovedBy: "anna"}); err != nil {
				t.Fatal(err)
			}
			back := 0
			_ = filepath.WalkDir(docs, func(p string, d fs.DirEntry, err error) error {
				if err == nil && strings.HasPrefix(d.Name(), "report") && strings.HasSuffix(d.Name(), ".docx.txt") {
					if x, _ := os.ReadFile(p); strings.HasPrefix(string(x), "Line ") {
						back++
					}
				}
				return nil
			})
			if back != 25 {
				t.Fatalf("%d of 25 files came back", back)
			}
			if r, err := k.Handled(k.ctx, it.ID, "anna"); err != nil || r.Status != StatusOK {
				t.Fatalf("close: %v", err)
			}
		})
	}
}

func TestEID010_DeletionAndMoves(t *testing.T) {
	k := setup(t)
	dir := filepath.Join(k.dir, "pictures")
	for i := range 120 {
		write(t, filepath.Join(dir, "a", fmt.Sprintf("p%d.txt", i)), fmt.Sprintf("picture %d", i), time.Now().Add(-time.Duration(i+1)*time.Minute))
	}
	it := k.save(KindWatch, "Pictures", 0, Watch{Folder: dir})
	if _, err := k.Look(k.ctx, it); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	if b, err := k.Look(k.ctx, it); err != nil || b != nil {
		t.Fatalf("moving files is not a burst: %v %+v", err, b)
	}
	if err := os.RemoveAll(filepath.Join(dir, "b")); err != nil {
		t.Fatal(err)
	}
	b, err := k.Look(k.ctx, it)
	if err != nil || b == nil || b.Kind != BurstDeletion || b.Files != 120 || b.Recorded < 120 {
		t.Fatalf("deletion: %v %+v", err, b)
	}
}

func TestEID010_StorageBurst(t *testing.T) {
	k := setup(t)
	srv, _ := k.bucket("Uploads", "uploads")
	for i := range 40 {
		srv.Put("uploads", fmt.Sprintf("invoice-%d.csv", i), strings.Repeat("name,amount\n", 50))
	}
	it := k.save(KindWatch, "Uploads", 0, Watch{Storage: "Uploads"})
	if _, err := k.Look(k.ctx, it); err != nil {
		t.Fatal(err)
	}
	for i := range 15 {
		srv.Put("uploads", fmt.Sprintf("invoice-%d.csv", i), noise(5000))
	}
	b, err := k.Look(k.ctx, it)
	if err != nil || b == nil || b.Kind != BurstEncryption || b.Files != 15 {
		t.Fatalf("storage: %v %+v", err, b)
	}
}

func TestEID010_CompressedFilesAreNotNoise(t *testing.T) {
	var z strings.Builder
	w := gzip.NewWriter(&z)
	_, _ = w.Write([]byte(noise(5000)))
	w.Close()
	for name, x := range map[string]struct {
		b    string
		want bool
	}{"gzip": {z.String(), false}, "text": {strings.Repeat("Some text. ", 500), false}, "png": {"\x89PNG\r\n\x1a\n" + noise(4000), false}, "noise": {noise(4096), true}, "short noise": {noise(600), true}, "tiny": {noise(100), false}} {
		if got := scrambled([]byte(x.b)[:min(len(x.b), 4096)]); got != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// ---------------------------------------------------------------- compare

const ordersTable = `CREATE TABLE orders(id INTEGER PRIMARY KEY, order_number TEXT, payment_intent_id TEXT, total_cents INTEGER, currency TEXT, status TEXT, refunded_cents INTEGER DEFAULT 0, created_at TEXT);`

func TestREQ_REC008_REC010_SeededDifferencesAreFoundAndRepaired(t *testing.T) {
	k := setup(t)
	st, shop := placetest.NewStripe(t), placetest.NewWooCommerce(t)
	for _, s := range []rewind.StoreSource{{Name: "Stripe", Kind: rewind.StoreStripe, URL: st.URL, Key: st.Key}, {Name: "Shop", Kind: rewind.StoreWooCommerce, URL: shop.URL, Key: shop.Key, Secret: shop.Secret}} {
		if err := k.l.SaveStore(k.ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	db := k.lite("Billing", ordersTable)
	now := time.Now().UTC().Truncate(time.Second)
	n := 0
	type seed struct {
		amount, shop, row, refund, shopRefund, rowRefund int64
		shopState, rowState                              string
	}
	put := func(x seed) (string, string) {
		n++
		at := now.Add(-time.Duration(48+n) * time.Hour)
		id := ""
		if x.shopState != "" {
			f := map[string]any{"status": x.shopState, "total": fmt.Sprintf("%.2f", float64(x.shop)/100), "currency": "EUR", "payment_method": "stripe"}
			if x.shopRefund > 0 {
				f["refunds"] = []any{map[string]any{"id": 1, "total": fmt.Sprintf("-%.2f", float64(x.shopRefund)/100)}}
			}
			id = shop.Add("orders", at, f)
		}
		ch := ""
		if x.amount > 0 {
			ch = st.Add("charges", at, map[string]any{"amount": x.amount, "amount_captured": x.amount, "amount_refunded": x.refund, "refunded": x.refund == x.amount, "currency": "eur", "status": "succeeded", "captured": true, "paid": true,
				"payment_intent": fmt.Sprintf("pi_%d", n), "customer": fmt.Sprintf("cus_%d", n), "metadata": map[string]any{"order_id": id}})
			if id != "" && x.shopState != "pending" {
				shop.Edit("orders", id, map[string]any{"transaction_id": ch})
			}
		}
		if x.rowState != "" {
			if _, err := db.Exec(`INSERT INTO orders(order_number, payment_intent_id, total_cents, currency, status, refunded_cents, created_at) VALUES (?,?,?,?,?,?,?)`, id, fmt.Sprintf("pi_%d", n), x.row, "EUR", x.rowState, x.rowRefund, at.Format("2006-01-02 15:04:05")); err != nil {
				t.Fatal(err)
			}
		}
		return id, ch
	}
	for range 20 {
		put(seed{amount: 4900, shop: 4900, row: 4900, shopState: "processing", rowState: "paid"})
	}
	put(seed{amount: 1000, shop: 1000, row: 1000, refund: 1000, shopRefund: 1000, rowRefund: 1000, shopState: "refunded", rowState: "refunded"})
	want := map[string]string{}
	pending, _ := put(seed{amount: 2500, shop: 2500, row: 2500, shopState: "pending", rowState: "paid"})
	want["not-marked"] = "order-" + pending
	noOrder := st.Add("charges", now.Add(-5*time.Hour), map[string]any{"amount": 3300, "currency": "eur", "status": "succeeded", "captured": true, "customer": "cus_x", "payment_intent": "pi_lost"})
	want["no-order"] = noOrder
	twiceOrder, first := put(seed{amount: 7700, shop: 7700, row: 7700, shopState: "processing", rowState: "paid"})
	at := time.Unix(st.Get("charges", first)["created"].(int64), 0)
	second := st.Add("charges", at.Add(20*time.Second), map[string]any{"amount": 7700, "currency": "eur", "status": "succeeded", "captured": true, "customer": fmt.Sprintf("cus_%d", n), "payment_intent": "pi_again"})
	want["paid-twice"] = second
	a, _ := put(seed{amount: 5000, shop: 5000, row: 500, shopState: "processing", rowState: "paid"})
	want["amount-database"] = "order-" + a
	b, _ := put(seed{amount: 6000, shop: 6000, row: 6000, refund: 6000, shopState: "completed", rowState: "refunded", rowRefund: 6000})
	want["refund-unknown"] = "order-" + b
	c, _ := put(seed{amount: 8000, shop: 8000, row: 8000, shopRefund: 8000, rowRefund: 0, shopState: "refunded", rowState: "paid"})
	want["refund-not-paid"] = "order-" + c
	d, _ := put(seed{shop: 9900, row: 9900, shopState: "processing", rowState: "paid"})
	want["no-payment"] = "order-" + d
	shop.Edit("orders", d, map[string]any{"transaction_id": "pi_nothing"})
	m, _ := put(seed{amount: 1200, shop: 1200, shopState: "processing"})
	want["not-in-database"] = "order-" + m
	_ = twiceOrder

	it := k.save(KindCompare, "Money", 60, Compare{Stripe: "Stripe", Store: "Shop", Database: "Billing"})
	r := k.run(it)
	res := into[CompareResult](t, r)
	got := map[string]string{}
	for _, x := range res.Cases {
		got[x.Rule] = strings.TrimPrefix(x.ID, x.Rule+"-")
		if x.Explain == "" || len(x.Options) == 0 || len(x.Refs) == 0 {
			t.Errorf("a case without an explanation or a way out: %+v", x)
		}
	}
	for rule, id := range want {
		if got[rule] != id {
			t.Errorf("%s: want %s, got %q", rule, id, got[rule])
		}
	}
	if len(res.Cases) != len(want) || r.Status != StatusAttention || res.Columns == nil || res.Columns.Name != "orders" {
		b, _ := json.MarshalIndent(res.Cases, "", " ")
		t.Fatalf("%d cases, want %d: %s", len(res.Cases), len(want), b)
	}
	if len(k.open()) != len(want) {
		t.Fatalf("%d findings", len(k.open()))
	}

	// The repair: two writes after approval, and tasks for money.
	picks := map[string]string{}
	for rule, id := range want {
		switch rule {
		case "not-marked":
			picks[rule+"-"+id] = "paid"
		case "amount-database":
			picks[rule+"-"+id] = "amount"
		case "paid-twice":
			picks[rule+"-"+id] = "refund"
		}
	}
	p, err := k.Plan(k.ctx, it.ID, picks)
	if err != nil || len(p.Steps) != 3 {
		t.Fatalf("plan: %v %+v", err, p)
	}
	if _, err := k.ApplyRepair(k.ctx, p.ID, "another", "anna"); err == nil {
		t.Fatal("a repair ran without its approval")
	}
	if _, err := k.ApplyRepair(k.ctx, p.ID, p.Digest, ""); err == nil {
		t.Fatal("a repair ran without a person")
	}
	done, err := k.ApplyRepair(k.ctx, p.ID, p.Digest, "anna")
	if err != nil || done.Status != "applied" {
		t.Fatalf("apply: %v %+v", err, done)
	}
	if shop.Get("orders", pending, "status") != "processing" || shop.Get("orders", pending, "transaction_id") == "" {
		t.Fatal("the order was not marked as paid")
	}
	var cents int64
	if err := db.QueryRow(`SELECT total_cents FROM orders WHERE order_number=?`, a).Scan(&cents); err != nil || cents != 5000 {
		t.Fatalf("the database holds %d: %v", cents, err)
	}
	if len(st.Writes) != 0 {
		t.Fatalf("money moved without a person: %v", st.Writes)
	}
	it, _ = k.Item(k.ctx, KindCompare, "Money")
	if left := into[CompareResult](t, it.Last); len(left.Cases) != len(want)-2 {
		t.Fatalf("%d cases are left", len(left.Cases))
	}
	for i, s := range done.Steps {
		if s.Kind == StepTask {
			if x, err := k.TaskDone(k.ctx, done.ID, i, "anna"); err != nil || x.Steps[i].State != "done" {
				t.Fatalf("task: %v", err)
			}
		}
	}

	// And back again.
	u, err := k.UndoRepair(k.ctx, done.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u, err = k.ApplyRepair(k.ctx, u.ID, u.Digest, "anna"); err != nil || u.Status != "applied" {
		t.Fatalf("undo: %v %+v", err, u)
	}
	if shop.Get("orders", pending, "status") != "pending" {
		t.Fatal("the order was not put back")
	}
	// A row that somebody changed since is left alone.
	p, err = k.Plan(k.ctx, it.ID, map[string]string{"amount-database-order-" + a: "amount"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE orders SET total_cents=501 WHERE order_number=?`, a); err != nil {
		t.Fatal(err)
	}
	if x, err := k.ApplyRepair(k.ctx, p.ID, p.Digest, "anna"); err != nil || x.Status != "failed" {
		t.Fatalf("it wrote over somebody's change: %v %+v", err, x)
	}
}

func TestREC010_ShopAndDatabaseWithoutStripe(t *testing.T) {
	k := setup(t)
	shop := placetest.NewWooCommerce(t)
	if err := k.l.SaveStore(k.ctx, rewind.StoreSource{Name: "Shop", Kind: rewind.StoreWooCommerce, URL: shop.URL, Key: shop.Key, Secret: shop.Secret}); err != nil {
		t.Fatal(err)
	}
	db := k.lite("Billing", ordersTable)
	at := time.Now().Add(-24 * time.Hour)
	for i := range 6 {
		id := shop.Add("orders", at, map[string]any{"status": "completed", "total": "10.00", "currency": "EUR"})
		state, cents := "paid", 1000
		switch i {
		case 1:
			state = "pending"
		case 2:
			cents = 1100
		case 3:
			continue
		}
		if _, err := db.Exec(`INSERT INTO orders(order_number, total_cents, currency, status, created_at) VALUES (?,?,?,?,?)`, id, cents, "EUR", state, at.UTC().Format("2006-01-02 15:04:05")); err != nil {
			t.Fatal(err)
		}
	}
	res := into[CompareResult](t, k.run(k.save(KindCompare, "Shop and database", 0, Compare{Store: "Shop", Database: "Billing"})))
	rules := map[string]int{}
	for _, c := range res.Cases {
		rules[c.Rule]++
	}
	if len(res.Cases) != 3 || rules["state-database"] != 1 || rules["amount-database"] != 1 || rules["not-in-database"] != 1 {
		t.Fatalf("%v", rules)
	}
}

// ------------------------------------------------------------------- jobs

func TestREQ_REC009_StoppedJobsAreFinishedOrTakenBack(t *testing.T) {
	k := setup(t)
	db := k.lite("Shop", `CREATE TABLE orders(id INTEGER PRIMARY KEY, status TEXT, invoiced INTEGER DEFAULT 0, sent INTEGER DEFAULT 0, updated_at TEXT);
		CREATE TABLE invoices(id INTEGER PRIMARY KEY, order_id INTEGER);
		INSERT INTO orders VALUES (1,'paid',1,1,datetime('now','-1 day')),(2,'paid',1,0,datetime('now','-1 day')),(3,'paid',0,1,datetime('now','-1 day')),(4,'new',0,0,datetime('now','-1 day')),(5,'paid',1,0,datetime('now'));
		INSERT INTO invoices(order_id) VALUES (1),(2),(5);`)
	cfg := Jobs{Place: "Shop", Table: "orders", Steps: []JobStep{{Name: "payment", Done: "t.status = 'paid'"},
		{Name: "invoice", Done: "EXISTS (SELECT 1 FROM invoices i WHERE i.order_id = t.id)", Way: Way{Task: "Write the invoice of order {key}."}}, {Name: "message", Done: "t.sent = 1", Way: Way{Set: map[string]string{"sent": "1"}}}},
		Back: Way{Set: map[string]string{"status": "cancelled"}, Task: "Refund order {key} in Stripe."}}
	it := k.save(KindJobs, "Orders", 0, cfg)
	res := into[JobsResult](t, k.run(it))
	if res.Looked != 4 || res.Finished != 1 || len(res.Cases) != 2 || res.Cases[0].ID != "skipped-3" || res.Cases[1].ID != "stopped-2" {
		t.Fatalf("%+v", res)
	}
	p, err := k.Plan(k.ctx, it.ID, map[string]string{"stopped-2": "finish", "skipped-3": "back"})
	if err != nil {
		t.Fatal(err)
	}
	if p, err = k.ApplyRepair(k.ctx, p.ID, p.Digest, "anna"); err != nil || p.Status != "applied" {
		t.Fatalf("%v %+v", err, p)
	}
	var sent int
	var state string
	_ = db.QueryRow(`SELECT sent FROM orders WHERE id=2`).Scan(&sent)
	_ = db.QueryRow(`SELECT status FROM orders WHERE id=3`).Scan(&state)
	if sent != 1 || state != "cancelled" {
		t.Fatalf("sent %d, state %s", sent, state)
	}
	for _, bad := range []string{"1=1; DROP TABLE orders", "t.sent = 1) OR (1=1", "", "t.id IN (DELETE FROM orders RETURNING id)", "sleep(10)"} {
		x := cfg
		x.Steps = append([]JobStep{}, cfg.Steps...)
		x.Steps[0].Done = bad
		if _, err := k.Save(k.ctx, KindJobs, "Bad", 0, x); err == nil {
			t.Errorf("the condition %q was accepted", bad)
		}
	}
}

func TestREQ_REC009_AgentSessionsThatStopped(t *testing.T) {
	k := setup(t)
	folder := filepath.Join(k.dir, "project")
	write(t, filepath.Join(folder, "a.txt"), "one", time.Time{})
	src, err := k.l.AddFolder(k.ctx, folder, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := k.l.StoreCapture(k.ctx, src.Name)
	past := time.Now().Add(-3 * time.Hour)
	rec := recorder.New(k.DB, recorder.WithClock(func() time.Time { return past }))
	for i, end := range []string{"ok", "failed", "deny"} {
		s, err := rec.StartSession(k.ctx, recorder.SessionStart{Agent: "claude-code"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Observe(k.ctx, rewind.Observation{Object: rewind.ObjectFiles, ID: fmt.Sprintf("f%d", i), Row: rewind.Row{"kind": "file", "size": 1}, SessionID: s.ID, Actor: rewind.ActorAgent}); err != nil {
			t.Fatal(err)
		}
		dec := "allow"
		if end == "deny" {
			dec = "deny"
		}
		call, err := rec.Append(k.ctx, recorder.Record{SessionID: s.ID, Kind: recorder.KindCall, Tool: "shell", Decision: dec, Time: past})
		if err != nil {
			t.Fatal(err)
		}
		if end != "deny" {
			d, _ := json.Marshal(map[string]any{"call_seq": call.Seq, "status": end})
			if _, err := rec.Append(k.ctx, recorder.Record{SessionID: s.ID, Kind: recorder.KindResult, Tool: "shell", Data: d, Time: past}); err != nil {
				t.Fatal(err)
			}
		}
	}
	res := into[JobsResult](t, k.run(k.save(KindJobs, "Agents", 0, Jobs{Agents: true})))
	if res.Looked != 3 || res.Finished != 1 || len(res.Cases) != 2 || len(res.Cases[0].Options) != 2 {
		t.Fatalf("%+v", res)
	}
}

// ------------------------------------------------------------------ health

const healthScript = `CREATE TABLE customers(id INTEGER PRIMARY KEY, email VARCHAR(200), created_at TIMESTAMP);
CREATE TABLE orders(id INTEGER PRIMARY KEY, customer_id INTEGER, subtotal DECIMAL(10,2), tax DECIMAL(10,2), total DECIMAL(10,2), stripe_charge_id VARCHAR(60), created_at TIMESTAMP, shipped_at TIMESTAMP NULL);
CREATE TABLE order_items(id INTEGER PRIMARY KEY, order_id INTEGER, quantity INTEGER, unit_price DECIMAL(10,2));`

// seedHealth fills the tables with good rows and one row for each fault.
func seedHealth(t *testing.T, db *sql.DB) {
	t.Helper()
	run := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for i := 1; i <= 30; i++ {
		mail := fmt.Sprintf("person%d@example.com", i)
		if i == 30 {
			mail = "Person1@example.com"
		}
		run(fmt.Sprintf(`INSERT INTO customers VALUES (%d,'%s','2026-03-0%d 10:00:00')`, i, mail, i%9+1))
	}
	for i := 1; i <= 30; i++ {
		who, total, charge, made, sent := i, 24.20, fmt.Sprintf("'ch_%d'", i), "'2026-04-01 10:00:00'", "'2026-04-02 10:00:00'"
		switch i {
		case 5:
			who = 999
		case 6:
			total = 42.20
		case 7:
			charge = "'ch_8'"
		case 9:
			made, sent = "'2037-01-01 00:00:00'", "NULL"
		case 10:
			sent = "'2026-03-01 10:00:00'"
		}
		run(fmt.Sprintf(`INSERT INTO orders VALUES (%d,%d,20.00,4.20,%.2f,%s,%s,%s)`, i, who, total, charge, made, sent))
		qty := 1
		if i == 11 {
			qty = -1
		}
		run(fmt.Sprintf(`INSERT INTO order_items VALUES (%d,%d,1,10.00)`, i*2, i))
		if qty < 0 {
			run(fmt.Sprintf(`INSERT INTO order_items VALUES (%d,%d,-1,-10.00)`, i*2+1, i))
		} else {
			run(fmt.Sprintf(`INSERT INTO order_items VALUES (%d,%d,1,10.00)`, i*2+1, i))
		}
	}
	run(`INSERT INTO order_items VALUES (500,777,1,5.00)`)
}

func checkHealth(t *testing.T, k *kit, place string) {
	t.Helper()
	it := k.save(KindHealth, "Data of "+place, 0, Health{Place: place, Rules: []Rule{{Name: "expensive", SQL: "SELECT id FROM orders WHERE total > 40"}}})
	res := into[HealthResult](t, k.run(it))
	got := map[string]string{}
	for _, f := range res.Faults {
		got[f.Rule+" "+f.Table+"."+f.Column] = strings.Join(f.Examples, ";")
	}
	for key, example := range map[string]string{"orphan orders.customer_id": "orders 5", "orphan order_items.order_id": "order_items 500", "duplicate customers.email": "customers 1;customers 30", "duplicate orders.stripe_charge_id": "orders 7;orders 8",
		"total orders.total": "orders 6", "date-future orders.created_at": "orders 9", "date-order orders.shipped_at": "orders 10", "negative order_items.quantity": "order_items 23", "negative order_items.unit_price": "order_items 23", "own expensive.": "id 6"} {
		if got[key] != example {
			t.Errorf("%s: want %q, got %q", key, example, got[key])
		}
	}
	if len(res.Faults) != 10 || len(res.Skipped) != 0 {
		t.Errorf("%d faults, skipped %v: %v", len(res.Faults), res.Skipped, got)
	}
}

func TestREQ_DET026_SeededContradictionsAreFound(t *testing.T) {
	k := setup(t)
	db := k.lite("Shop", healthScript)
	seedHealth(t, db)
	checkHealth(t, k, "Shop")
	// It only reads.
	it, _ := k.Item(k.ctx, KindHealth, "Data of Shop")
	if it.Last == nil || it.Last.Status != StatusAttention || len(k.open()) == 0 {
		t.Fatal("the faults did not become findings")
	}
	src, _ := k.l.Source(k.ctx, "Shop")
	r, err := openReader(k.ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.conn.ExecContext(k.ctx, `DELETE FROM orders`); err == nil {
		t.Fatal("the reader could write")
	}
	r.close()
	for _, q := range []string{"DELETE FROM orders", "SELECT 1; DROP TABLE orders", "WITH x AS (DELETE FROM orders RETURNING *) SELECT * FROM x", "SELECT * FROM orders INTO OUTFILE '/tmp/x'"} {
		if readOnlySQL(q) == nil {
			t.Errorf("%q was accepted", q)
		}
	}
}

func TestResilience_ScheduleAndRemove(t *testing.T) {
	k := setup(t)
	db := k.lite("Shop", healthScript)
	seedHealth(t, db)
	it := k.save(KindHealth, "Data", 30, Health{Place: "Shop"})
	now := time.Now()
	k.Now = func() time.Time { return now }
	count := 0
	due := func() {
		if err := k.RunDue(k.ctx, func(Item, *Run, error) { count++ }); err != nil {
			t.Fatal(err)
		}
	}
	due()
	due()
	if count != 1 {
		t.Fatalf("ran %d times", count)
	}
	now = now.Add(31 * time.Minute)
	if due(); count != 2 {
		t.Fatalf("ran %d times after half an hour", count)
	}
	if err := k.Remove(k.ctx, it.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(k.open()); n != 0 {
		t.Fatalf("%d findings of a removed check are open", n)
	}
}
