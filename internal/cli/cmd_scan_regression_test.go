// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// TestScanInterruptedDuringReviewIsStoredAndResumable: when the scan was
// interrupted during the model review, storing the results used the
// cancelled context, failed, and left the scan half-recorded with no way to
// resume. Now the results so far are stored, the scan is partial (exit 4),
// and --resume finishes it without repeating the paid batch.
func TestScanInterruptedDuringReviewIsStoredAndResumable(t *testing.T) {
	home := scnEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			io.WriteString(w, `{"data":[{"id":"tiny"}]}`)
			return
		}
		io.Copy(io.Discard, r.Body) // lets the server notice the client hanging up
		if atomic.AddInt32(&calls, 1) == 2 {
			cancel() // the user presses Ctrl+C while the second batch is out
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		b, _ := json.Marshal(map[string]any{
			"model":   "tiny",
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": `{"confirmed": ["L1"], "rejected": [], "findings": []}`}, "finish_reason": "stop"}},
			"usage":   map[string]int{"prompt_tokens": 1000, "completion_tokens": 20},
		})
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	scnModelConfig(t, home, srv.URL)
	dir := t.TempDir()
	filler := strings.Repeat("# padding so each file needs its own batch\n", 600)
	for _, name := range []string{"a", "b"} {
		scnWrite(t, dir, "app/"+name+"/views.py", "@app.route('/u')\ndef u():\n    uid = request.args.get('id')\n    cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n"+filler)
	}
	rep := filepath.Join(t.TempDir(), "r.md")

	var out, errb bytes.Buffer
	app := &App{Out: &out, Err: &errb}
	root := Root(app)
	root.SetArgs([]string{"--json", "scan", dir, "-o", rep})
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetIn(strings.NewReader(""))
	err := root.ExecuteContext(ctx)
	app.Close()
	if code := core.CodeOf(err); code != core.ExitPartial {
		t.Fatalf("interrupted scan: code %d err %v\n%s\n%s", code, err, out.String(), errb.String())
	}
	s := scnSummaryOf(t, out.String())
	if s.ScanID == "" || s.Status != "partial" || s.Findings != 2 || s.Review == nil || s.Review.Done != 1 {
		t.Fatalf("summary = %+v", s)
	}
	if _, err := os.Stat(rep); err != nil {
		t.Fatalf("report not written: %v", err)
	}
	before := atomic.LoadInt32(&calls)
	o2, e2, code := scnRun(t, "--json", "scan", dir, "-o", rep, "--resume", s.ScanID)
	if code != 0 || atomic.LoadInt32(&calls) != before+1 {
		t.Fatalf("resume: code %d calls %d->%d\n%s\n%s", code, before, calls, o2, e2)
	}
	if s2 := scnSummaryOf(t, o2); s2.Status != "complete" || s2.Review == nil || s2.Review.Resumed != 1 || s2.ScanID != s.ScanID {
		t.Fatalf("resumed summary = %+v", s2)
	}
}

// TestThreatModelRefusesLinkInProject: the default draft path is inside the
// scanned repository; a link planted there must not redirect the write.
func TestThreatModelRefusesLinkInProject(t *testing.T) {
	scnEnv(t)
	dir := t.TempDir()
	outside := t.TempDir()
	scnWrite(t, dir, "server.js", "app.get('/api/x', h);\n")
	if err := os.Symlink(outside, filepath.Join(dir, ".kestiro")); err != nil {
		t.Skipf("cannot create links here: %v", err)
	}
	_, errOut, code := scnRun(t, "threat-model", dir, "--no-model")
	if code != core.ExitUsage || !strings.Contains(errOut, "is a link") {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(outside, "threat-model.md")); err == nil {
		t.Fatal("the draft was written through the link")
	}
	// -o still lets the user choose any file.
	dest := filepath.Join(t.TempDir(), "tm.md")
	if _, errOut, code := scnRun(t, "threat-model", dir, "--no-model", "-o", dest); code != 0 {
		t.Fatalf("-o: %d %s", code, errOut)
	}
}

func TestLinkedPath(t *testing.T) {
	root := t.TempDir()
	if got := linkedPath(root, filepath.Join(root, ".kestiro", "threat-model.md")); got != "" {
		t.Fatalf("plain path reported as link: %s", got)
	}
	scnWrite(t, root, ".kestiro/threat-model.md", "x")
	if got := linkedPath(root, filepath.Join(root, ".kestiro", "threat-model.md")); got != "" {
		t.Fatalf("regular file reported as link: %s", got)
	}
	if got := linkedPath(root, filepath.Join(t.TempDir(), "x.md")); got != "" {
		t.Fatalf("outside path checked: %s", got)
	}
}
