// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// A file download is judged by the last segment of its path. The upstream
// address used to be built from the decoded path, so an encoded "?" made
// the checked file and the fetched file differ: the firewall approved
// requests-2.31.0 and downloaded a refused release instead.
func TestPyPIFileCheckedIsFileFetched(t *testing.T) {
	var mu sync.Mutex
	var fetched []string
	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.EscapedPath()+"?"+r.URL.RawQuery)
		mu.Unlock()
		w.Write([]byte("FILE:" + r.URL.EscapedPath()))
	}))
	defer files.Close()
	index := httptest.NewServer(http.NotFoundHandler()) // project pages unknown: age unknown, fail open
	defer index.Close()
	db, _, err := LoadDefault("")
	if err != nil {
		t.Fatal(err)
	}
	px := &Proxy{Registry: NewRegistry(index.URL, index.URL, files.URL),
		Checker: &Checker{DB: db, Policy: DefaultPolicy(), Now: func() time.Time { return now }}}
	srv := httptest.NewServer(px)
	defer srv.Close()

	for _, p := range []string{
		"/pypi/files/packages/ab/colourama-0.1.6.tar.gz%3F/../requests-2.31.0.tar.gz",
		"/pypi/files/packages/ab/colourama-0.1.6.tar.gz%23/requests-2.31.0.tar.gz",
		"/pypi/files/packages/../colourama/requests-2.31.0.tar.gz",
		"/pypi/files/packages/ab/x%5C..%5Crequests-2.31.0.tar.gz",
	} {
		code, body, _ := get(t, srv.URL+p, "")
		if code != http.StatusNotFound {
			t.Errorf("%s: want 404, got %d %s", p, code, body)
		}
	}
	mu.Lock()
	if len(fetched) != 0 {
		t.Fatalf("crafted paths reached the files host: %v", fetched)
	}
	mu.Unlock()

	// Normal downloads, including encoded characters such as + in local
	// versions, reach the files host exactly as sent.
	ok := "/pypi/files/packages/ab/cd/torch-2.0.0%2Bcpu-cp311-cp311-linux_x86_64.whl"
	code, body, _ := get(t, srv.URL+ok, "")
	if code != 200 || body != "FILE:/packages/ab/cd/torch-2.0.0%2Bcpu-cp311-cp311-linux_x86_64.whl" {
		t.Fatalf("normal download: %d %s", code, body)
	}
	// A refused release is still refused directly.
	if code, _, _ := get(t, srv.URL+"/pypi/files/packages/ab/colourama-0.1.6.tar.gz", ""); code != http.StatusForbidden {
		t.Fatalf("malicious file: %d", code)
	}
}

// Long advisory titles and details are cut on a character boundary.
func TestCutTextKeepsValidText(t *testing.T) {
	s := strings.Repeat("€", 100) // 300 bytes
	for _, n := range []int{200, 201, 202, 10} {
		got := cutText(s, n)
		if !utf8.ValidString(got) || len(got) > n || !strings.HasSuffix(got, "...") {
			t.Fatalf("cutText(%d) = %q (%d bytes)", n, got, len(got))
		}
	}
	if cutText("short", 200) != "short" {
		t.Fatal("short text changed")
	}
}
