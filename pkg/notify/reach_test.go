// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// People read these messages on the approval page and in Settings.
func TestUnreachablePlacesAreExplainedInPlainWords(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + ln.Addr().String() + "/services/T0/B0/secret-part"
	ln.Close()
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slow.Close()
	// Only the slow place gets a short limit: on a busy computer the others can
	// need longer than that to give their own answer.
	for _, c := range []struct {
		url, want string
		limit     time.Duration
	}{
		{closed, "nothing answers at this address and port", 20 * time.Second},
		{tlsSrv.URL, "its certificate is not trusted", 20 * time.Second},
		{slow.URL, "it did not answer in time", 400 * time.Millisecond},
	} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, c.url, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		err = postAndCheck(&http.Client{Timeout: c.limit}, req, "Slack")
		if err == nil || !strings.HasPrefix(err.Error(), "Slack could not be reached: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
		if err != nil && (strings.Contains(err.Error(), "secret-part") || strings.Contains(err.Error(), "dial tcp")) {
			t.Errorf("the message shows the address: %v", err)
		}
	}
	cause := &net.DNSError{Name: "smtp.example.invalid", IsNotFound: true}
	got := unreachable("the mail server", &url.Error{Op: "Post", URL: "https://x", Err: cause})
	var dns *net.DNSError
	if !errors.As(got, &dns) || got.Error() != "the mail server could not be reached: there is no computer called smtp.example.invalid" {
		t.Fatalf("%v", got)
	}
}
