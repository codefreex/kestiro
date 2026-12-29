// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/update"
)

func TestUpdateCommandHonoursOffSwitches(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	t.Setenv(update.EnvBaseURL, srv.URL)
	tests := []struct {
		name string
		env  string
		args []string
		want string
	}{
		{"env check", "1", []string{"update", "--check"}, "KESTIRO_NO_UPDATE"},
		{"env update", "yes", []string{"update"}, "KESTIRO_NO_UPDATE"},
		{"offline", "", []string{"update", "--offline"}, "offline"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(update.EnvNoUpdate, tc.env)
			_, errs, code := runCLI(t, tc.args...)
			if code != core.ExitRefused || !strings.Contains(errs, tc.want) {
				t.Fatalf("exit %d: %s", code, errs)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("update server contacted %d times", hits.Load())
	}
}

func TestUpdateCommandWithoutBuiltInKeyRefuses(t *testing.T) {
	saved := update.PublicKey
	update.PublicKey = ""
	defer func() { update.PublicKey = saved }()
	t.Setenv(update.EnvNoUpdate, "")
	t.Setenv(update.EnvBaseURL, "https://127.0.0.1:1")
	_, errs, code := runCLI(t, "update", "--check")
	if code != core.ExitRefused || !strings.Contains(errs, "built from source, so it does not update itself") {
		t.Fatalf("exit %d: %s", code, errs)
	}
}

// A release folder that is not https (or this machine) is a usage error
// (exit 2), not an internal error, and nothing is downloaded.
func TestUpdateFromInsecureAddressIsUsageError(t *testing.T) {
	saved := update.PublicKey
	update.PublicKey = "dKwPjsd5a1VrJX9noA/38HCDejsbxeEGbZN3e4EwukI="
	defer func() { update.PublicKey = saved }()
	t.Setenv(update.EnvNoUpdate, "")
	t.Setenv(update.EnvBaseURL, "")
	_, errs, code := runCLI(t, "update", "--check", "--from", "http://mirror.example.com/kestiro")
	if code != core.ExitUsage || !strings.Contains(errs, "https") {
		t.Fatalf("exit %d: %s", code, errs)
	}
}
