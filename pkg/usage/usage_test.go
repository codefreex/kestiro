// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package usage

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type capture struct {
	srv    *httptest.Server
	bodies [][]byte
	status int
}

func newCapture(t *testing.T) *capture {
	t.Helper()
	c := &capture{status: http.StatusAccepted}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.bodies = append(c.bodies, b)
		for k := range r.Header {
			switch k {
			case "User-Agent", "Content-Type", "Content-Length", "Accept-Encoding":
			default:
				t.Errorf("unexpected request header %s", k)
			}
		}
		w.WriteHeader(c.status)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func client(t *testing.T, c *capture, on bool, env map[string]string) *Client {
	t.Helper()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	return &Client{Home: t.TempDir(), On: on, Now: func() time.Time { return now },
		Getenv: func(k string) string {
			if v, ok := env[k]; ok {
				return v
			}
			if k == EnvURL {
				return c.srv.URL
			}
			return ""
		}}
}

func TestREQ_CLI004_NothingIsRecordedOrSentUntilTurnedOn(t *testing.T) {
	for name, tc := range map[string]struct {
		on, offline bool
		env         map[string]string
	}{
		"fresh install": {},
		"offline":       {on: true, offline: true},
		"DO_NOT_TRACK":  {on: true, env: map[string]string{EnvDoNotTrack: "1"}},
	} {
		t.Run(name, func(t *testing.T) {
			c := newCapture(t)
			u := client(t, c, tc.on, tc.env)
			u.Offline = tc.offline
			for i := 0; i < 5; i++ {
				u.Record(context.Background(), "kestiro scan", 0, time.Second)
			}
			if err := u.Send(context.Background()); err == nil {
				t.Error("Send worked while usage data is off")
			}
			if len(c.bodies) != 0 {
				t.Fatalf("%d requests were made", len(c.bodies))
			}
			if ents, _ := os.ReadDir(u.Home); len(ents) != 0 {
				t.Fatalf("a file was written: %v", ents)
			}
		})
	}
}

func TestREQ_CLI004_SendsExactlyWhatIsShown(t *testing.T) {
	c := newCapture(t)
	u := client(t, c, true, nil)
	if err := u.Start(); err != nil {
		t.Fatal(err)
	}
	// Nothing leaves on the day it was turned on.
	u.Record(context.Background(), "kestiro version", 0, time.Millisecond)
	if len(c.bodies) != 0 {
		t.Fatal("sent on the first day")
	}
	_ = u.Stop()
	_ = u.Start()
	day2 := u.Now().Add(25 * time.Hour)
	u.Now = func() time.Time { return day2 }
	u.Record(context.Background(), "kestiro scan", 1, 3*time.Second)
	u.Record(context.Background(), "kestiro findings list", 0, 20*time.Millisecond)
	if len(c.bodies) != 1 {
		t.Fatalf("%d requests on the second day, want 1", len(c.bodies))
	}
	shown, err := u.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(shown.Events) != 1 || shown.Events[0].Command != "findings list" {
		t.Fatalf("pending: %+v", shown.Events)
	}
	later := u.Now().Add(25 * time.Hour)
	u.Now = func() time.Time { return later }
	want, _ := json.Marshal(shown)
	if err := u.Send(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(c.bodies[1]) != string(want) {
		t.Fatalf("sent %s\nshown %s", c.bodies[1], want)
	}
	var got map[string]any
	_ = json.Unmarshal(c.bodies[0], &got)
	for k := range got {
		if !strings.Contains(" format install_id version os arch events ", " "+k+" ") {
			t.Errorf("undocumented field %s", k)
		}
	}
	ev := got["events"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(ev, map[string]any{"command": "scan", "exit_code": 1.0, "duration": "1-10s", "day": "2026-12-24"}) {
		t.Fatalf("event: %v", ev)
	}
	if p, _ := u.Pending(); len(p.Events) != 0 {
		t.Fatalf("sent events are still pending: %v", p.Events)
	}
}

func TestREQ_CLI004_ArgumentsNeverReachTheReport(t *testing.T) {
	c := newCapture(t)
	u := client(t, c, true, nil)
	_ = u.Start()
	u.Record(context.Background(), "kestiro scan /home/me/secret-project", 0, time.Second)
	u.Record(context.Background(), "kestiro Ask why?", 0, time.Second)
	if p, _ := u.Pending(); len(p.Events) != 0 || len(c.bodies) != 0 {
		t.Fatalf("recorded %v, sent %d", p.Events, len(c.bodies))
	}
}

func TestTurningOffDeletesTheIDAndAServerErrorKeepsEvents(t *testing.T) {
	c := newCapture(t)
	c.status = http.StatusInternalServerError
	u := client(t, c, true, nil)
	_ = u.Start()
	later := u.Now().Add(25 * time.Hour)
	u.Now = func() time.Time { return later }
	u.Record(context.Background(), "kestiro scan", 0, time.Second)
	if p, _ := u.Pending(); len(p.Events) != 1 || len(c.bodies) != 1 {
		t.Fatalf("events lost after a server error: %v", p.Events)
	}
	first, _ := u.Pending()
	if err := u.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(u.Home, fileName)); !os.IsNotExist(err) {
		t.Fatal("the file is still there")
	}
	_ = u.Start()
	if again, _ := u.Pending(); again.InstallID == first.InstallID || again.InstallID == "" {
		t.Fatal("the random id was not renewed")
	}
}

func TestUsageDataNeedsHTTPS(t *testing.T) {
	c := newCapture(t)
	u := client(t, c, true, map[string]string{EnvURL: "http://example.com/x"})
	_ = u.Start()
	s, _ := u.load()
	s.Events = []Event{{Command: "scan"}}
	_ = u.save(s)
	if err := u.Send(context.Background()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http accepted: %v", err)
	}
}
