// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/shield"
)

func TestREQ_MON007_AnEventLineNamesTheProgramAndItsNumber(t *testing.T) {
	e := shield.Event{At: time.Now(), Title: "Process gained root rights", Action: shield.ActionAlert, Category: shield.CatHost, Detail: map[string]any{"program": "sh", "process_id": 2126116}}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var stored shield.Event // as it comes back from the database
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	for _, e := range []shield.Event{e, stored} {
		var out strings.Builder
		shdEventLine(&out, e)
		if !strings.Contains(out.String(), "program sh (process 2126116)") {
			t.Errorf("%s", out.String())
		}
	}
	app := e
	app.Detail = map[string]any{"app": "shop", "program": "server.js", "process_id": 42}
	var line strings.Builder
	if shdEventLine(&line, app); !strings.Contains(line.String(), "[in app shop, process 42]") {
		t.Errorf("the attacked app is not named as such: %s", line.String())
	}
	e.At = time.Date(2026, 11, 3, 9, 8, 7, 0, time.Local)
	var out strings.Builder
	if shdEventLine(&out, e); !strings.HasPrefix(out.String(), "3 Nov 09:08:07") {
		t.Errorf("an old event has no date: %s", out.String())
	}
}
