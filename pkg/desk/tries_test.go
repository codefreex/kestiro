// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const reportRoute = "POST /repos/acme/leftish/security-advisories/reports"

// drop takes the whole request and hangs up without an answer.
func (d *desk) drop(route string) {
	d.web.mu.Lock()
	defer d.web.mu.Unlock()
	d.web.answers[route] = func(http.ResponseWriter, *http.Request, []byte) { panic(http.ErrAbortHandler) }
}

func (d *desk) cap(p Platform, used, unclear int) {
	d.t.Helper()
	c, err := d.Cap(d.ctx, p)
	d.must(err)
	if c.Used != used || c.Unclear != unclear {
		d.t.Fatalf("%d used, %d unclear; want %d and %d", c.Used, c.Unclear, used, unclear)
	}
}

// TestREQ_DSK005_ASendWithoutAClearAnswerCounts: a report that may have
// arrived counts against the daily limit; one that certainly did not, does
// not.
func TestREQ_DSK005_ASendWithoutAClearAnswerCounts(t *testing.T) {
	t.Run("no answer", func(t *testing.T) {
		d := newDesk(t)
		id := d.research(&engine{}).ID
		d.drop(reportRoute)
		for i := range DefaultCap {
			d.read(id)
			_, err := d.send(id)
			if text, ok := OutsideError(err); !ok || !strings.Contains(text, "Look at GitHub maintainers first") || strings.Contains(text, "test-token") {
				t.Fatalf("%q %v", text, err)
			}
			got, _ := d.Report(d.ctx, id)
			if got.State != ReportReview || got.Sent != nil || !strings.Contains(got.SendNote, "may have arrived, so it counts") {
				t.Fatalf("%s %q", got.State, got.SendNote)
			}
			d.cap(GitHub, i+1, i+1)
		}
		n := len(d.web.posts())
		d.read(id)
		_, err := d.ReleaseReport(d.ctx, id, Click{By: alice})
		d.refused(err, "3 of 3 reports to GitHub maintainers went out in the last 24 hours. 3 of them got no clear answer and may have arrived")
		if len(d.web.posts()) != n {
			t.Fatal("a report went out over the limit")
		}
		d.cap(HackerOne, 0, 0)
		// A day later there is room again, and an answer clears nothing else.
		d.clock.add(25 * time.Hour)
		d.cap(GitHub, 0, 0)
		_, err = d.RecheckDuplicate(d.ctx, id, alice)
		d.must(err)
		d.must(d.Settle(d.ctx))
		d.advisoryAnswer()
		d.read(id)
		r, err := d.send(id)
		d.must(err)
		if r.State != ReportSent || r.SendNote != "" {
			t.Fatalf("%s %q", r.State, r.SendNote)
		}
		d.cap(GitHub, 1, 0)
	})

	for name, x := range map[string]struct {
		set     func(d *desk)
		unclear bool
		note    string
	}{
		"an error at the platform": {func(d *desk) { d.web.json(reportRoute, 502, `{"message":"Bad gateway"}`) }, true, "may have arrived"},
		"an unreadable answer":     {func(d *desk) { d.web.json(reportRoute, 201, `<html>`) }, true, "may have arrived"},
		"a refusal":                {func(d *desk) { d.web.json(reportRoute, 403, `{"message":"Not for you"}`) }, false, "Not sent: "},
		"too many requests":        {func(d *desk) { d.web.json(reportRoute, 429, `{}`) }, false, "Not sent: "},
		"no connection": {func(d *desk) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			d.must(err)
			d.o.Endpoints.GitHub = "http://" + l.Addr().String()
			l.Close()
		}, false, "Not sent: "},
		"no such name": {func(d *desk) {
			d.o.HTTP = &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.DNSError{Err: "no such host", Name: "api.github.test", IsNotFound: true}
			}}}
		}, false, "Not sent: "},
		// A transport that says nothing about its connections: better one too
		// many than one too few.
		"an unknown transport": {func(d *desk) {
			d.o.HTTP = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("gone") })}
		}, true, "may have arrived"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDesk(t)
			id := d.research(&engine{}).ID
			d.read(id)
			x.set(d)
			if _, err := d.send(id); err == nil {
				t.Fatal("no error")
			}
			got, _ := d.Report(d.ctx, id)
			if got.State != ReportReview || !strings.Contains(got.SendNote, x.note) {
				t.Fatalf("%s %q", got.State, got.SendNote)
			}
			n := map[bool]int{true: 1}[x.unclear]
			d.cap(GitHub, n, n)
			if k := d.kinds(id); !slices.Contains(k, "report_send_failed") {
				t.Fatalf("%v", k)
			}
		})
	}

	t.Run("the person leaves while it is sent", func(t *testing.T) {
		d := newDesk(t)
		id := d.research(&engine{}).ID
		d.read(id)
		ctx, leave := context.WithCancel(d.ctx)
		over := make(chan struct{})
		d.web.mu.Lock()
		d.web.answers[reportRoute] = func(http.ResponseWriter, *http.Request, []byte) { leave(); <-over }
		d.web.mu.Unlock()
		err := d.click(func(c Click) error { _, err := d.ReleaseReport(ctx, id, c); return err })
		close(over)
		if err == nil {
			t.Fatal("no error")
		}
		got, _ := d.Report(d.ctx, id)
		if got.State != ReportReview || !slices.Contains(d.kinds(id), "report_send_failed") {
			t.Fatalf("%s %v", got.State, d.kinds(id))
		}
		d.cap(GitHub, 1, 1)
	})

	t.Run("mail", func(t *testing.T) {
		m := &testMail{fail: errors.New("recipient refused")}
		d := newDesk(t, func(o *Options) { o.Mail = m })
		d.repo(ghRepo, map[string]string{"SECURITY.md": "Mail security@acme.test please.\n"})
		d.privateReports(false)
		id := d.research(&engine{}).ID
		d.read(id)
		_, err := d.send(id)
		if text, _ := OutsideError(err); !strings.HasPrefix(text, "Not sent: ") {
			t.Fatalf("%q", text)
		}
		d.cap(GitHub, 0, 0)
		m.fail = MaybeSent(errors.New("the connection broke"))
		d.read(id)
		_, err = d.send(id)
		if text, _ := OutsideError(err); !strings.Contains(text, "The mail may have arrived") {
			t.Fatalf("%q", text)
		}
		d.cap(GitHub, 1, 1)
	})
}

// TestREQ_DSK005_ASendThatWasCutOffIsNotForgotten: Kestiro closes, or the
// computer does, while a report is on its way.
func TestREQ_DSK005_ASendThatWasCutOffIsNotForgotten(t *testing.T) {
	d := newDesk(t)
	d.advisoryAnswer()
	id := d.research(&engine{}).ID
	r := d.read(id)
	_, err := d.startTry(d.ctx, r, d.now())
	d.must(err)
	d.cap(GitHub, 1, 1)
	_, err = d.send(id)
	d.refused(err, "sending this report already")
	d.must(d.Settle(d.ctx))
	if got, _ := d.Report(d.ctx, id); got.State != ReportReady {
		t.Fatalf("taken away while it is sent: %s", got.State)
	}
	d.clock.add(sendTime + time.Second)
	d.must(d.Settle(d.ctx))
	got, _ := d.Report(d.ctx, id)
	if got.State != ReportReview || got.Reviewed != nil || !strings.Contains(got.SendNote, "Kestiro stopped while it was sending this") {
		t.Fatalf("%s %q", got.State, got.SendNote)
	}
	if n := len(d.web.posts()); n != 0 {
		t.Fatalf("%d requests went out", n)
	}
	// It still counts, and the person can send it after looking.
	d.cap(GitHub, 1, 1)
	d.read(id)
	d.must(d.Settle(d.ctx))
	_, err = d.send(id)
	d.must(err)
	d.cap(GitHub, 2, 1)
	if _, broken, _ := d.CheckLog(d.ctx); broken != 0 {
		t.Fatalf("log broken at %d", broken)
	}
}
