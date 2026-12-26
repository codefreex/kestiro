// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Server answers the questions of the Kubernetes API server.
type Server struct {
	Controller *Controller
	// PolicyFile is read again when it changes. When it is empty, the policy
	// of the controller stays.
	PolicyFile string
	CertFile   string
	KeyFile    string
	// Log gets one line of JSON for each decision that is worth reading.
	Log io.Writer
	// Tell gets notes about the controller itself.
	Tell func(string, ...any)

	mu       sync.Mutex
	policyIn []byte // the policy file in force
	badIn    []byte // the last policy file that could not be used
	cert     *tls.Certificate
	certIn   [2]time.Time
	counts   map[string]int
	seconds  float64
	slots    chan struct{}
}

const (
	maxReview = 8 << 20
	// answerIn stays below the 10 seconds that Kubernetes waits.
	answerIn = 8 * time.Second
	atOnce   = 200
)

type review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *Request  `json:"request,omitempty"`
	Response   *response `json:"response,omitempty"`
}

type response struct {
	UID       string   `json:"uid"`
	Allowed   bool     `json:"allowed"`
	Status    *status  `json:"status,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
	PatchType string   `json:"patchType,omitempty"`
	Patch     []byte   `json:"patch,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func (s *Server) tell(f string, a ...any) {
	if s.Tell != nil {
		s.Tell(f, a...)
	}
}

// Handler serves the webhook paths. The path says what happens in namespaces
// that want workloads blocked when they cannot be checked.
func (s *Server) Handler() http.Handler {
	s.slots = make(chan struct{}, atOnce)
	m := http.NewServeMux()
	m.HandleFunc("POST /validate/open", s.serve(func(ctx context.Context, q *Request) *response { return s.validate(ctx, q, false) }))
	m.HandleFunc("POST /validate/closed", s.serve(func(ctx context.Context, q *Request) *response { return s.validate(ctx, q, true) }))
	m.HandleFunc("POST /pin", s.serve(s.pin))
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return m
}

func (s *Server) serve(answer func(context.Context, *Request) *response) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			http.Error(w, "too many requests at once", http.StatusServiceUnavailable)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReview))
		if err != nil {
			http.Error(w, "the request is too large", http.StatusRequestEntityTooLarge)
			return
		}
		var in review
		if err := json.Unmarshal(b, &in); err != nil || in.Request == nil || in.Request.UID == "" {
			http.Error(w, "this is not an AdmissionReview", http.StatusBadRequest)
			return
		}
		if in.APIVersion != "admission.k8s.io/v1" {
			http.Error(w, "only admission.k8s.io/v1 is supported", http.StatusBadRequest)
			return
		}
		wait := answerIn
		if d, err := time.ParseDuration(r.URL.Query().Get("timeout")); err == nil && d > 0 {
			wait = min(wait, d*8/10)
		}
		ctx, cancel := context.WithTimeout(r.Context(), wait)
		defer cancel()
		start := time.Now()
		out := answer(ctx, in.Request)
		s.count(func() { s.seconds += time.Since(start).Seconds() }, "answers")
		out.UID = in.Request.UID
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(review{APIVersion: in.APIVersion, Kind: "AdmissionReview", Response: out})
	}
}

func (s *Server) validate(ctx context.Context, q *Request, closed bool) *response {
	d := s.Controller.Review(ctx, q, closed)
	out := &response{Allowed: d.Result != Blocked, Warnings: d.Warnings()}
	if !out.Allowed {
		out.Status = &status{http.StatusForbidden, "Forbidden", d.Message()}
	}
	if q.DryRun {
		return out // nothing happens, so nothing is written down
	}
	names := []string{"result " + d.Result}
	for _, p := range d.Problems {
		names = append(names, "rule "+p.Rule)
	}
	s.count(func() {}, names...)
	if len(d.Problems) > 0 && s.Log != nil {
		if b, err := json.Marshal(d); err == nil {
			s.mu.Lock()
			_, _ = s.Log.Write(append(b, '\n'))
			s.mu.Unlock()
		}
	}
	return out
}

func (s *Server) pin(ctx context.Context, q *Request) *response {
	out := &response{Allowed: true}
	if p := s.Controller.Pin(ctx, q); len(p) > 0 {
		if b, err := json.Marshal(p); err == nil {
			out.PatchType, out.Patch = "JSONPatch", b
		}
	}
	return out
}

func (s *Server) count(f func(), names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts == nil {
		s.counts = map[string]int{}
	}
	for _, n := range names {
		s.counts[n]++
	}
	f()
}

// Metrics writes the counters for Prometheus.
func (s *Server) Metrics() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		b := &bytes.Buffer{}
		head := func(name, help, kind string) {
			fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
		}
		head("kestiro_admission_requests_total", "Requests by result.", "counter")
		for _, r := range []string{Allowed, Warned, WouldBlock, Blocked} {
			fmt.Fprintf(b, "kestiro_admission_requests_total{result=%q} %d\n", r, s.counts["result "+r])
		}
		head("kestiro_admission_problems_total", "Broken rules by rule.", "counter")
		rules := []string{}
		for r := range defaults {
			rules = append(rules, r)
		}
		slices.Sort(rules)
		for _, r := range rules {
			fmt.Fprintf(b, "kestiro_admission_problems_total{rule=%q} %d\n", r, s.counts["rule "+r])
		}
		head("kestiro_admission_answer_seconds", "Time to answer.", "summary")
		fmt.Fprintf(b, "kestiro_admission_answer_seconds_sum %g\nkestiro_admission_answer_seconds_count %d\n", s.seconds, s.counts["answers"])
		head("kestiro_admission_policy_ok", "1 when the policy file in force is the newest one.", "gauge")
		ok := 1
		if s.badIn != nil {
			ok = 0
		}
		fmt.Fprintf(b, "kestiro_admission_policy_ok %d\n", ok)
		_, _ = w.Write(b.Bytes())
	})
}

// LoadPolicy reads the policy file when it changed. A file with a mistake
// does not replace the policy in force.
func (s *Server) LoadPolicy() error {
	if s.PolicyFile == "" {
		return nil
	}
	b, err := os.ReadFile(s.PolicyFile)
	if err != nil {
		return err
	}
	s.mu.Lock()
	same := bytes.Equal(b, s.policyIn) || s.badIn != nil && bytes.Equal(b, s.badIn)
	s.mu.Unlock()
	if same {
		return nil
	}
	p, err := Parse(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.badIn = b
		return fmt.Errorf("the policy cannot be used: %w", err)
	}
	s.policyIn, s.badIn = b, nil
	s.Controller.SetPolicy(p)
	return nil
}

func (s *Server) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	var at [2]time.Time
	for i, f := range []string{s.CertFile, s.KeyFile} {
		fi, err := os.Stat(f)
		if err != nil {
			return nil, err
		}
		at[i] = fi.ModTime()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cert != nil && at == s.certIn {
		return s.cert, nil
	}
	c, err := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
	if err != nil {
		if s.cert != nil {
			return s.cert, nil // the files are just being replaced
		}
		return nil, err
	}
	s.cert, s.certIn = &c, at
	return &c, nil
}

// Run serves until ctx ends. metrics may be empty.
func (s *Server) Run(ctx context.Context, addr, metrics string) error {
	if err := s.LoadPolicy(); err != nil {
		return err
	}
	if _, err := s.certificate(nil); err != nil {
		return fmt.Errorf("the certificate cannot be used: %w", err)
	}
	if s.Controller.Exploited != nil {
		s.Controller.Exploited.Start(ctx)
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	servers := []*http.Server{{
		Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.certificate},
	}}
	errs := make(chan error, 2)
	go func() { errs <- servers[0].ServeTLS(l, "", "") }()
	if metrics != "" {
		ml, err := net.Listen("tcp", metrics)
		if err != nil {
			l.Close()
			return err
		}
		m := http.NewServeMux()
		m.Handle("GET /metrics", s.Metrics())
		servers = append(servers, &http.Server{Handler: m, ReadHeaderTimeout: 5 * time.Second})
		go func() { errs <- servers[1].Serve(ml) }()
	}
	s.tell("Answering on %s", l.Addr())
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case err := <-errs:
			return err
		case <-t.C:
			if err := s.LoadPolicy(); err != nil {
				s.tell("%v. The policy from before stays in force", err)
			}
		case <-ctx.Done():
			// Let the API server notice first that this copy goes away.
			time.Sleep(drain)
			stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var out error
			for _, x := range servers {
				out = errors.Join(out, x.Shutdown(stop))
			}
			return out
		}
	}
}

var drain = 5 * time.Second

// ReadLog reads the lines that the controller wrote, and skips all others.
func ReadLog(r io.Reader) ([]Decision, error) {
	var out []Decision
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	for l := range strings.Lines(string(b)) {
		i := strings.Index(l, `{"time":`)
		var d Decision
		if i >= 0 && json.Unmarshal([]byte(l[i:]), &d) == nil && d.Result != "" {
			out = append(out, d)
		}
	}
	return out, nil
}

// Entry is one line of the report: a rule that a workload breaks.
type Entry struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Rule      string    `json:"rule"`
	Action    string    `json:"action"`
	Text      string    `json:"text"`
	Blocked   bool      `json:"blocked"`
	Times     int       `json:"times"`
	Last      time.Time `json:"last"`
}

// Summarize puts the decisions together by workload and rule. What blocks
// comes first.
func Summarize(ds []Decision) []Entry {
	at := map[string]*Entry{}
	var keys []string
	for _, d := range ds {
		for _, p := range d.Problems {
			k := strings.Join([]string{d.Namespace, d.Name, p.Rule, p.Text}, "\x00")
			e := at[k]
			if e == nil {
				e = &Entry{Namespace: d.Namespace, Name: d.Name, Rule: p.Rule, Text: p.Text}
				at[k] = e
				keys = append(keys, k)
			}
			e.Times++
			if !d.Time.Before(e.Last) {
				e.Last, e.Action, e.Blocked = d.Time, p.Action, p.Action == Block && d.Mode == ModeEnforce
			}
		}
	}
	out := make([]Entry, 0, len(keys))
	for _, k := range keys {
		out = append(out, *at[k])
	}
	slices.SortStableFunc(out, func(a, b Entry) int {
		if (a.Action == Block) != (b.Action == Block) {
			if a.Action == Block {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Namespace+"\x00"+a.Name+"\x00"+a.Rule, b.Namespace+"\x00"+b.Name+"\x00"+b.Rule)
	})
	return out
}
