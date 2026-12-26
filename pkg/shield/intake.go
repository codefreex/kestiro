// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// logSource analyses what one connection sends. Logs and traces are kept
// apart, because the same request often shows up in both and must not count
// twice.
type logSource struct {
	mu      sync.Mutex
	an      *LogAnalyzer
	entries int64
	skipped int64
	found   int64
}

// maxIntake bounds one upload before unpacking.
const maxIntake = 32 << 20

// feed runs the detections over entries and stores what they find.
func (a *AppReceiver) feed(app App, signal string, entries []LogEntry, skipped int) {
	key := app.ID + "/" + signal
	a.mu.Lock()
	if a.logs == nil {
		a.logs = map[string]*logSource{}
	}
	s := a.logs[key]
	if s == nil {
		s = &logSource{an: NewLogAnalyzer(DefaultLogThresholds())}
		s.an.Again = time.Hour
		a.logs[key] = s
	}
	a.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries, s.skipped = s.entries+int64(len(entries)), s.skipped+int64(skipped)
	now := time.Now().UTC()
	for _, e := range entries {
		if e.Time.After(now.Add(10 * time.Minute)) {
			e.Time = now // a wrong clock must not blind the windows
		}
		for _, ev := range s.an.Add(e) {
			s.found++
			ev.Detail["log_source"] = app.Name
			if a.Sink != nil {
				a.Sink.Record(ev)
			}
		}
	}
	a.mu.Lock()
	if a.stats == nil {
		a.stats = map[string]Running{}
	}
	a.stats[key] = Running{Layer: "logs", Instance: key, About: app.Name,
		Stats: map[string]any{"signal": signal, "entries": s.entries, "skipped": s.skipped, "detections": s.found}}
	a.mu.Unlock()
}

// logAuth finds the source of a log upload. The key comes in a header, never
// in the address.
func (a *AppReceiver) logAuth(r *http.Request) (App, bool) {
	for _, k := range []string{r.Header.Get("X-Kestiro-Key"), r.Header.Get("X-Amz-Firehose-Access-Key"), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")} {
		if x, ok := a.find(k, KindLogs); ok {
			return x, true
		}
	}
	return App{}, false
}

func readUpload(w http.ResponseWriter, r *http.Request) ([]byte, int, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxIntake))
	if err != nil {
		return nil, http.StatusRequestEntityTooLarge, errors.New("the upload is too large")
	}
	switch strings.ToLower(r.Header.Get("Content-Encoding")) {
	case "", "identity":
	case "gzip":
		if b, err = gunzip(b); err != nil {
			return nil, http.StatusBadRequest, errors.New("the upload could not be unpacked")
		}
	default:
		return nil, http.StatusUnsupportedMediaType, errors.New("only gzip compression is supported")
	}
	return b, 0, nil
}

func (a *AppReceiver) mountLogs(mux *http.ServeMux) {
	upload := func(fn func(w http.ResponseWriter, r *http.Request, app App, b []byte)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			app, ok := a.logAuth(r)
			if !ok && a.Google != nil && strings.HasSuffix(r.URL.Path, "/google") {
				if err := a.Google.Check(r.Context(), r.Header.Get("Authorization")); err != nil {
					a.logf("refused a Google message: %w", err)
				} else {
					app, ok = App{ID: "log_google", Name: "Google Cloud", Kind: KindLogs}, true
				}
			}
			if !ok {
				http.Error(w, "This log key is not known here. Create one with kestiro runtime logs connect.", http.StatusUnauthorized)
				return
			}
			b, code, err := readUpload(w, r)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			fn(w, r, app, b)
		}
	}
	otlp := func(traces bool) http.HandlerFunc {
		return upload(func(w http.ResponseWriter, r *http.Request, app App, b []byte) {
			asJSON := strings.Contains(r.Header.Get("Content-Type"), "json")
			if err := a.takeOTLP(app, b, traces, asJSON); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if asJSON {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, "{}")
				return
			}
			w.Header().Set("Content-Type", "application/x-protobuf") // an empty message says that everything was taken
		})
	}
	mux.HandleFunc("POST /v1/logs", otlp(false))
	mux.HandleFunc("POST /v1/traces", otlp(true))
	mux.HandleFunc("POST /v1/metrics", upload(func(w http.ResponseWriter, r *http.Request, _ App, _ []byte) {
		// Exporters send all three signals to one address. Metrics hold
		// nothing that Kestiro looks for.
		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
	}))
	for path, signal := range map[string]string{"/opentelemetry.proto.collector.logs.v1.LogsService/Export": "logs", "/opentelemetry.proto.collector.trace.v1.TraceService/Export": "traces",
		"/opentelemetry.proto.collector.metrics.v1.MetricsService/Export": "metrics"} {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) { a.serveGRPC(w, r, signal) })
	}
	documents := func(signal string) http.HandlerFunc {
		return upload(func(w http.ResponseWriter, r *http.Request, app App, b []byte) {
			dec := json.NewDecoder(bytes.NewReader(b))
			for n := 0; ; n++ {
				var doc any
				if err := dec.Decode(&doc); err != nil {
					if n == 0 {
						http.Error(w, "The upload is not JSON.", http.StatusBadRequest)
						return
					}
					break
				}
				m, _ := doc.(map[string]any)
				if m != nil && m["Type"] == "SubscriptionConfirmation" {
					// Confirming means calling an address that the message
					// names, so a person does that.
					a.logf("%s asks to confirm a subscription for topic %v. Confirm it in the AWS console", app.Name, m["TopicArn"])
					break
				}
				if l := asSlice(doc); len(l) == 1 && r.Header.Get("Aeg-Event-Type") == "SubscriptionValidation" {
					ev, _ := l[0].(map[string]any)
					data, _ := ev["data"].(map[string]any)
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"validationResponse": data["validationCode"]})
					return
				}
				es, bad := entriesOf(doc)
				a.feed(app, signal, es, bad)
				if m != nil && m["requestId"] != nil && m["records"] != nil {
					// Firehose wants its own number back, or it sends again.
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"requestId": m["requestId"], "timestamp": time.Now().UnixMilli()})
					return
				}
			}
		})
	}
	mux.HandleFunc("POST /v1/aws", documents("aws"))
	mux.HandleFunc("POST /v1/azure", documents("azure"))
	mux.HandleFunc("POST /v1/google", documents("google"))
	mux.HandleFunc("POST /v1/lines", upload(func(w http.ResponseWriter, r *http.Request, app App, b []byte) {
		es, bad, err := ParseLogs(bytes.NewReader(b), r.URL.Query().Get("format"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		a.feed(app, "lines", es, bad)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"entries": len(es), "skipped": bad})
	}))
}

func (a *AppReceiver) takeOTLP(app App, b []byte, traces, asJSON bool) error {
	var doc map[string]any
	var err error
	if asJSON {
		if json.Unmarshal(b, &doc) != nil {
			return errors.New("the upload is not JSON")
		}
	} else if doc, err = decodeOTLP(b, traces); err != nil {
		return err
	}
	es, bad := entriesOf(doc)
	if doc["resourceLogs"] == nil && doc["resourceSpans"] == nil {
		es, bad = nil, 0 // an empty export
	}
	signal := "logs"
	if traces {
		signal = "traces"
	}
	a.feed(app, signal, es, bad)
	return nil
}

// serveGRPC answers the OpenTelemetry gRPC exporters: one message each way
// in the standard frame.
func (a *AppReceiver) serveGRPC(w http.ResponseWriter, r *http.Request, signal string) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	finish := func(code int, message string) {
		w.Header().Set("Grpc-Status", fmt.Sprint(code))
		w.Header().Set("Grpc-Message", message)
	}
	w.WriteHeader(http.StatusOK)
	app, ok := a.logAuth(r)
	if !ok {
		finish(16, "this log key is not known here")
		return
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(r.Body, head); err != nil {
		finish(3, "the message is not complete")
		return
	}
	size := binary.BigEndian.Uint32(head[1:])
	if size > maxIntake {
		finish(8, "the message is too large")
		return
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r.Body, b); err != nil {
		finish(3, "the message is not complete")
		return
	}
	if head[0] == 1 {
		var err error
		if b, err = gunzip(b); err != nil {
			finish(3, "the message could not be unpacked")
			return
		}
	}
	if signal != "metrics" { // they hold nothing that Kestiro looks for
		if err := a.takeOTLP(app, b, signal == "traces", false); err != nil {
			finish(3, err.Error())
			return
		}
	}
	_, _ = w.Write(make([]byte, 5))
	finish(0, "")
}

// ReceiverServer returns the server for a receiver. It speaks HTTP/1 and,
// for gRPC exporters, HTTP/2 without TLS.
func ReceiverServer(addr string, h http.Handler) *http.Server {
	var p http.Protocols
	p.SetHTTP1(true)
	p.SetHTTP2(true)
	p.SetUnencryptedHTTP2(true)
	return &http.Server{Addr: addr, Handler: h, Protocols: &p, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
}

// ---------------------------------------------------------------------------
// Google Pub/Sub

// GoogleSender checks the token Google puts on a Pub/Sub push message. The
// push subscription names no secret, so this is how to know the sender.
type GoogleSender struct {
	// Audience is the audience set on the push subscription.
	Audience string
	// Account is the service account the subscription signs as.
	Account string
	// KeysURL is where Google publishes its signing keys.
	KeysURL string

	mu   sync.Mutex
	keys map[string]*rsa.PublicKey
	read time.Time
}

// GoogleKeysURL is Google's published key set.
const GoogleKeysURL = "https://www.googleapis.com/oauth2/v3/certs"

func (g *GoogleSender) key(ctx context.Context, id string) (*rsa.PublicKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if k := g.keys[id]; k != nil && time.Since(g.read) < time.Hour {
		return k, nil
	}
	if time.Since(g.read) < 10*time.Second {
		return nil, errors.New("the token names an unknown key")
	}
	g.read = time.Now()
	addr := g.KeysURL
	if addr == "" {
		addr = GoogleKeysURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return nil, err
	}
	res, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("read Google's keys: %w", err)
	}
	defer res.Body.Close()
	var set struct {
		Keys []struct{ Kid, Kty, N, E string }
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("read Google's keys: %w", err)
	}
	g.keys = map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if k.Kty == "RSA" && err1 == nil && err2 == nil && len(e) <= 4 {
			g.keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		}
	}
	if k := g.keys[id]; k != nil {
		return k, nil
	}
	return nil, errors.New("the token names an unknown key")
}

// Check verifies an Authorization header from Google.
func (g *GoogleSender) Check(ctx context.Context, header string) error {
	token, ok := strings.CutPrefix(header, "Bearer ")
	p := strings.Split(token, ".")
	if !ok || len(p) != 3 {
		return errors.New("there is no sender token")
	}
	var head struct{ Alg, Kid string }
	var claims struct {
		Iss, Aud, Email string
		Exp             int64
		Verified        bool `json:"email_verified"`
	}
	for i, v := range []any{&head, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(p[i])
		if err != nil || json.Unmarshal(b, v) != nil {
			return errors.New("the sender token cannot be read")
		}
	}
	if head.Alg != "RS256" {
		return errors.New("the sender token uses an unknown signature")
	}
	key, err := g.key(ctx, head.Kid)
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if err != nil || rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return errors.New("the signature of the sender token does not match")
	}
	switch {
	case time.Now().Unix() > claims.Exp:
		return errors.New("the sender token has expired")
	case claims.Iss != "https://accounts.google.com" && claims.Iss != "accounts.google.com":
		return errors.New("the sender token is not from Google")
	case g.Audience == "" || claims.Aud != g.Audience:
		return errors.New("the sender token is for another address")
	case !claims.Verified || !strings.EqualFold(claims.Email, g.Account):
		return errors.New("the sender token is from another account")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Following a file

// FollowLog reads a log file as it grows and calls fn with new entries. It
// goes on with the new file after a rotation. With fromStart it reads what
// is there already.
func FollowLog(ctx context.Context, path, format string, fromStart bool, fn func([]LogEntry, int)) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer func() { f.Close() }()
	var at int64
	if !fromStart {
		if at, err = f.Seek(0, io.SeekEnd); err != nil {
			return fmt.Errorf("open log: %w", err)
		}
	}
	line := 0
	var rest []byte
	buf := make([]byte, 256<<10)
	read := func() error {
		for {
			n, err := f.Read(buf)
			at += int64(n)
			rest = append(rest, buf[:n]...)
			var out []LogEntry
			bad := 0
			for {
				i := bytes.IndexByte(rest, '\n')
				if i < 0 {
					break
				}
				line++
				kind := format
				if kind == "" || kind == FormatAuto {
					kind = detectFormat(rest[:i])
				}
				es, b := parseLine(string(rest[:i]), kind)
				for j := range es {
					es[j].Line = line
				}
				out, bad, rest = append(out, es...), bad+b, rest[i+1:]
			}
			if len(rest) > 4<<20 {
				rest, bad = nil, bad+1 // no log has lines this long
			}
			rest = append([]byte(nil), rest...)
			if len(out) > 0 || bad > 0 {
				fn(out, bad)
			}
			if errors.Is(err, io.EOF) || n == 0 && err == nil {
				return nil
			}
			if err != nil {
				return fmt.Errorf("read log: %w", err)
			}
		}
	}
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for {
		if err := read(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		now, err := os.Stat(path)
		if err != nil {
			continue // between two files of a rotation
		}
		old, err := f.Stat()
		if err != nil {
			return fmt.Errorf("read log: %w", err)
		}
		if os.SameFile(now, old) && now.Size() >= at {
			continue
		}
		if err := read(); err != nil { // the last lines of the old file
			return err
		}
		next, err := os.Open(path)
		if err != nil {
			continue
		}
		f.Close()
		f, at, rest, line = next, 0, nil, 0
	}
}
