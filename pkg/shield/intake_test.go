// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (b *appsBench) addLogs(t *testing.T, name string) string {
	t.Helper()
	_, key, err := b.apps.AddLogs(t.Context(), name, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.recv.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return key
}

func (b *appsBench) push(t *testing.T, path string, body []byte, headers map[string]string) (int, string) {
	t.Helper()
	r, _ := http.NewRequest("POST", b.srv.URL+path, bytes.NewReader(body))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func (b *appsBench) saw(t *testing.T, rule string) Event {
	t.Helper()
	var l []Event
	waitFor(t, rule, func() bool { l, _ = b.events.List(t.Context(), EventFilter{RuleID: rule}); return len(l) > 0 })
	return l[0]
}

func toJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func packed(b []byte) []byte {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	z.Write(b)
	z.Close()
	return out.Bytes()
}

// pb builds protocol buffer messages for the tests.
type pb []byte

func (p pb) bytes(f int, b []byte) pb {
	p = binary.AppendUvarint(p, uint64(f)<<3|2)
	return append(binary.AppendUvarint(p, uint64(len(b))), b...)
}
func (p pb) num(f int, n uint64) pb {
	return binary.AppendUvarint(binary.AppendUvarint(p, uint64(f)<<3), n)
}
func (p pb) fixed(f int, n uint64) pb {
	return binary.LittleEndian.AppendUint64(binary.AppendUvarint(p, uint64(f)<<3|1), n)
}

func pbAttr(k string, v any) []byte {
	val := pb{}
	switch x := v.(type) {
	case string:
		val = val.bytes(1, []byte(x))
	case int:
		val = val.num(3, uint64(x))
	}
	return pb{}.bytes(1, []byte(k)).bytes(2, val)
}

// signInSpan is the server span of a failed sign-in.
func signInSpan(at time.Time, ip, user string) []byte {
	return pb{}.bytes(1, make([]byte, 16)).bytes(5, []byte("POST /login")).num(6, 2).fixed(7, uint64(at.UnixNano())).
		bytes(9, pbAttr("http.request.method", "POST")).bytes(9, pbAttr("url.path", "/login")).bytes(9, pbAttr("http.response.status_code", 401)).
		bytes(9, pbAttr("client.address", ip)).bytes(9, pbAttr("enduser.id", user))
}

func pbExport(field int, items ...[]byte) []byte {
	scope := pb{}
	for _, i := range items {
		scope = scope.bytes(field, i)
	}
	resource := pb{}.bytes(1, pbAttr("service.name", "shop"))
	return pb{}.bytes(1, pb{}.bytes(1, resource).bytes(2, scope))
}

func TestREQ_MON006_LiveTracesOverHTTPAndGRPC(t *testing.T) {
	b := newAppsBench(t)
	key := b.addLogs(t, "collector")
	now := time.Now()
	var spans [][]byte
	for i := range 8 {
		spans = append(spans, signInSpan(now.Add(time.Duration(i)*time.Second), "198.51.100.4", fmt.Sprintf("user%d@example.com", i)))
	}
	if code, _ := b.push(t, "/v1/traces", pbExport(2, spans...), map[string]string{"Content-Type": "application/x-protobuf"}); code != 401 {
		t.Fatalf("no key: %d", code)
	}
	code, out := b.push(t, "/v1/traces", packed(pbExport(2, spans...)), map[string]string{"Content-Type": "application/x-protobuf", "Content-Encoding": "gzip", "Authorization": "Bearer " + key})
	if code != 200 || out != "" {
		t.Fatalf("traces: %d %q", code, out)
	}
	e := b.saw(t, "logs.credential_stuffing")
	if e.ClientIP != "198.51.100.4" || e.Detail["log_source"] != "collector" || e.Source != SourceLog {
		t.Fatalf("event: %+v", e)
	}

	// The same over gRPC, with the exporter's usual frame.
	srv := httptest.NewUnstartedServer(b.recv.Handler())
	srv.Config = ReceiverServer("", b.recv.Handler())
	srv.Start()
	defer srv.Close()
	spans = nil
	for i := range 12 {
		spans = append(spans, signInSpan(now.Add(time.Duration(i)*time.Second), "198.51.100.5", "admin@example.com"))
	}
	msg := pbExport(2, spans...)
	frame := append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...)
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	c := &http.Client{Transport: &http.Transport{Protocols: &p}}
	service := "trace.v1.TraceService"
	call := func(key string) string {
		r, _ := http.NewRequest("POST", srv.URL+"/opentelemetry.proto.collector."+service+"/Export", bytes.NewReader(frame))
		r.Header.Set("Content-Type", "application/grpc")
		r.Header.Set("Authorization", "Bearer "+key)
		res, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.Trailer.Get("Grpc-Status")
	}
	if s := call("log_x.y"); s != "16" {
		t.Fatalf("wrong key over gRPC: %s", s)
	}
	if s := call(key); s != "0" {
		t.Fatalf("gRPC: %s", s)
	}
	if e := b.saw(t, "logs.brute_force"); e.ClientIP != "198.51.100.5" {
		t.Fatalf("event: %+v", e)
	}

	// Exporters send metrics to the same address and report a fault when
	// nobody takes them.
	service = "metrics.v1.MetricsService"
	if s := call(key); s != "0" {
		t.Fatalf("metrics over gRPC: %s", s)
	}

	// A traced program that asks the metadata service.
	out2 := pb{}.bytes(5, []byte("GET")).num(6, 3).fixed(7, uint64(now.UnixNano())).bytes(9, pbAttr("url.full", "http://169.254.169.254/latest/meta-data/"))
	b.push(t, "/v1/traces", pbExport(2, out2), map[string]string{"Authorization": "Bearer " + key})
	b.saw(t, "logs.metadata_access")

	if code, _ := b.push(t, "/v1/traces", []byte("\x0a\xff\xff\xff\xffjunk"), map[string]string{"Authorization": "Bearer " + key}); code != 400 {
		t.Fatalf("junk: %d", code)
	}
}

func TestREQ_MON006_CloudLogFormats(t *testing.T) {
	b := newAppsBench(t)
	key := b.addLogs(t, "cloud")
	auth := map[string]string{"X-Kestiro-Key": key}
	now := time.Now().UTC()
	at := func(i int) string { return now.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano) }

	// AWS: a CloudTrail record inside a CloudWatch batch inside Firehose.
	trail := toJSON(map[string]any{"eventTime": at(0), "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "sourceIPAddress": "198.51.100.9",
		"userIdentity": map[string]any{"type": "IAMUser", "userName": "ci", "accessKeyId": "AKIAEXAMPLEKEY"}})
	batch := toJSON(map[string]any{"messageType": "DATA_MESSAGE", "logEvents": []any{map[string]any{"timestamp": now.UnixMilli(), "message": string(trail)}}})
	hose := toJSON(map[string]any{"requestId": "req-1", "timestamp": now.UnixMilli(), "records": []any{map[string]any{"data": base64.StdEncoding.EncodeToString(packed(batch))}}})
	code, out := b.push(t, "/v1/aws", hose, map[string]string{"X-Amz-Firehose-Access-Key": key})
	if code != 200 || !strings.Contains(out, `"requestId":"req-1"`) {
		t.Fatalf("firehose: %d %s", code, out)
	}
	e := b.saw(t, "cloud.audit_log_off")
	if e.Detail["credential_kind"] != "access_key" || strings.Contains(string(toJSON(e)), "AKIAEXAMPLEKEY") || e.Detail["user"] != "ci" {
		t.Fatalf("AWS event: %+v", e)
	}
	// A refused call changed nothing.
	denied := toJSON(map[string]any{"Records": []any{map[string]any{"eventTime": at(0), "eventName": "DeleteDetector", "errorCode": "AccessDenied", "sourceIPAddress": "198.51.100.10"}}})
	b.push(t, "/v1/aws", denied, auth)

	// Azure: sign-ins of one account from Berlin and then Sydney.
	signIn := func(i int, lat, lon float64) any {
		return map[string]any{"time": at(i), "category": "SignInLogs", "operationName": "Sign-in activity", "resultType": "0", "callerIpAddress": "198.51.100.20",
			"properties": map[string]any{"userPrincipalName": "kim@example.com", "location": map[string]any{"geoCoordinates": map[string]any{"latitude": lat, "longitude": lon}}}}
	}
	b.push(t, "/v1/azure", toJSON(map[string]any{"records": []any{signIn(0, 52.52, 13.4), signIn(600, -33.86, 151.2)}}), auth)
	if e := b.saw(t, "logs.impossible_travel"); e.Detail["user"] != "ki\u2022\u2022\u2022@example.com" || e.ActorKind != ActorHuman {
		t.Fatalf("Azure event: %+v", e)
	}
	// Azure App Service writes its request logs as text inside JSON.
	web := toJSON(map[string]any{"records": []any{map[string]any{"time": at(0), "category": "AppServiceHTTPLogs",
		"properties": `{"CsMethod":"GET","CsUriStem":"/a","CsUriQuery":"id=1' UNION SELECT password FROM users--","ScStatus":"200","CIp":"198.51.100.21","UserAgent":"sqlmap/1.8"}`}}})
	b.push(t, "/v1/azure", web, auth)
	if e := b.saw(t, "sqli.union"); e.ClientIP != "198.51.100.21" {
		t.Fatalf("Azure web event: %+v", e)
	}
	// Event Grid asks once whether the address is ours.
	h := map[string]string{"X-Kestiro-Key": key, "Aeg-Event-Type": "SubscriptionValidation"}
	if _, out := b.push(t, "/v1/azure", []byte(`[{"data":{"validationCode":"abc-1"}}]`), h); !strings.Contains(out, `"validationResponse":"abc-1"`) {
		t.Fatalf("handshake: %s", out)
	}

	// Google: load balancer entries through Pub/Sub, walking record numbers.
	for i := range 30 {
		entry := toJSON(map[string]any{"logName": "projects/x/logs/requests", "timestamp": at(i), "httpRequest": map[string]any{"requestMethod": "GET",
			"requestUrl": fmt.Sprintf("https://shop.example.com/orders/%d", 1000+i), "status": 200, "remoteIp": "198.51.100.30", "userAgent": "python-requests/2"}})
		b.push(t, "/v1/google", toJSON(map[string]any{"subscription": "s", "message": map[string]any{"data": base64.StdEncoding.EncodeToString(entry)}}), auth)
	}
	if e := b.saw(t, "logs.id_enumeration"); e.ActorKind != ActorService || e.ClientIP != "198.51.100.30" {
		t.Fatalf("Google event: %+v", e)
	}
	audit := toJSON(map[string]any{"timestamp": at(0), "protoPayload": map[string]any{"serviceName": "iam.googleapis.com", "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
		"authenticationInfo": map[string]any{"principalEmail": "ops@example.com"}, "requestMetadata": map[string]any{"callerIp": "198.51.100.31"}}})
	b.push(t, "/v1/google", audit, auth)
	b.saw(t, "cloud.new_key")

	// Web server lines, as Fluent Bit or curl send them.
	line := `198.51.100.40 - - [` + now.Format("02/Jan/2006:15:04:05 -0700") + `] "GET /static/../../../../etc/passwd HTTP/1.1" 404 12 "-" "curl/8"` + "\n"
	if code, out := b.push(t, "/v1/lines", []byte(line), auth); code != 200 || !strings.Contains(out, `"entries":1`) {
		t.Fatalf("lines: %d %s", code, out)
	}
	elb := `https ` + at(0) + ` app/web/1 198.51.100.41:4711 10.0.0.1:80 0.0 0.0 0.0 200 200 34 366 "GET https://shop.example.com:443/?q=<script>alert(1)</script> HTTP/2.0" "Mozilla/5.0" ECDHE TLSv1.3` + "\n"
	if _, out := b.push(t, "/v1/lines", []byte(elb), auth); !strings.Contains(out, `"entries":1`) {
		t.Fatalf("load balancer line: %s", out)
	}
	waitFor(t, "the load balancer event", func() bool {
		l, _ := b.events.List(t.Context(), EventFilter{Category: CatXSS})
		return len(l) == 1 && l[0].ClientIP == "198.51.100.41"
	})
	if l, _ := b.events.List(t.Context(), EventFilter{}); len(l) > 0 {
		for _, e := range l {
			if e.ClientIP == "198.51.100.10" {
				t.Fatalf("a refused call was reported: %+v", e)
			}
		}
	}
}

func TestREQ_MON006_FollowsALogAcrossRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	line := func(i int) string {
		return fmt.Sprintf("198.51.100.%d - - [24/Dec/2026:10:00:%02d +0000] \"GET /p%d HTTP/1.1\" 200 1\n", i, i, i)
	}
	if err := os.WriteFile(path, []byte(line(1)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	got := make(chan LogEntry, 100)
	done := make(chan error, 1)
	go func() {
		done <- FollowLog(ctx, path, "", true, func(es []LogEntry, _ int) {
			for _, e := range es {
				got <- e
			}
		})
	}()
	want := func(p string) {
		t.Helper()
		select {
		case e := <-got:
			if e.Path != p {
				t.Fatalf("got %s, want %s", e.Path, p)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not arrive", p)
		}
	}
	want("/p1")
	write := func(s string, flag int) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	write(line(2)[:20], os.O_APPEND) // half a line is not an entry yet
	time.Sleep(400 * time.Millisecond)
	write(line(2)[20:], os.O_APPEND)
	want("/p2")
	write(line(3), os.O_TRUNC) // copy and truncate
	want("/p3")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("%d entries arrived twice", len(got))
	}
}

func TestStreamAnalyzerStaysSmall(t *testing.T) {
	a := NewLogAnalyzer(DefaultLogThresholds())
	a.Again = time.Hour
	start := time.Now()
	f := false
	for i := range 3 * sweepEvery {
		a.Add(LogEntry{Time: start.Add(time.Duration(i) * 100 * time.Millisecond), ClientIP: fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), Path: fmt.Sprintf("/u/%d", i), Status: 404,
			User: fmt.Sprintf("u%d", i), Login: true, Success: &f})
	}
	if n := len(a.fails) + len(a.nf) + len(a.reqs); n > 3*sweepEvery {
		t.Fatalf("remembers %d addresses", n)
	}
	if len(a.allFailUsers.at) > 2000 {
		t.Fatalf("remembers %d accounts", len(a.allFailUsers.at))
	}
	e := LogEntry{ClientIP: "192.0.2.1", Path: "/", Query: "q=%3Cscript%3Ealert(1)%3C/script%3E"}
	count := 0
	for _, d := range []time.Duration{0, time.Minute, 2 * time.Hour} {
		e.Time = start.Add(24*time.Hour + d)
		for _, ev := range a.Add(e) {
			if ev.Category == CatXSS {
				count++
			}
		}
	}
	if count == 0 || count%2 != 0 {
		t.Fatalf("the same attack was reported %d times, want once at first and once two hours later", count)
	}
}

func TestGoogleSenderToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kid": "k1", "kty": "RSA", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	defer keys.Close()
	g := &GoogleSender{Audience: "https://logs.example.com/v1/google", Account: "push@example.iam.gserviceaccount.com", KeysURL: keys.URL}
	token := func(alg string, change map[string]any) string {
		c := map[string]any{"iss": "https://accounts.google.com", "aud": g.Audience, "email": g.Account, "email_verified": true, "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range change {
			c[k] = v
		}
		body := enc(toJSON(map[string]string{"alg": alg, "kid": "k1"})) + "." + enc(toJSON(c))
		sum := sha256.Sum256([]byte(body))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		return "Bearer " + body + "." + enc(sig)
	}
	if err := g.Check(t.Context(), token("RS256", nil)); err != nil {
		t.Fatal(err)
	}
	good := token("RS256", nil)
	for name, h := range map[string]string{"none": "", "changed": good[:len(good)-6] + "AAAAAA", "unsigned": token("none", nil), "expired": token("RS256", map[string]any{"exp": 1}),
		"other audience": token("RS256", map[string]any{"aud": "x"}), "other account": token("RS256", map[string]any{"email": "x@y.z"}), "other issuer": token("RS256", map[string]any{"iss": "https://evil.example"})} {
		if g.Check(t.Context(), h) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestREQ_MON006_AddressesOfOpenTelemetryLibraries(t *testing.T) {
	for _, c := range []struct {
		attrs map[string]any
		want  string
	}{
		{map[string]any{"net.peer.ip": "203.0.113.9"}, "203.0.113.9"}, // Python and Node.js, older names
		{map[string]any{"network.peer.address": "::ffff:203.0.113.9"}, "203.0.113.9"},
		{map[string]any{"client.address": "203.0.113.9", "network.peer.address": "198.51.100.1"}, "203.0.113.9"},
		{map[string]any{"net.sock.peer.addr": "10.0.0.7"}, ""}, // the load balancer in front, not a visitor
	} {
		c.attrs["time"] = "2026-12-24T10:00:00Z"
		c.attrs["http.method"], c.attrs["http.target"], c.attrs["http.status_code"] = "GET", "/", "200"
		if e, ok := entryFromFlat(c.attrs); !ok || e.ClientIP != c.want {
			t.Errorf("%v: %v %q, want %q", c.attrs, ok, e.ClientIP, c.want)
		}
	}
}
