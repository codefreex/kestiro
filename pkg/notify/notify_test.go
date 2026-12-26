// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/store"
)

const awsKey = "AKIAIOSFODNN7EXAMPLE"

func testEvent() Event {
	return Event{
		Type:       EventGuardApprovalRequested,
		Title:      "Agent wants to run a database migration",
		Summary:    "The agent asked to run `migrate up` with key " + awsKey + " in production.",
		Severity:   core.SevHigh,
		FindingSeq: 12,
		Fields:     []Field{{Label: "Agent", Value: "deploy-bot"}, {Label: "Token", Value: "ghp_" + strings.Repeat("a", 36)}},
		Link:       "https://app.kestiro.io/approvals/apr_1",
		Approval:   &Approval{ID: "apr_1", ExpiresAt: time.Date(2026, 12, 20, 12, 5, 0, 0, time.UTC), AllowStop: true},
	}
}

func noWait(int) time.Duration { return time.Millisecond }

// ---- Standard Webhooks ----

func TestREQ_CON002_WebhookSignatureMatchesStandardWebhooksReference(t *testing.T) {
	// Published test vector from the Standard Webhooks reference
	// implementations (same values in every language library's tests).
	const (
		secret  = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
		msgID   = "msg_p5jXN8AQM9LWM0D4loKWxJek"
		payload = `{"test": 2432232314}`
		want    = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
	)
	ts := time.Unix(1614265330, 0)
	got, err := Sign(secret, msgID, ts, []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("signature = %s, want %s", got, want)
	}
	h := http.Header{}
	h.Set(HeaderWebhookID, msgID)
	h.Set(HeaderWebhookTimestamp, "1614265330")
	h.Set(HeaderWebhookSignature, want)
	if err := Verify(secret, h, []byte(payload), ts, 0); err != nil {
		t.Fatalf("reference message does not verify: %v", err)
	}
}

func TestREQ_CON002_TamperedWebhookFails(t *testing.T) {
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"type":"guard.blocked","data":{"id":"msg_1"}}`)
	good, _ := Sign(secret, "msg_1", now, body)
	other, _ := NewSecret()
	tests := []struct {
		name    string
		secret  string
		id, ts  string
		sig     string
		body    []byte
		now     time.Time
		wantErr error
	}{
		{"valid", secret, "msg_1", "1800000000", good, body, now, nil},
		{"tampered body", secret, "msg_1", "1800000000", good, []byte(`{"type":"guard.blocked","data":{"id":"msg_2"}}`), now, ErrNoMatchingSig},
		{"extra byte", secret, "msg_1", "1800000000", good, append(append([]byte{}, body...), ' '), now, ErrNoMatchingSig},
		{"other id", secret, "msg_2", "1800000000", good, body, now, ErrNoMatchingSig},
		{"other timestamp", secret, "msg_1", "1800000001", good, body, now, ErrNoMatchingSig},
		{"wrong secret", other, "msg_1", "1800000000", good, body, now, ErrNoMatchingSig},
		{"several signatures one valid", secret, "msg_1", "1800000000", "v1,AAAA " + good, body, now, nil},
		{"unknown version ignored", secret, "msg_1", "1800000000", "v2," + strings.TrimPrefix(good, "v1,"), body, now, ErrNoMatchingSig},
		{"too old", secret, "msg_1", "1800000000", good, body, now.Add(6 * time.Minute), ErrTimestampTooOld},
		{"too new", secret, "msg_1", "1800000000", good, body, now.Add(-6 * time.Minute), ErrTimestampTooNew},
		{"not a number", secret, "msg_1", "soon", good, body, now, ErrInvalidTimestamp},
		{"missing signature", secret, "msg_1", "1800000000", "", body, now, ErrMissingHeaders},
		{"bad secret", "whsec_***", "msg_1", "1800000000", good, body, now, ErrBadSecret},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			h.Set(HeaderWebhookID, tc.id)
			h.Set(HeaderWebhookTimestamp, tc.ts)
			if tc.sig != "" {
				h.Set(HeaderWebhookSignature, tc.sig)
			}
			err := Verify(tc.secret, h, tc.body, tc.now, 0)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify() = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestWebhookRetriesWithSameIDAndStopsOnClientError(t *testing.T) {
	secret, _ := NewSecret()
	tests := []struct {
		name         string
		codes        []int
		wantAttempts int
		wantErr      bool
	}{
		{"ok first time", []int{200}, 1, false},
		{"retry after 503", []int{503, 204}, 2, false},
		{"retry after 429", []int{429, 200}, 2, false},
		{"no retry on 400", []int{400, 200}, 1, true},
		{"gives up after 3", []int{500, 502, 503, 200}, 3, true},
		{"redirect is a failure", []int{302}, 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			var mu sync.Mutex
			ids := map[string]bool{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if err := Verify(secret, r.Header, body, time.Now(), 0); err != nil {
					t.Errorf("attempt does not verify: %v", err)
				}
				mu.Lock()
				ids[r.Header.Get(HeaderWebhookID)] = true
				mu.Unlock()
				i := int(n.Add(1)) - 1
				if tc.codes[i] == 302 {
					w.Header().Set("Location", "https://elsewhere.example/")
				}
				w.WriteHeader(tc.codes[i])
			}))
			defer srv.Close()
			wh := &Webhook{URL: srv.URL, Secret: secret, Backoff: noWait}
			attempts, err := wh.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"})
			if attempts != tc.wantAttempts || (err != nil) != tc.wantErr {
				t.Fatalf("attempts=%d err=%v, want attempts=%d err=%v", attempts, err, tc.wantAttempts, tc.wantErr)
			}
			if len(ids) != 1 {
				t.Fatalf("webhook-id changed between attempts: %v", ids)
			}
		})
	}
}

func TestWebhookEventFilter(t *testing.T) {
	tests := []struct {
		events []string
		typ    string
		want   bool
	}{
		{nil, EventGuardBlocked, true},
		{[]string{EventGuardBlocked}, EventGuardBlocked, true},
		{[]string{EventGuardBlocked}, EventFindingCreated, false},
		{[]string{"guard.*"}, EventGuardKillSwitch, true},
		{[]string{"guard.*"}, EventFindingCreated, false},
		{[]string{"*"}, EventFindingCreated, true},
	}
	for _, tc := range tests {
		w := &Webhook{Events: tc.events}
		if got := w.Wants(tc.typ); got != tc.want {
			t.Errorf("Wants(%v, %s) = %v, want %v", tc.events, tc.typ, got, tc.want)
		}
	}
}

func TestEndpointChecks(t *testing.T) {
	secret, _ := NewSecret()
	tests := []struct {
		url     string
		secret  string
		wantErr bool
	}{
		{"https://hooks.example.com/x", secret, false},
		{"http://127.0.0.1:9000/x", secret, false},
		{"http://localhost:9000/x", secret, false},
		{"http://hooks.example.com/x", secret, true},
		{"ftp://hooks.example.com/x", secret, true},
		{"https://user:pw@hooks.example.com/x", secret, true},
		{"https://hooks.example.com/x", "whsec_" + base64.StdEncoding.EncodeToString([]byte("short")), true},
		{"not a url", secret, true},
	}
	for _, tc := range tests {
		err := (&Webhook{URL: tc.url, Secret: tc.secret}).Check()
		if (err != nil) != tc.wantErr {
			t.Errorf("Check(%q) = %v, wantErr %v", tc.url, err, tc.wantErr)
		}
	}
}

// ---- Slack ----

func TestSlackBlockKitHasApprovalButtonsToRelay(t *testing.T) {
	e := testEvent().Prepared(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	msg, err := SlackMessage(e, "https://relay.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(msg)
	s := string(b)
	for _, want := range []string{
		`"type":"header"`, `KST-12: Agent wants to run a database migration`,
		`"text":"Approve"`, `"url":"https://relay.example.com/approvals/apr_1?decision=approve"`,
		`"text":"Deny"`, `"url":"https://relay.example.com/approvals/apr_1?decision=deny"`,
		`"text":"Stop agents"`, `"url":"https://relay.example.com/stop?approval=apr_1"`,
		`"style":"primary"`, `"style":"danger"`, `Open in Kestiro`, `means deny`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Slack message lacks %s\n%s", want, s)
		}
	}
	var actions *slackBlock
	for i := range msg.Blocks {
		if msg.Blocks[i].Type == "actions" {
			actions = &msg.Blocks[i]
		}
	}
	if actions == nil || len(actions.Elements) != 4 {
		t.Fatalf("want 4 buttons (approve, deny, stop, open), got %+v", actions)
	}
}

func TestSlackEscapesControlCharacters(t *testing.T) {
	e := Event{Type: EventGuardBlocked, Title: "x", Summary: "<!channel> & <https://evil.example|click>"}.Prepared(time.Now())
	msg, err := SlackMessage(e, "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(msg)
	if strings.Contains(string(b), "<!channel>") || strings.Contains(string(b), `\u003c!channel`) {
		t.Fatalf("mention not escaped: %s", b)
	}
}

// A Slack webhook cannot take a click. Without the approvals relay the people
// who may approve must still hear about a held action, but the message must
// not show an Approve button that goes nowhere: it links to the console and
// names the command that answers.
func TestSlackApprovalWithoutRelayHasNoDeadButtons(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		if err := validateBlockKit(body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	e := testEvent()
	const command = "kestiro guard approvals approve apr_1"
	e.Fields = append(e.Fields, Field{Label: "To answer", Value: "In a terminal: " + command})
	s := &Slack{WebhookURL: srv.URL + "/services/T/B/X"}
	if _, err := s.Send(context.Background(), e); err != nil {
		t.Fatalf("the alert did not go out: %v", err)
	}
	for _, bad := range []string{SlackApprove, SlackDeny, SlackStop, "decision=approve", awsKey} {
		if strings.Contains(string(body), bad) {
			t.Errorf("the message has %q, which cannot work or must not be shown: %s", bad, body)
		}
	}
	for _, want := range []string{SlackOpen, "https://app.kestiro.io/approvals/apr_1", command} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the message lacks %q: %s", want, body)
		}
	}
}

func TestSlackErrorNeverContainsWebhookURL(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens: connection refused
	secretPath := "/services/T000/B000/SECRETPART"
	s := &Slack{WebhookURL: "http://" + addr + secretPath, Attempts: 1}
	_, err := s.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"})
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "SECRETPART") {
		t.Fatalf("error leaks the webhook URL: %v", err)
	}
}

// ---- Email ----

type smtpCapture struct {
	mu        sync.Mutex
	tlsAtMail bool
	authUser  string
	from      string
	rcpt      []string
	data      string
	// messages counts messages the server accepted.
	messages int
	// dropAfterData closes the connection right after accepting a message,
	// without answering QUIT.
	dropAfterData bool
	// breakTLS ends that many connections in the middle of the TLS handshake,
	// busyAuth answers that many sign-ins with "try again later", and refuse
	// is an address the server does not take.
	breakTLS, busyAuth int
	refuse             string
}

// less takes one from a counter and says whether there was one.
func (c *smtpCapture) less(n *int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if *n == 0 {
		return false
	}
	*n--
	return true
}

// fakeSMTP is a minimal ESMTP server with STARTTLS and AUTH PLAIN.
func fakeSMTP(t *testing.T, offerStartTLS bool) (addr string, cap *smtpCapture, roots *x509.CertPool) {
	t.Helper()
	cert, pool := selfSigned(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cap = &smtpCapture{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSMTP(c, cert, offerStartTLS, cap)
		}
	}()
	return ln.Addr().String(), cap, pool
}

func serveSMTP(conn net.Conn, cert tls.Certificate, offerStartTLS bool, cap *smtpCapture) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	w := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
	secure := false
	w("220 test.local ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch cmd {
		case "EHLO", "HELO":
			if offerStartTLS && !secure {
				w("250-test.local")
				w("250-STARTTLS")
				w("250 AUTH PLAIN")
			} else {
				w("250-test.local")
				w("250 AUTH PLAIN")
			}
		case "STARTTLS":
			w("220 ready")
			if cap.less(&cap.breakTLS) {
				return
			}
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tc.Handshake(); err != nil {
				return
			}
			conn = tc
			r = bufio.NewReader(conn)
			secure = true
		case "AUTH":
			if cap.less(&cap.busyAuth) {
				w("454 4.7.0 try again later")
				continue
			}
			parts := strings.Fields(line)
			raw, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
			f := strings.Split(string(raw), "\x00")
			cap.mu.Lock()
			if len(f) == 3 && f[2] == "s3cret-pass" {
				cap.authUser = f[1]
				cap.mu.Unlock()
				w("235 ok")
			} else {
				cap.mu.Unlock()
				w("535 bad credentials")
			}
		case "MAIL":
			cap.mu.Lock()
			cap.tlsAtMail = secure
			cap.from = line
			cap.mu.Unlock()
			w("250 ok")
		case "RCPT":
			if cap.refuse != "" && strings.Contains(line, cap.refuse) {
				w("550 5.1.1 no such user")
				continue
			}
			cap.mu.Lock()
			cap.rcpt = append(cap.rcpt, line)
			cap.mu.Unlock()
			w("250 ok")
		case "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			cap.mu.Lock()
			cap.data = b.String()
			cap.messages++
			drop := cap.dropAfterData
			cap.mu.Unlock()
			w("250 queued")
			if drop {
				return
			}
		case "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func splitHostPort(t *testing.T, addr string) (string, int) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

// decodeMessage returns the decoded text of every MIME part.
func decodeMessage(t *testing.T, raw string) (subject string, parts []string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	dec := new(mime.WordDecoder)
	subject, _ = dec.DecodeHeader(msg.Header.Get("Subject"))
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p) // multipart decodes quoted-printable
		parts = append(parts, string(b))
	}
	return subject, parts
}

func TestEmailRefusesServerWithoutStartTLS(t *testing.T) {
	addr, cap, pool := fakeSMTP(t, false)
	host, port := splitHostPort(t, addr)
	m := &Email{Host: host, Port: port, From: "kestiro@example.com", To: []string{"ops@example.com"},
		Username: "u", Password: "s3cret-pass", TLSConfig: &tls.Config{RootCAs: pool}, Backoff: noWait}
	n, err := m.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("want STARTTLS refusal, got %v", err)
	}
	if n != 1 {
		t.Fatalf("a refusal must not be retried, attempts=%d", n)
	}
	if cap.authUser != "" || cap.from != "" {
		t.Fatal("credentials or mail were sent without TLS")
	}
}

// A mail server that is busy or drops the line gets the alert a moment later;
// a wrong password or certificate is reported at once.
func TestEmailTriesAgainAfterABrokenConnection(t *testing.T) {
	addr, cap, pool := fakeSMTP(t, true)
	host, port := splitHostPort(t, addr)
	m := &Email{Host: host, Port: port, From: "kestiro@example.com", To: []string{"ops@example.com"},
		Username: "u", Password: "s3cret-pass", TLSConfig: &tls.Config{RootCAs: pool}, Attempts: 3, Backoff: noWait}
	cap.breakTLS, cap.busyAuth = 1, 1
	if n, err := m.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"}); err != nil || n != 3 || cap.messages != 1 {
		t.Fatalf("after %d attempts: %v, %d messages", n, err, cap.messages)
	}
	cap.breakTLS = 9
	if _, err := m.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"}); err == nil || IsPermanent(err) {
		t.Fatalf("a lost connection must be tried again later: %v", err)
	}
	cap.breakTLS = 0
	m.Password = "wrong"
	if n, err := m.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"}); !IsPermanent(err) || n != 1 {
		t.Fatalf("wrong password: %d attempts, %v", n, err)
	}
	m.Password, m.TLSConfig = "s3cret-pass", nil
	if n, err := m.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"}); !IsPermanent(err) || n != 1 || !strings.Contains(err.Error(), "certificate is not trusted") {
		t.Fatalf("unknown certificate: %d attempts, %v", n, err)
	}
}

// Someone who left must not keep a held action from everyone else.
func TestREQ_MON012_OneBadAddressDoesNotStopTheMail(t *testing.T) {
	addr, cap, pool := fakeSMTP(t, true)
	host, port := splitHostPort(t, addr)
	cap.refuse = "gone@example.com"
	m := &Email{Host: host, Port: port, From: "kestiro@example.com", To: []string{"gone@example.com", "ana@example.com"},
		TLSConfig: &tls.Config{RootCAs: pool}, Attempts: 3, Backoff: noWait}
	n, err := m.Send(context.Background(), Event{Type: EventGuardApprovalRequested, Title: "Approve or deny: Read a file", Recipients: []string{"ben@example.com"}})
	if cap.messages != 1 || len(cap.rcpt) != 2 || !strings.Contains(cap.rcpt[0], "ana@") || !strings.Contains(cap.rcpt[1], "ben@") {
		t.Fatalf("%d messages to %v", cap.messages, cap.rcpt)
	}
	if !IsPermanent(err) || n != 1 || redact.String(err.Error()) != "the mail server did not take g***@example.com (550 5.1.1 no such user). The others got it" {
		t.Fatalf("the bad address has to be named, and nobody gets the mail twice: %d, %v", n, err)
	}
	m.To = []string{"gone@example.com"}
	if _, err := m.Send(context.Background(), Event{Type: EventGuardBlocked, Title: "Blocked"}); !IsPermanent(err) || cap.messages != 1 || strings.Contains(err.Error(), "The others") {
		t.Fatalf("nobody took it: %v", err)
	}
}

func TestEmailHeaderInjectionRejected(t *testing.T) {
	tests := []struct {
		from string
		to   []string
	}{
		{"kestiro@example.com\r\nBcc: x@evil.example", []string{"ops@example.com"}},
		{"kestiro@example.com", []string{"ops@example.com\nBcc: x@evil.example"}},
		{"not an address", []string{"ops@example.com"}},
		{"kestiro@example.com", nil},
	}
	for _, tc := range tests {
		m := &Email{Host: "smtp.example.com", From: tc.from, To: tc.to}
		if err := m.Check(); err == nil {
			t.Errorf("Check(%q, %q) accepted a bad address", tc.from, tc.to)
		}
	}
	// A line break in the title must not create a header.
	m := &Email{Host: "smtp.example.com", From: "k@example.com", To: []string{"o@example.com"}}
	raw, err := m.Compose(Event{Type: EventGuardBlocked, Title: "x\r\nBcc: evil@example.com"}.Prepared(time.Now()), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := mail.ReadMessage(strings.NewReader(string(raw)))
	if msg.Header.Get("Bcc") != "" {
		t.Fatal("title injected a header")
	}
}

// ---- Acceptance: one alert reaches Slack, email and a webhook ----

func TestREQ_CON002_AlertReachesSlackEmailAndWebhook(t *testing.T) {
	ctx := context.Background()

	var slackBody []byte
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slackBody, _ = io.ReadAll(r.Body)
		// Answer like Slack does for a malformed message.
		if err := validateBlockKit(slackBody); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "invalid_blocks: "+err.Error())
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer slackSrv.Close()

	secret, _ := NewSecret()
	var hookBody []byte
	var hookHeader http.Header
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hookBody, _ = io.ReadAll(r.Body)
		hookHeader = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hookSrv.Close()

	smtpAddr, capt, pool := fakeSMTP(t, true)
	host, port := splitHostPort(t, smtpAddr)

	db, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	log := &DeliveryLog{DB: db.DB}

	relay := "https://relay.example.com"
	d := &Dispatcher{
		Channels: []Notifier{
			&Slack{WebhookURL: slackSrv.URL + "/services/T/B/X", RelayURL: relay},
			&Email{Host: host, Port: port, Username: "kestiro", Password: "s3cret-pass",
				From: "Kestiro <alerts@example.com>", To: []string{"ops@example.com"},
				TLSConfig: &tls.Config{RootCAs: pool}, RelayURL: relay},
			&Webhook{Label: "ops", URL: hookSrv.URL, Secret: secret},
		},
		Recorder: log,
	}
	results, err := d.Send(ctx, testEvent())
	if err != nil {
		t.Fatalf("Send: %v (%+v)", err, results)
	}
	for _, r := range results {
		if !r.OK || r.Attempts != 1 {
			t.Fatalf("channel %s: %+v", r.Channel, r)
		}
	}

	// Slack got a Block Kit message with approval buttons, redacted.
	if !strings.Contains(string(slackBody), `"blocks"`) || !strings.Contains(string(slackBody), relay+"/approvals/apr_1?decision=approve") {
		t.Fatalf("Slack body: %s", slackBody)
	}

	// Email went over STARTTLS with sign-in, and is redacted.
	capt.mu.Lock()
	if !capt.tlsAtMail || capt.authUser != "kestiro" || len(capt.rcpt) != 1 {
		t.Fatalf("email: tls=%v auth=%q rcpt=%v", capt.tlsAtMail, capt.authUser, capt.rcpt)
	}
	subject, parts := decodeMessage(t, capt.data)
	capt.mu.Unlock()
	if subject != "[High] KST-12: Agent wants to run a database migration" {
		t.Fatalf("subject = %q", subject)
	}
	if len(parts) != 2 || !strings.Contains(parts[0], "Approve: "+relay+"/approvals/apr_1?decision=approve") {
		t.Fatalf("email parts: %q", parts)
	}

	// Webhook verifies; a tampered copy fails.
	if err := Verify(secret, hookHeader, hookBody, time.Now(), 0); err != nil {
		t.Fatalf("webhook does not verify: %v", err)
	}
	tampered := strings.Replace(string(hookBody), "database", "Database", 1)
	if err := Verify(secret, hookHeader, []byte(tampered), time.Now(), 0); !errors.Is(err, ErrNoMatchingSig) {
		t.Fatalf("tampered webhook: %v", err)
	}
	var p Payload
	if err := json.Unmarshal(hookBody, &p); err != nil {
		t.Fatal(err)
	}
	if p.Type != EventGuardApprovalRequested || p.Data.Finding != "KST-12" || p.Data.Approval.ID != "apr_1" {
		t.Fatalf("payload: %+v", p)
	}

	// Nothing secret left the machine.
	for name, body := range map[string]string{"slack": string(slackBody), "email": capt.data, "webhook": string(hookBody)} {
		if strings.Contains(body, awsKey) || strings.Contains(body, "ghp_aaaa") {
			t.Errorf("%s received an unredacted secret", name)
		}
	}

	// Every delivery is in the log.
	rows, err := log.Recent(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("delivery log has %d rows, want 3", len(rows))
	}
}

func TestDispatcherReportsFailedChannelWithoutBlockingOthers(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer okSrv.Close()
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer badSrv.Close()
	secret, _ := NewSecret()
	d := &Dispatcher{Channels: []Notifier{
		&Webhook{Label: "good", URL: okSrv.URL, Secret: secret},
		&Webhook{Label: "bad", URL: badSrv.URL, Secret: secret},
	}}
	res, err := d.Send(context.Background(), Event{Type: EventGuardKillSwitch, Title: "All agents stopped"})
	if err == nil || !strings.Contains(err.Error(), "webhook:bad") {
		t.Fatalf("err = %v", err)
	}
	if !res[0].OK || res[1].OK {
		t.Fatalf("results: %+v", res)
	}
}

func TestEventValidation(t *testing.T) {
	tests := []struct {
		e       Event
		wantErr bool
	}{
		{Event{Type: EventGuardBlocked, Title: "x"}, false},
		{Event{Type: "", Title: "x"}, true},
		{Event{Type: "made.up", Title: "x"}, true},
		{Event{Type: EventGuardBlocked}, true},
		{Event{Type: EventGuardBlocked, Title: "x", Approval: &Approval{}}, true},
		{Event{Type: EventGuardBlocked, Title: "x", Approval: &Approval{ID: "../../admin"}}, true},
	}
	for i, tc := range tests {
		if err := tc.e.Validate(); (err != nil) != tc.wantErr {
			t.Errorf("%d: Validate() = %v, wantErr %v", i, err, tc.wantErr)
		}
	}
}

func TestPreparedRedactsEverything(t *testing.T) {
	e := Event{
		Type: EventGuardBlocked, Title: "key " + awsKey, Summary: awsKey,
		Fields: []Field{{Label: "k", Value: awsKey}},
		Link:   "https://user:pw@app.example.com/x?token=" + awsKey,
		Data:   map[string]any{"nested": map[string]any{"list": []any{awsKey}}, "s": []string{awsKey}},
	}.Prepared(time.Now())
	b, _ := json.Marshal(e)
	if strings.Contains(string(b), awsKey) || strings.Contains(string(b), "user:pw") {
		t.Fatalf("not redacted: %s", b)
	}
	if e.ID == "" || e.Time.IsZero() {
		t.Fatal("defaults not filled")
	}
}

func TestConfigChannels(t *testing.T) {
	env := map[string]string{"SLACK_URL": "https://hooks.slack.com/services/T/B/X", "HOOK_SECRET": mustSecret(t), "SMTP_PW": "pw"}
	getenv := func(k string) string { return env[k] }
	tests := []struct {
		name    string
		cfg     Config
		want    []string
		wantErr bool
	}{
		{"all three", Config{
			RelayURL: "https://relay.example.com",
			Slack:    &SlackConfig{WebhookURLEnv: "SLACK_URL"},
			Email:    &EmailConfig{Host: "smtp.example.com", Username: "u", PasswordEnv: "SMTP_PW", From: "a@example.com", To: []string{"b@example.com"}},
			Webhooks: []WebhookConfig{{Label: "siem", URL: "https://siem.example.com/in", SecretEnv: "HOOK_SECRET", Events: []string{"guard.*"}}},
		}, []string{"slack", "email", "webhook:siem"}, false},
		{"missing env", Config{Slack: &SlackConfig{WebhookURLEnv: "NOPE"}}, nil, true},
		{"plain http webhook", Config{Webhooks: []WebhookConfig{{URL: "http://siem.example.com", SecretEnv: "HOOK_SECRET"}}}, nil, true},
		{"unknown event", Config{Webhooks: []WebhookConfig{{URL: "https://siem.example.com", SecretEnv: "HOOK_SECRET", Events: []string{"nope"}}}}, nil, true},
		{"duplicate label", Config{Webhooks: []WebhookConfig{
			{Label: "a", URL: "https://x.example.com", SecretEnv: "HOOK_SECRET"},
			{Label: "a", URL: "https://y.example.com", SecretEnv: "HOOK_SECRET"}}}, []string{"webhook:a"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			chs, err := tc.cfg.Channels(getenv)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v", err)
			}
			var names []string
			for _, c := range chs {
				names = append(names, c.Name())
			}
			if strings.Join(names, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("channels = %v, want %v", names, tc.want)
			}
		})
	}
}

func mustSecret(t *testing.T) string {
	s, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
