// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// TLSMode selects how the mail connection is protected.
type TLSMode string

const (
	// TLSStartTLS connects in plain text and upgrades with STARTTLS before
	// anything else is sent. Kestiro refuses to send if the server does not
	// offer STARTTLS. Usual port 587.
	TLSStartTLS TLSMode = "starttls"
	// TLSImplicit opens a TLS connection straight away. Usual port 465.
	TLSImplicit TLSMode = "tls"
)

// Email sends alerts through an SMTP server.
type Email struct {
	Host     string
	Port     int // default 587 (STARTTLS) or 465 (implicit TLS)
	Username string
	// Password is a secret; it is only sent after TLS is up.
	Password string
	From     string
	To       []string
	Mode     TLSMode // default TLSStartTLS
	// TLSConfig overrides certificate checks (tests, private CAs). Nil means
	// the system roots and the configured Host as server name.
	TLSConfig *tls.Config
	// RelayURL, when set, turns approval requests into Approve/Deny links.
	RelayURL string
	// LocalName is the name sent in EHLO (default "localhost").
	LocalName string
	Timeout   time.Duration
	Attempts  int
	Backoff   func(attempt int) time.Duration
	Now       func() time.Time
}

// Name implements Notifier.
func (m *Email) Name() string { return "email" }

func (m *Email) mode() TLSMode {
	if m.Mode == "" {
		return TLSStartTLS
	}
	return m.Mode
}

func (m *Email) port() int {
	if m.Port > 0 {
		return m.Port
	}
	if m.mode() == TLSImplicit {
		return 465
	}
	return 587
}

// Check validates the configuration without connecting.
func (m *Email) Check() error {
	if strings.TrimSpace(m.Host) == "" {
		return errors.New("mail server host is not set")
	}
	if strings.ContainsAny(m.Host, "\r\n /") {
		return errors.New("mail server host is not valid")
	}
	if mo := m.mode(); mo != TLSStartTLS && mo != TLSImplicit {
		return fmt.Errorf("mail security %q is not supported (use starttls or tls)", mo)
	}
	if _, err := parseAddr(m.From); err != nil {
		return fmt.Errorf("sender address: %w", err)
	}
	if len(m.To) == 0 {
		return errors.New("no recipients set")
	}
	for _, t := range m.To {
		if _, err := parseAddr(t); err != nil {
			return fmt.Errorf("recipient address: %w", err)
		}
	}
	if m.Username != "" && m.Password == "" {
		return errors.New("mail user name is set but the password is empty")
	}
	if m.RelayURL != "" {
		if _, err := checkEndpoint(m.RelayURL, "phone and Slack approvals address (relay_url)"); err != nil {
			return err
		}
	}
	return nil
}

func parseAddr(s string) (*mail.Address, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("address contains a line break")
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return nil, fmt.Errorf("%q is not a valid email address", s)
	}
	return a, nil
}

// Send implements Notifier.
func (m *Email) Send(ctx context.Context, e Event) (int, error) {
	if err := m.Check(); err != nil {
		return 0, err
	}
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	if len(e.Recipients) > 0 {
		cp := *m
		cp.To = withRecipients(m.To, e.Recipients)
		m = &cp
	}
	e = e.Prepared(now())
	msg, err := m.Compose(e, now())
	if err != nil {
		return 0, err
	}
	p := retryPolicy{Attempts: m.Attempts, Backoff: m.Backoff}
	return p.do(ctx, func(int) error { return m.deliver(ctx, msg) })
}

// withRecipients adds the valid addresses in more that to does not have.
func withRecipients(to, more []string) []string {
	out := append([]string{}, to...)
	have := map[string]bool{}
	for _, t := range to {
		if a, err := parseAddr(t); err == nil {
			have[strings.ToLower(a.Address)] = true
		}
	}
	for _, t := range more {
		a, err := parseAddr(t)
		if err != nil || have[strings.ToLower(a.Address)] {
			continue
		}
		have[strings.ToLower(a.Address)] = true
		out = append(out, t)
	}
	return out
}

// smtpError marks a permanent 5xx answer from the server.
type smtpError struct{ err error }

func (e *smtpError) Error() string { return "mail server refused the message: " + e.err.Error() }
func (e *smtpError) Unwrap() error { return errPermanent }

func classify(err error) error {
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 {
		return &smtpError{err: te}
	}
	return err
}

func (m *Email) deliver(ctx context.Context, msg []byte) (err error) {
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	addr := net.JoinHostPort(m.Host, strconv.Itoa(m.port()))
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return unreachable("the mail server "+addr, err)
	}
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	tlsCfg := m.tlsConfig()
	if m.mode() == TLSImplicit {
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return m.tlsFailed(err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("talk to mail server: %w", err)
	}
	defer c.Close()
	local := m.LocalName
	if local == "" {
		local = "localhost"
	}
	if err := c.Hello(local); err != nil {
		return classify(fmt.Errorf("greet mail server: %w", err))
	}
	if m.mode() == TLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return permanent("the mail server does not offer STARTTLS, so Kestiro will not send mail over it in plain text")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return m.tlsFailed(err)
		}
	}
	if m.Username != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return permanent("the mail server does not accept sign-in")
		}
		if err := c.Auth(smtp.PlainAuth("", m.Username, m.Password, m.Host)); err != nil {
			return signInFailed(err)
		}
	}
	from, _ := parseAddr(m.From)
	if err := c.Mail(from.Address); err != nil {
		return classify(fmt.Errorf("sender refused: %w", err))
	}
	// One address that the server does not take must not keep the alert from
	// everyone else.
	var refused []string
	var why error
	for _, t := range m.To {
		a, _ := parseAddr(t)
		if err := c.Rcpt(a.Address); err != nil {
			var te *textproto.Error
			if !errors.As(err, &te) {
				return fmt.Errorf("the connection to the mail server ended: %w", err)
			}
			refused = append(refused, shortAddr(a.Address)+fmt.Sprintf(" (%d %s)", te.Code, oneLine(te.Msg)))
			if why == nil || te.Code < 500 {
				why = fmt.Errorf("recipient refused: %w", err)
			}
		}
	}
	if len(refused) == len(m.To) {
		return classify(why)
	}
	w, err := c.Data()
	if err != nil {
		return classify(fmt.Errorf("start message: %w", err))
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("write message: %w", err)
	}
	if err := w.Close(); err != nil {
		return classify(fmt.Errorf("finish message: %w", err))
	}
	// The server has accepted the message. A failed QUIT (for example the
	// server hanging up first) must not count as a failed delivery, or the
	// retry would send the alert a second time.
	_ = c.Quit()
	if len(refused) > 0 {
		return permanent("the mail server did not take %s. The others got it", strings.Join(refused, ", "))
	}
	return nil
}

// shortAddr names an address so that the person who set it knows which one is
// meant. Whole addresses are taken out of messages.
func shortAddr(a string) string {
	name, host, _ := strings.Cut(a, "@")
	return string([]rune(name)[:1]) + "***@" + host
}

// signInFailed tells a clear no from a server that was busy or a connection
// that ended: only the no is final.
func signInFailed(err error) error {
	var te *textproto.Error
	var ne net.Error
	if errors.As(err, &te) && te.Code < 500 || errors.As(err, &ne) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("signing in to the mail server did not work: %w", err)
	}
	return permanent("mail server sign-in failed")
}

// tlsFailed says why TLS did not work. A certificate that is wrong stays
// wrong until someone changes it; a lost connection is tried again.
func (m *Email) tlsFailed(err error) error {
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var record tls.RecordHeaderError
	if errors.As(err, &cert) || errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &record) {
		return permanent("the mail server %s cannot be used: %s", m.Host, whyUnreachable(err))
	}
	return unreachable("the mail server "+net.JoinHostPort(m.Host, strconv.Itoa(m.port())), err)
}

func (m *Email) tlsConfig() *tls.Config {
	if m.TLSConfig != nil {
		c := m.TLSConfig.Clone()
		if c.ServerName == "" {
			c.ServerName = m.Host
		}
		if c.MinVersion == 0 {
			c.MinVersion = tls.VersionTLS12
		}
		return c
	}
	return &tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12}
}

// Compose builds the RFC 5322 message (multipart text and HTML) for a
// prepared event.
func (m *Email) Compose(e Event, now time.Time) ([]byte, error) {
	from, err := parseAddr(m.From)
	if err != nil {
		return nil, err
	}
	var to []string
	for _, t := range m.To {
		a, err := parseAddr(t)
		if err != nil {
			return nil, err
		}
		to = append(to, a.String())
	}
	subject := e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		subject = lbl + ": " + subject
	}
	if sev := SeverityText(e.Severity); sev != "" {
		subject = "[" + sev + "] " + subject
	}
	var approve, deny, stop string
	if m.RelayURL != "" {
		// Without a relay the message links to the console and says how to
		// answer in a terminal.
		if approve, deny, stop, err = ApprovalLinks(m.RelayURL, e.Approval); err != nil {
			return nil, err
		}
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	hdr := func(k, v string) { fmt.Fprintf(&buf, "%s: %s\r\n", k, v) }
	hdr("From", from.String())
	hdr("To", strings.Join(to, ",\r\n ")) // one address per line keeps long lists within 998 octets
	hdr("Subject", encodeSubject(oneLine(subject)))
	hdr("Date", now.UTC().Format(time.RFC1123Z))
	hdr("Message-ID", "<"+headerToken(e.ID)+"."+strconv.FormatInt(now.UnixNano(), 36)+"@kestiro.local>")
	hdr("MIME-Version", "1.0")
	hdr("Auto-Submitted", "auto-generated")
	hdr("X-Kestiro-Event", headerToken(e.Type))
	hdr("Content-Type", "multipart/alternative; boundary="+mw.Boundary())
	buf.WriteString("\r\n")

	plain := emailText(e, approve, deny, stop)
	rich := emailHTML(e, approve, deny, stop)
	for _, part := range []struct{ ctype, body string }{
		{"text/plain; charset=utf-8", plain},
		{"text/html; charset=utf-8", rich},
	} {
		pw, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.ctype},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, fmt.Errorf("compose email: %w", err)
		}
		qp := quotedprintable.NewWriter(pw)
		if _, err := io.WriteString(qp, part.body); err != nil {
			return nil, fmt.Errorf("compose email: %w", err)
		}
		if err := qp.Close(); err != nil {
			return nil, fmt.Errorf("compose email: %w", err)
		}
	}
	if err := mw.Close(); err != nil {
		return nil, fmt.Errorf("compose email: %w", err)
	}
	return buf.Bytes(), nil
}

// headerToken keeps only letters, digits, '.', '_' and '-' so a caller-set
// event type or id can never break a header line and add headers (such as
// Bcc) of its own. Channels may be used without the Dispatcher's checks.
func headerToken(s string) string {
	b := []byte(s)
	for i, c := range b {
		ok := c == '.' || c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !ok {
			b[i] = '-'
		}
	}
	if len(b) > 128 {
		b = b[:128]
	}
	if len(b) == 0 {
		return "none"
	}
	return string(b)
}

// encodeSubject MIME-encodes a subject and folds it between encoded words so
// no header line exceeds the RFC 5322 limit (998 octets; 78 recommended).
// Plain ASCII subjects are left as they are.
func encodeSubject(s string) string {
	enc := mime.QEncoding.Encode("utf-8", s)
	if enc == s {
		if len(s) > 900 {
			s = s[:900]
		}
		return s
	}
	// The encoder splits long text into encoded words separated by single
	// spaces; whitespace between encoded words is not part of the text, so
	// each space can become a fold.
	return strings.ReplaceAll(enc, "?= =?", "?=\r\n =?")
}

func emailText(e Event, approve, deny, stop string) string {
	var b strings.Builder
	title := e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		title = lbl + ": " + title
	}
	b.WriteString(title + "\r\n\r\n")
	if e.Summary != "" {
		b.WriteString(e.Summary + "\r\n\r\n")
	}
	if sev := SeverityText(e.Severity); sev != "" {
		b.WriteString("Severity: " + sev + "\r\n")
	}
	for _, f := range e.Fields {
		b.WriteString(f.Label + ": " + f.Value + "\r\n")
	}
	if approve != "" {
		b.WriteString("\r\nApprove: " + approve + "\r\nDeny: " + deny + "\r\n")
		if stop != "" {
			b.WriteString("Stop agents: " + stop + "\r\n")
		}
		if e.Approval != nil && !e.Approval.ExpiresAt.IsZero() {
			b.WriteString("No answer by " + e.Approval.ExpiresAt.UTC().Format("2 Jan 2006 15:04 UTC") + " means deny.\r\n")
		}
	}
	if e.Link != "" {
		b.WriteString("\r\nOpen in Kestiro: " + e.Link + "\r\n")
	}
	b.WriteString("\r\nSent by Kestiro " + core.Version + " at " + e.Time.UTC().Format("2 Jan 2006 15:04 UTC") + ".\r\n")
	return b.String()
}

func emailHTML(e Event, approve, deny, stop string) string {
	esc := html.EscapeString
	var b strings.Builder
	title := e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		title = lbl + ": " + title
	}
	b.WriteString(`<!doctype html><html><body style="font-family:'Instrument Sans',Arial,sans-serif;color:#0f172a">`)
	b.WriteString("<h2>" + esc(title) + "</h2>")
	if e.Summary != "" {
		b.WriteString("<p>" + strings.ReplaceAll(esc(e.Summary), "\n", "<br>") + "</p>")
	}
	if sev := SeverityText(e.Severity); sev != "" || len(e.Fields) > 0 {
		b.WriteString(`<table cellpadding="4">`)
		if sev != "" {
			b.WriteString("<tr><th align=\"left\">Severity</th><td>" + esc(sev) + "</td></tr>")
		}
		for _, f := range e.Fields {
			b.WriteString("<tr><th align=\"left\">" + esc(f.Label) + "</th><td>" + esc(f.Value) + "</td></tr>")
		}
		b.WriteString("</table>")
	}
	if approve != "" {
		b.WriteString(`<p><a href="` + esc(approve) + `">Approve</a> &nbsp; <a href="` + esc(deny) + `">Deny</a>`)
		if stop != "" {
			b.WriteString(` &nbsp; <a href="` + esc(stop) + `">Stop agents</a>`)
		}
		b.WriteString("</p>")
		if e.Approval != nil && !e.Approval.ExpiresAt.IsZero() {
			b.WriteString("<p>No answer by " + esc(e.Approval.ExpiresAt.UTC().Format("2 Jan 2006 15:04 UTC")) + " means deny.</p>")
		}
	}
	if e.Link != "" {
		b.WriteString(`<p><a href="` + esc(e.Link) + `">Open in Kestiro</a></p>`)
	}
	b.WriteString("<p style=\"color:#64748b;font-size:12px\">Sent by Kestiro " + esc(core.Version) + ".</p></body></html>")
	return b.String()
}
