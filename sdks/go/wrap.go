// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package protect

import (
	"context"
	"errors"
	htmltemplate "html/template"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"text/template"
)

// Command is exec.CommandContext with a check. A blocked command has its
// Err field set, so Run and Start return *Blocked and nothing starts.
func (p *Protector) Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	if err := p.Check(ctx, Call{Kind: CallShell, Args: append([]string{name}, args...), Platform: runtime.GOOS}); err != nil {
		c.Err = err
	}
	return c
}

// OpenFile is os.OpenFile with a check.
func (p *Protector) OpenFile(ctx context.Context, name string, flag int, perm fs.FileMode) (*os.File, error) {
	if err := p.Check(ctx, Call{Kind: CallFile, Text: name}); err != nil {
		return nil, err
	}
	return os.OpenFile(name, flag, perm)
}

// ReadFile is os.ReadFile with a check.
func (p *Protector) ReadFile(ctx context.Context, name string) ([]byte, error) {
	if err := p.Check(ctx, Call{Kind: CallFile, Text: name}); err != nil {
		return nil, err
	}
	return os.ReadFile(name)
}

// WriteFile is os.WriteFile with a check.
func (p *Protector) WriteFile(ctx context.Context, name string, data []byte, perm fs.FileMode) error {
	if err := p.Check(ctx, Call{Kind: CallFile, Text: name}); err != nil {
		return err
	}
	return os.WriteFile(name, data, perm)
}

// Remove is os.Remove with a check.
func (p *Protector) Remove(ctx context.Context, name string) error {
	if err := p.Check(ctx, Call{Kind: CallFile, Text: name}); err != nil {
		return err
	}
	return os.Remove(name)
}

// ParseText parses a text/template source after a check.
func (p *Protector) ParseText(ctx context.Context, name, source string) (*template.Template, error) {
	if err := p.Check(ctx, Call{Kind: CallTemplate, Text: source}); err != nil {
		return nil, err
	}
	return template.New(name).Parse(source)
}

// ParseHTML parses an html/template source after a check.
func (p *Protector) ParseHTML(ctx context.Context, name, source string) (*htmltemplate.Template, error) {
	if err := p.Check(ctx, Call{Kind: CallTemplate, Text: source}); err != nil {
		return nil, err
	}
	return htmltemplate.New(name).Parse(source)
}

// Transport checks every outgoing request and every redirect. It also
// checks the address a name really points to, at the moment of connecting,
// so a public name that points inside is stopped too.
func (p *Protector) Transport(base *http.Transport) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport.(*http.Transport)
	}
	t := base.Clone()
	dial := t.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if u, ok := ctx.Value(outgoingKey{}).(string); ok {
			if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
				if err := p.Check(ctx, Call{Kind: CallWeb, Text: u, Resolved: []string{a.IP.String()}}); err != nil {
					_ = c.Close()
					return nil, err
				}
			}
		}
		return c, nil
	}
	return &roundTripper{p, t}
}

type outgoingKey struct{}

type roundTripper struct {
	p *Protector
	t *http.Transport
}

func (r *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL.String()
	if err := r.p.Check(req.Context(), Call{Kind: CallWeb, Text: u}); err != nil {
		return nil, err
	}
	res, err := r.t.RoundTrip(req.WithContext(context.WithValue(req.Context(), outgoingKey{}, u)))
	if err == nil && res.StatusCode >= 300 && res.StatusCode < 400 {
		if rq := RequestFrom(req.Context()); rq != nil {
			// The next address comes from the server the request chose.
			if loc, e := res.Location(); e == nil && r.p.chosen(rq, req.URL.Hostname()) {
				rq.add(Input{Where: "redirect", Name: "location", Value: loc.String()})
			}
		}
	}
	return res, err
}

// chosen reports whether a request value named the host.
func (p *Protector) chosen(rq *Request, host string) bool {
	h := asciiLower(host)
	for _, in := range rq.inputs() {
		if hostFrom(asciiLower(in.Value), h) {
			return true
		}
	}
	return false
}

// IsBlocked returns the event of a blocked call, or nil.
func IsBlocked(err error) *Blocked {
	var b *Blocked
	if errors.As(err, &b) {
		return b
	}
	return nil
}
