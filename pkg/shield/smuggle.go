// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"sync"
)

// The Go HTTP server already refuses most smuggling shapes (several
// different Content-Length values, transfer codings other than chunked)
// and quietly drops Content-Length when a chunked body is sent. Those
// requests never reach a handler, so the proxy reads the raw bytes of each
// connection itself, frames requests the same way the server does, and
// records what it saw: ambiguous requests are reported to the handler, and
// refused ones are reported through OnMalformed.

const (
	maxHeadBytes = 1 << 20
	maxChunkLine = 4096
	// maxQueuedHead bounds the framing reports waiting for their handler.
	// The server reads at most 4 KiB ahead, which holds about 230 of the
	// smallest possible requests; the cap must stay above that, or a
	// smuggling attempt placed after enough pipelined requests would be
	// framed but never reported.
	maxQueuedHead = 1024
)

type frameState int

const (
	stHead frameState = iota
	stFixed
	stChunkSize
	stChunkData
	stChunkCRLF
	stTrailer
	stBroken
)

type headInfo struct {
	problems []string
}

// framer follows HTTP/1.1 request framing on a byte stream.
type framer struct {
	state     frameState
	head      []byte
	remaining int64
	line      []byte
	queue     []headInfo
	malformed []string // problems that make the server refuse the request
}

// halt stops following the connection and frees the buffers (the parser
// stays stopped for the life of the connection).
func (f *framer) halt() {
	f.state = stBroken
	f.head, f.line = nil, nil
}

func (f *framer) feed(b []byte) {
	defer func() {
		if f.state == stBroken && (f.head != nil || f.line != nil) {
			f.halt() // do not keep up to 1 MiB per connection after giving up
		}
	}()
	for len(b) > 0 && f.state != stBroken {
		switch f.state {
		case stHead:
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				f.head = append(f.head, b...)
				b = nil
			} else {
				f.head = append(f.head, b[:i+1]...)
				b = b[i+1:]
			}
			if len(f.head) > maxHeadBytes {
				f.state = stBroken
				return
			}
			// Skip blank lines before a request line.
			if len(bytes.TrimRight(f.head, "\r\n")) == 0 && bytes.HasSuffix(f.head, []byte("\n")) {
				f.head = f.head[:0]
				continue
			}
			if bytes.HasSuffix(f.head, []byte("\n\r\n")) || bytes.HasSuffix(f.head, []byte("\n\n")) {
				f.endHead()
			}
		case stFixed:
			n := int64(len(b))
			if n > f.remaining {
				n = f.remaining
			}
			f.remaining -= n
			b = b[n:]
			if f.remaining == 0 {
				f.state = stHead
			}
		case stChunkSize, stTrailer:
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				f.line = append(f.line, b...)
				b = nil
				if len(f.line) > maxChunkLine {
					f.state = stBroken
				}
				continue
			}
			f.line = append(f.line, b[:i]...)
			b = b[i+1:]
			line := strings.TrimRight(string(f.line), "\r")
			f.line = f.line[:0]
			if f.state == stTrailer {
				if line == "" {
					f.state = stHead
				}
				continue
			}
			if j := strings.IndexByte(line, ';'); j >= 0 {
				line = line[:j]
			}
			size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
			if err != nil || size < 0 {
				f.state = stBroken
				continue
			}
			if size == 0 {
				f.state = stTrailer
			} else {
				f.remaining = size
				f.state = stChunkData
			}
		case stChunkData:
			n := int64(len(b))
			if n > f.remaining {
				n = f.remaining
			}
			f.remaining -= n
			b = b[n:]
			if f.remaining == 0 {
				f.state = stChunkCRLF
				f.line = f.line[:0]
			}
		case stChunkCRLF:
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				f.line = append(f.line, b...)
				b = nil
				if len(f.line) > 2 {
					f.state = stBroken
				}
				continue
			}
			b = b[i+1:]
			f.line = f.line[:0]
			f.state = stChunkSize
		}
	}
}

// endHead parses a complete request head and sets up body framing.
func (f *framer) endHead() {
	raw := string(f.head)
	f.head = f.head[:0]
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		f.state = stBroken
		return
	}
	reqLine := lines[0]
	parts := strings.Fields(reqLine)
	proto := ""
	if len(parts) == 3 {
		proto = parts[2]
	}
	var problems, refused []string
	var cls, tes []string
	for _, l := range lines[1:] {
		if l == "" {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			problems = append(problems, "a header line is folded onto the previous one")
			continue
		}
		colon := strings.IndexByte(l, ':')
		if colon <= 0 {
			refused = append(refused, "a header line has no name")
			continue
		}
		name := l[:colon]
		if strings.TrimRight(name, " \t") != name {
			refused = append(refused, "space before the colon in header "+strconv.Quote(strings.TrimSpace(name)))
			name = strings.TrimSpace(name)
		}
		val := strings.TrimSpace(l[colon+1:])
		switch strings.ToLower(name) {
		case "content-length":
			cls = append(cls, val)
		case "transfer-encoding":
			tes = append(tes, val)
		}
	}
	chunked := false
	if len(tes) > 0 {
		if proto == "HTTP/1.0" {
			// The Go server ignores Transfer-Encoding on HTTP/1.0 requests
			// and frames the body by Content-Length; follow it, or the
			// parser loses step with the connection and stops reporting.
			problems = append(problems, "Transfer-Encoding on an HTTP/1.0 request")
		} else if len(tes) > 1 {
			refused = append(refused, "more than one Transfer-Encoding header")
		} else if !strings.EqualFold(tes[0], "chunked") {
			refused = append(refused, "Transfer-Encoding "+strconv.Quote(tes[0])+" (only chunked is allowed)")
		} else {
			chunked = true
		}
		if len(cls) > 0 {
			problems = append(problems, "both Content-Length and Transfer-Encoding are set")
		}
	}
	var length int64 = -1
	for _, v := range cls {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || strings.TrimLeft(v, "0123456789") != "" {
			refused = append(refused, "Content-Length "+strconv.Quote(v)+" is not a number")
			continue
		}
		if length >= 0 && n != length {
			refused = append(refused, "different Content-Length values")
		}
		length = n
	}
	if len(refused) > 0 {
		f.malformed = append(f.malformed, refused...)
		f.state = stBroken // the server closes the connection after refusing
		return
	}
	if len(f.queue) < maxQueuedHead {
		f.queue = append(f.queue, headInfo{problems: problems})
	}
	switch {
	case chunked:
		f.state = stChunkSize
	case length > 0:
		f.remaining = length
		f.state = stFixed
	default:
		f.state = stHead
	}
}

// sniffConn records the framing of every request read from a connection.
type sniffConn struct {
	net.Conn
	mu          sync.Mutex
	f           framer
	onMalformed func(remote string, problems []string)
	// isTLS is set when the wrapped connection is TLS. The HTTP server cannot
	// see that through the wrapper (it leaves Request.TLS nil), so the proxy
	// asks connTLS instead.
	isTLS bool
}

func (c *sniffConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.mu.Lock()
		c.f.feed(b[:n])
		bad := c.f.malformed
		c.f.malformed = nil
		c.mu.Unlock()
		if len(bad) > 0 && c.onMalformed != nil {
			c.onMalformed(c.Conn.RemoteAddr().String(), bad)
		}
	}
	return n, err
}

// stop ends framing on a connection that switched protocols (for example
// to WebSocket): what follows is no longer HTTP, and parsing it as request
// heads would only pile up memory until the parser gave up.
func (c *sniffConn) stop() {
	c.mu.Lock()
	c.f.halt()
	c.mu.Unlock()
}

// stopFraming stops the parser of the connection a request arrived on.
func stopFraming(ctx context.Context) {
	if sc, ok := ctx.Value(connKey{}).(*sniffConn); ok {
		sc.stop()
	}
}

// next pops the framing report of the oldest request not yet handled.
func (c *sniffConn) next() ([]string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.f.queue) == 0 {
		return nil, false
	}
	h := c.f.queue[0]
	c.f.queue = c.f.queue[1:]
	return h.problems, true
}

type connKey struct{}

// sniffListener wraps accepted connections in sniffConn. With a TLS
// config, the TLS layer is inside the wrapper so the parser sees plain
// HTTP; the server then speaks HTTP/1.1 only, which suits a filtering proxy.
type sniffListener struct {
	net.Listener
	tls         *tls.Config
	onMalformed func(remote string, problems []string)
}

func (l *sniffListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.tls != nil {
		c = tls.Server(c, l.tls)
	}
	return &sniffConn{Conn: c, onMalformed: l.onMalformed, isTLS: l.tls != nil}, nil
}

// connContext attaches the sniffing connection to each request context.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if sc, ok := c.(*sniffConn); ok {
		return context.WithValue(ctx, connKey{}, sc)
	}
	return ctx
}

// connTLS reports whether the request arrived over TLS on a proxy
// connection (Request.TLS stays nil behind the framing wrapper).
func connTLS(ctx context.Context) bool {
	sc, ok := ctx.Value(connKey{}).(*sniffConn)
	return ok && sc.isTLS
}

// framingProblems returns what the connection parser saw for this request.
func framingProblems(ctx context.Context) []string {
	sc, ok := ctx.Value(connKey{}).(*sniffConn)
	if !ok {
		return nil
	}
	p, _ := sc.next()
	return p
}
