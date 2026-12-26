// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package tunnel carries network connections and command output between a
// container that has no network at all and the Kestiro process that started
// it, over the container's standard input and output.
//
// The container keeps `--network none`: no interface, no DNS and no gateway.
// A small helper inside it (kestiro-net) listens on 127.0.0.1 and passes each
// connection through this tunnel to Kestiro's own allow-list proxy, which runs
// in the Kestiro process. That works the same way with Docker, Podman and
// gVisor on Windows, macOS and Linux, needs no extra container network, and
// ends when either side goes away.
//
// Everything that comes out of the container is untrusted. Frames are bounded,
// each connection has a receive window, and a peer that breaks the rules ends
// the tunnel. The host decides where a connection may go; the container only
// asks.
package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Frame types.
const (
	frameOpen   = 1 // container to host: a new connection
	frameData   = 2
	frameEOF    = 3 // no more data from the sender
	frameReset  = 4 // the sender will not read any more
	frameWindow = 5 // the sender consumed n bytes

	frameReady  = 10 // container to host: the helper is listening
	frameRun    = 11 // host to container: run a command (JSON)
	frameStdout = 12
	frameStderr = 13
	frameExit   = 14 // container to host: the command ended (JSON)
)

const (
	maxFrame   = 32 << 10
	maxControl = 24 << 20 // host to container only
	window     = 256 << 10
	// maxActive bounds the connections one container may have open at once.
	maxActive = 512
)

// ErrClosed is returned once the tunnel has ended.
var ErrClosed = errors.New("the connection to the container ended")

var errProtocol = errors.New("the container broke the tunnel rules")

type mux struct {
	w   io.Writer
	wmu sync.Mutex

	mu      sync.Mutex
	conns   map[uint32]*conn
	next    uint32
	active  int
	err     error
	done    chan struct{}
	maxCtl  int
	onOpen  func(net.Conn) // nil refuses every connection
	control func(kind byte, p []byte) error
}

func newMux(w io.Writer, maxCtl int) *mux {
	return &mux{w: w, conns: map[uint32]*conn{}, done: make(chan struct{}), maxCtl: maxCtl}
}

func (m *mux) send(kind byte, id uint32, p []byte) error {
	var h [9]byte
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:], id)
	binary.BigEndian.PutUint32(h[5:], uint32(len(p)))
	m.wmu.Lock()
	defer m.wmu.Unlock()
	select {
	case <-m.done:
		return ErrClosed
	default:
	}
	if _, err := m.w.Write(append(h[:], p...)); err != nil {
		m.fail(err)
		return ErrClosed
	}
	return nil
}

// fail ends the tunnel and every connection in it.
func (m *mux) fail(err error) {
	m.mu.Lock()
	if m.err != nil {
		m.mu.Unlock()
		return
	}
	if err == nil {
		err = ErrClosed
	}
	m.err = err
	close(m.done)
	conns := m.conns
	m.conns = map[uint32]*conn{}
	m.mu.Unlock()
	for _, c := range conns {
		c.kill()
	}
}

// loop reads frames until the peer goes away. It never writes, so two peers
// can never wait for each other.
func (m *mux) loop(r io.Reader) error {
	var h [9]byte
	for {
		if _, err := io.ReadFull(r, h[:]); err != nil {
			if errors.Is(err, io.EOF) {
				err = ErrClosed
			}
			m.fail(err)
			return err
		}
		kind, id, n := h[0], binary.BigEndian.Uint32(h[1:]), int(binary.BigEndian.Uint32(h[5:]))
		limit := maxFrame
		if kind >= frameReady && m.maxCtl > limit {
			limit = m.maxCtl
		}
		if n < 0 || n > limit {
			m.fail(errProtocol)
			return errProtocol
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			m.fail(err)
			return err
		}
		if err := m.dispatch(kind, id, p); err != nil {
			m.fail(err)
			return err
		}
	}
}

func (m *mux) dispatch(kind byte, id uint32, p []byte) error {
	if kind >= frameReady {
		if m.control == nil {
			return errProtocol
		}
		return m.control(kind, p)
	}
	m.mu.Lock()
	c := m.conns[id]
	if kind == frameOpen {
		if m.onOpen == nil || c != nil || id == 0 || m.active >= maxActive {
			m.mu.Unlock()
			return errProtocol
		}
		c = newConn(m, id)
		m.conns[id] = c
		m.active++
		open := m.onOpen
		m.mu.Unlock()
		go func() {
			defer func() {
				c.Close()
				m.mu.Lock()
				m.active--
				m.mu.Unlock()
			}()
			open(c)
		}()
		return nil
	}
	m.mu.Unlock()
	if c == nil {
		return nil // a connection this side already closed
	}
	switch kind {
	case frameData:
		return c.deliver(p)
	case frameEOF:
		c.finish(false)
	case frameReset:
		c.finish(true)
	case frameWindow:
		if len(p) != 4 {
			return errProtocol
		}
		c.grant(int(binary.BigEndian.Uint32(p)))
	default:
		return errProtocol
	}
	return nil
}

// open starts a connection to the other side.
func (m *mux) open() (*conn, error) {
	m.mu.Lock()
	if m.err != nil {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	m.next++
	c := newConn(m, m.next)
	m.conns[c.id] = c
	m.mu.Unlock()
	if err := m.send(frameOpen, c.id, nil); err != nil {
		return nil, err
	}
	return c, nil
}

// conn is one connection inside the tunnel. It implements net.Conn.
type conn struct {
	m  *mux
	id uint32

	mu      sync.Mutex
	cond    *sync.Cond
	buf     []byte
	unacked int
	credit  int
	eof     bool // the peer sent everything
	reset   bool // the peer stopped reading, or the tunnel ended
	sentEOF bool
	closed  bool
	readBy  time.Time
	writeBy time.Time
}

func newConn(m *mux, id uint32) *conn {
	c := &conn{m: m, id: id, credit: window}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *conn) deliver(p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	if c.eof || len(c.buf)+c.unacked+len(p) > window {
		return errProtocol
	}
	c.buf = append(c.buf, p...)
	c.cond.Broadcast()
	return nil
}

func (c *conn) finish(reset bool) {
	c.mu.Lock()
	if reset {
		c.reset = true
	} else {
		c.eof = true
	}
	c.cond.Broadcast()
	c.mu.Unlock()
}

func (c *conn) kill() { c.finish(true) }

func (c *conn) grant(n int) {
	c.mu.Lock()
	if n > 0 && n <= window && c.credit+n <= window {
		c.credit += n
	}
	c.cond.Broadcast()
	c.mu.Unlock()
}

func expired(t time.Time) bool { return !t.IsZero() && !time.Now().Before(t) }

// Read implements net.Conn. Data received before a reset is still delivered.
func (c *conn) Read(b []byte) (int, error) {
	c.mu.Lock()
	for len(c.buf) == 0 && !c.eof && !c.reset && !c.closed && !expired(c.readBy) {
		c.cond.Wait()
	}
	switch {
	case c.closed:
		c.mu.Unlock()
		return 0, net.ErrClosed
	case len(c.buf) == 0 && c.eof:
		c.mu.Unlock()
		return 0, io.EOF
	case len(c.buf) == 0 && c.reset:
		c.mu.Unlock()
		return 0, io.ErrUnexpectedEOF
	case len(c.buf) == 0:
		c.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	n := copy(b, c.buf)
	c.buf = c.buf[n:]
	if len(c.buf) == 0 {
		c.buf = nil
	}
	c.unacked += n
	ack := 0
	if c.unacked >= window/4 && !c.eof {
		ack, c.unacked = c.unacked, 0
	}
	c.mu.Unlock()
	if ack > 0 {
		var p [4]byte
		binary.BigEndian.PutUint32(p[:], uint32(ack))
		_ = c.m.send(frameWindow, c.id, p[:])
	}
	return n, nil
}

// Write implements net.Conn.
func (c *conn) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		c.mu.Lock()
		for c.credit == 0 && !c.reset && !c.closed && !c.sentEOF && !expired(c.writeBy) {
			c.cond.Wait()
		}
		switch {
		case c.closed || c.sentEOF:
			c.mu.Unlock()
			return total, net.ErrClosed
		case c.reset:
			c.mu.Unlock()
			return total, io.ErrClosedPipe
		case c.credit == 0:
			c.mu.Unlock()
			return total, os.ErrDeadlineExceeded
		}
		n := min(len(b), c.credit, maxFrame)
		c.credit -= n
		c.mu.Unlock()
		if err := c.m.send(frameData, c.id, b[:n]); err != nil {
			return total, err
		}
		total += n
		b = b[n:]
	}
	return total, nil
}

// CloseWrite tells the peer that no more data follows.
func (c *conn) CloseWrite() error {
	c.mu.Lock()
	if c.sentEOF || c.closed {
		c.mu.Unlock()
		return nil
	}
	c.sentEOF = true
	c.mu.Unlock()
	return c.m.send(frameEOF, c.id, nil)
}

// Close implements net.Conn. The peer still receives everything written
// before it.
func (c *conn) Close() error {
	_ = c.CloseWrite()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.buf = nil
	c.cond.Broadcast()
	c.mu.Unlock()
	c.m.mu.Lock()
	delete(c.m.conns, c.id)
	c.m.mu.Unlock()
	_ = c.m.send(frameReset, c.id, nil)
	return nil
}

type addr string

func (a addr) Network() string { return "tunnel" }
func (a addr) String() string  { return string(a) }

// LocalAddr implements net.Conn.
func (c *conn) LocalAddr() net.Addr { return addr("tunnel") }

// RemoteAddr implements net.Conn.
func (c *conn) RemoteAddr() net.Addr { return addr(fmt.Sprintf("container:%d", c.id)) }

// SetDeadline implements net.Conn.
func (c *conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

// SetReadDeadline implements net.Conn.
func (c *conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readBy = t
	c.mu.Unlock()
	c.wakeAt(t)
	return nil
}

// SetWriteDeadline implements net.Conn.
func (c *conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeBy = t
	c.mu.Unlock()
	c.wakeAt(t)
	return nil
}

func (c *conn) wakeAt(t time.Time) {
	wake := func() {
		c.mu.Lock()
		c.cond.Broadcast()
		c.mu.Unlock()
	}
	if t.IsZero() || !t.After(time.Now()) {
		wake()
		return
	}
	time.AfterFunc(time.Until(t)+time.Millisecond, wake)
}
