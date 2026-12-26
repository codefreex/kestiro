// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Command is one program the helper runs inside the container.
type Command struct {
	Cmd []string `json:"cmd"`
	// Env is added to (and overrides) the image's own environment.
	Env []string `json:"env,omitempty"`
	Dir string   `json:"dir,omitempty"`
	// Stdin is given to the program.
	Stdin []byte `json:"stdin,omitempty"`
	// Remove deletes these paths after the program ended with exit code 0.
	// Each is absolute.
	Remove []string `json:"remove,omitempty"`
}

// Exit is how a program ended. It comes from the container, so it is only as
// trustworthy as the code that ran there.
type Exit struct {
	Code  int    `json:"code"`
	Error string `json:"error,omitempty"`
}

// Host is the Kestiro side of the tunnel.
type Host struct {
	m      *mux
	done   chan struct{}
	ready  chan struct{}
	exits  chan Exit
	rdOnce sync.Once
	lis    *listener

	mu     sync.Mutex
	stdout io.Writer
	stderr io.Writer
}

// NewHost starts reading frames from r (the container's output) and writes
// frames to w (its input). It ends when r ends.
func NewHost(r io.Reader, w io.Writer, stdout, stderr io.Writer) *Host {
	h := &Host{done: make(chan struct{}), ready: make(chan struct{}), exits: make(chan Exit, 1), stdout: stdout, stderr: stderr}
	h.lis = &listener{conns: make(chan net.Conn), done: make(chan struct{})}
	// Frames from the container are never larger than maxFrame.
	h.m = newMux(w, 0)
	h.m.onOpen = func(c net.Conn) {
		wrapped := &tracked{Conn: c, closed: make(chan struct{})}
		if !h.lis.offer(wrapped) {
			return
		}
		select {
		case <-wrapped.closed:
		case <-h.m.done:
		}
	}
	h.m.control = h.control
	go func() {
		defer close(h.done)
		_ = h.m.loop(r)
		h.lis.Close()
	}()
	return h
}

func (h *Host) control(kind byte, p []byte) error {
	switch kind {
	case frameReady:
		h.rdOnce.Do(func() { close(h.ready) })
	case frameStdout, frameStderr:
		h.mu.Lock()
		w := h.stdout
		if kind == frameStderr {
			w = h.stderr
		}
		if w != nil {
			_, _ = w.Write(p)
		}
		h.mu.Unlock()
	case frameExit:
		var e Exit
		if err := json.Unmarshal(p, &e); err != nil {
			return errProtocol
		}
		select {
		case h.exits <- e:
		default:
			return errProtocol // an answer nobody asked for
		}
	default:
		return errProtocol
	}
	return nil
}

// Listener hands out the connections programs in the container open.
func (h *Host) Listener() net.Listener { return h.lis }

// Ready waits until the helper is listening.
func (h *Host) Ready(ctx context.Context) error {
	select {
	case <-h.ready:
		return nil
	case <-h.m.done:
		return ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Run executes one program in the container and waits for it.
func (h *Host) Run(ctx context.Context, c Command) (Exit, error) {
	if err := h.Ready(ctx); err != nil {
		return Exit{}, err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return Exit{}, err
	}
	if len(b) > maxControl {
		return Exit{}, errors.New("the command is too large for the container")
	}
	select {
	case <-h.exits: // left over from a cancelled run
	default:
	}
	if err := h.m.send(frameRun, 0, b); err != nil {
		return Exit{}, err
	}
	select {
	case e := <-h.exits:
		return e, nil
	case <-ctx.Done():
		return Exit{}, ctx.Err()
	case <-h.m.done:
		select {
		case e := <-h.exits:
			return e, nil
		default:
		}
		return Exit{}, ErrClosed
	}
}

// Done is closed once everything the container sent has been read.
func (h *Host) Done() <-chan struct{} { return h.done }

// CloseNetwork refuses every new connection from the container from now on.
// Connections already open belong to the proxy, which closes them itself.
func (h *Host) CloseNetwork() { h.lis.Close() }

// Close ends the tunnel.
func (h *Host) Close() { h.m.fail(ErrClosed) }

// tracked tells the tunnel when the proxy is finished with a connection.
type tracked struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (t *tracked) Close() error {
	err := t.Conn.Close()
	t.once.Do(func() { close(t.closed) })
	return err
}

func (t *tracked) CloseWrite() error {
	if cw, ok := t.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type listener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *listener) offer(c net.Conn) bool {
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case l.conns <- c:
		return true
	case <-l.done:
	case <-t.C:
	}
	return false
}

// Accept implements net.Listener.
func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener. New connections are refused from then on.
func (l *listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr implements net.Listener.
func (l *listener) Addr() net.Addr { return addr("tunnel") }
