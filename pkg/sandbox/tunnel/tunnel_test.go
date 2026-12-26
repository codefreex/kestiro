// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// startPair joins a host and a guest through two pipes, as `docker start -ai`
// does, and returns the guest's local address.
func startPair(t *testing.T, run func(Command, io.Writer, io.Writer) Exit) (*Host, string, *lockedBuffer, func()) {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	local := probe.Addr().String()
	probe.Close()
	upR, upW := io.Pipe()
	downR, downW := io.Pipe()
	out := &lockedBuffer{}
	h := NewHost(upR, downW, out, out)
	ended := make(chan error, 1)
	go func() {
		err := Guest{Run: run}.Serve(downR, upW, local)
		upW.Close()
		ended <- err
	}()
	stop := func() {
		downW.Close()
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Error("the helper did not end when the host went away")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	return h, local, out, stop
}

// Many connections at once, each with more data than the window, both ways,
// while one connection never reads: nothing may be lost, mixed up or stuck.
func TestTunnelCarriesManyConnections(t *testing.T) {
	h, local, _, stop := startPair(t, nil)
	defer stop()
	ln := h.Listener()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { // echo
				defer c.Close()
				_, _ = io.Copy(c, c)
				_ = c.(interface{ CloseWrite() error }).CloseWrite()
			}()
		}
	}()

	stuck, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	defer stuck.Close()
	go func() { _, _ = io.CopyN(stuck, rand.Reader, 4<<20) }() // never read back

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := make([]byte, 700<<10+i*1000)
			_, _ = rand.Read(data)
			c, err := net.Dial("tcp", local)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(60 * time.Second))
			go func() {
				_, _ = c.Write(data)
				_ = c.(*net.TCPConn).CloseWrite()
			}()
			got, err := io.ReadAll(c)
			if err != nil || sha256.Sum256(got) != sha256.Sum256(data) {
				errs <- fmt.Errorf("connection %d: %d of %d bytes, %v", i, len(got), len(data), err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestTunnelRunsCommands(t *testing.T) {
	h, _, out, stop := startPair(t, func(c Command, stdout, stderr io.Writer) Exit {
		fmt.Fprintf(stdout, "ran %v in %s;", c.Cmd, c.Dir)
		if c.Cmd[0] == "big" {
			_, _ = stdout.Write(bytes.Repeat([]byte("x"), 3*maxFrame+7))
		}
		return Exit{Code: len(c.Cmd)}
	})
	defer stop()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, tc := range []struct {
		cmd  []string
		code int
	}{{[]string{"a"}, 1}, {[]string{"big", "b", "c"}, 3}} {
		e, err := h.Run(ctx, Command{Cmd: tc.cmd, Dir: "/work"})
		if err != nil || e.Code != tc.code {
			t.Fatalf("%v: %+v %v", tc.cmd, e, err)
		}
	}
	if s := out.String(); len(s) < 3*maxFrame || s[:3] != "ran" {
		t.Fatalf("output lost: %d bytes", len(s))
	}
}

// After the download step Kestiro closes the way out; the container can still
// run commands but no new connection gets anywhere.
func TestTunnelNetworkCanBeTurnedOff(t *testing.T) {
	h, local, _, stop := startPair(t, func(Command, io.Writer, io.Writer) Exit { return Exit{} })
	defer stop()
	h.CloseNetwork()
	c, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("a connection still works after the network was turned off: %d %v", n, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := h.Run(ctx, Command{Cmd: []string{"x"}}); err != nil {
		t.Fatalf("commands must still run: %v", err)
	}
}

func frame(kind byte, id uint32, p []byte) []byte {
	b := make([]byte, 9, 9+len(p))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:], id)
	binary.BigEndian.PutUint32(b[5:], uint32(len(p)))
	return append(b, p...)
}

// The container is untrusted: whatever it writes, the host stays bounded and
// ends the tunnel instead of believing it.
func TestTunnelRefusesBrokenPeers(t *testing.T) {
	var manyOpens []byte
	for i := uint32(1); i <= maxActive+1; i++ {
		manyOpens = append(manyOpens, frame(frameOpen, i, nil)...)
	}
	var overWindow []byte
	overWindow = append(overWindow, frame(frameOpen, 1, nil)...)
	for i := 0; i <= window/maxFrame; i++ {
		overWindow = append(overWindow, frame(frameData, 1, make([]byte, maxFrame))...)
	}
	huge := frame(frameData, 1, nil)
	binary.BigEndian.PutUint32(huge[5:], 1<<31-1)
	hugeControl := frame(frameStdout, 0, nil)
	binary.BigEndian.PutUint32(hugeControl[5:], maxControl)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"too many connections", manyOpens},
		{"more data than the window", overWindow},
		{"a huge frame", huge},
		{"a huge control frame", hugeControl},
		{"an unknown frame", frame(99, 0, nil)},
		{"the same connection twice", append(frame(frameOpen, 1, nil), frame(frameOpen, 1, nil)...)},
		{"two answers nobody asked for", append(frame(frameExit, 0, []byte(`{"code":0}`)), frame(frameExit, 0, []byte(`{"code":0}`))...)},
		{"a command for the host", frame(frameRun, 0, []byte(`{"cmd":["calc"]}`))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w := io.Pipe()
			h := NewHost(r, io.Discard, nil, nil)
			go func() { _, _ = w.Write(tc.data) }()
			select {
			case <-h.m.done:
			case <-time.After(10 * time.Second):
				t.Fatal("the host kept a peer that broke the rules")
			}
			if !errors.Is(h.m.err, errProtocol) {
				t.Fatalf("ended with %v", h.m.err)
			}
			w.Close()
		})
	}
}

func TestConnDeadlines(t *testing.T) {
	h, local, _, stop := startPair(t, nil)
	defer stop()
	c, err := net.Dial("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	in, err := h.Listener().Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	_ = in.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	start := time.Now()
	_, err = in.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || time.Since(start) > 5*time.Second {
		t.Fatalf("read deadline: %v after %s", err, time.Since(start))
	}
}
