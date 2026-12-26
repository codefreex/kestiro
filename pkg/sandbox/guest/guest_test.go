// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package guest

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestForwardPipesBothWays(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b, _ := io.ReadAll(c)
				c.Write(append([]byte("echo:"), b...))
			}(c)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Forward(ctx, ln, func() (net.Conn, error) { return net.Dial("tcp", up.Addr().String()) })

	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("ping"))
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	c.Close()
	if string(b) != "echo:ping" {
		t.Fatalf("got %q", b)
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		t.Fatal("listener still open after cancel")
	}
}

func TestMainUsage(t *testing.T) {
	tests := []struct {
		args []string
		want int
	}{
		{nil, 2},
		{[]string{"bogus"}, 2},
		{[]string{"proxy-exec"}, 2},
	}
	for _, tc := range tests {
		if got := Main(tc.args); got != tc.want {
			t.Errorf("Main(%v) = %d, want %d", tc.args, got, tc.want)
		}
	}
}

func TestLastPathWins(t *testing.T) {
	for _, c := range []struct {
		env  []string
		want string
	}{
		{nil, ""},
		{[]string{"PATH=/bin", "HOME=/tmp"}, "/bin"},
		{[]string{"PATH=/bin", "MYPATH=/no", "PATH=/go/bin:/bin"}, "/go/bin:/bin"},
	} {
		if got := lastPath(c.env); got != c.want {
			t.Errorf("lastPath(%q) = %q, want %q", c.env, got, c.want)
		}
	}
}
