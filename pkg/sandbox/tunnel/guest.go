// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package tunnel

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GuestMain is the helper inside the container. It listens on 127.0.0.1,
// passes every connection to the host, and runs the commands the host sends.
// It ends when the host goes away.
func GuestMain(args []string) int {
	fs := flag.NewFlagSet("kestiro-net", flag.ContinueOnError)
	port := fs.Int("port", 3128, "local proxy port")
	inside := fs.Bool("container", false, "set by Kestiro when it starts the helper in a container")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*inside {
		// It ends every other process it may signal after each command, so it
		// must never run on a normal computer.
		fmt.Fprintln(os.Stderr, "kestiro-net runs only inside a Kestiro container")
		return 2
	}
	g := Guest{Cleanup: killOthers}
	if err := g.Serve(os.Stdin, os.Stdout, "127.0.0.1:"+strconv.Itoa(*port)); err != nil && !errors.Is(err, ErrClosed) {
		fmt.Fprintf(os.Stderr, "kestiro-net: %v\n", err)
		return 125
	}
	return 0
}

// Guest is the container side of the tunnel.
type Guest struct {
	// Cleanup runs after each command and at the end (may be nil).
	Cleanup func()
	// Run replaces starting the program (tests).
	Run func(c Command, stdout, stderr io.Writer) Exit
	// Remove replaces deleting the paths in Command.Remove (tests).
	Remove func(path string)
}

// Serve listens on listen and answers the host until it goes away.
func (g Guest) Serve(r io.Reader, w io.Writer, listen string) error {
	cleanup := g.Cleanup
	if cleanup == nil {
		cleanup = func() {}
	}
	remove := g.Remove
	if remove == nil {
		remove = func(p string) { _ = os.RemoveAll(p) }
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("start local proxy: %w", err)
	}
	defer ln.Close()
	m := newMux(w, maxControl)
	var runMu sync.Mutex
	m.control = func(kind byte, p []byte) error {
		if kind != frameRun {
			return errProtocol
		}
		var c Command
		if err := json.Unmarshal(p, &c); err != nil {
			return errProtocol
		}
		go func() {
			runMu.Lock()
			defer runMu.Unlock()
			var e Exit
			if g.Run != nil {
				e = g.Run(c, frameWriter{m, frameStdout}, frameWriter{m, frameStderr})
			} else {
				e = runGuest(m, c)
			}
			cleanup()
			if e.Code == 0 {
				for _, p := range c.Remove {
					if path.IsAbs(p) && path.Clean(p) == p && p != "/" {
						remove(p)
					}
				}
			}
			b, _ := json.Marshal(e)
			_ = m.send(frameExit, 0, b)
		}()
		return nil
	}
	go acceptGuest(ln, m)
	if err := m.send(frameReady, 0, nil); err != nil {
		return err
	}
	err = m.loop(r)
	cleanup()
	return err
}

// acceptGuest limits open connections well below what the host accepts.
func acceptGuest(ln net.Listener, m *mux) {
	slots := make(chan struct{}, maxActive/4)
	for {
		slots <- struct{}{}
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				<-slots
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return
		}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			up, err := m.open()
			if err != nil {
				return
			}
			defer up.Close()
			join(c, up)
		}()
	}
}

func join(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			_ = cw.CloseWrite()
			return
		}
		// One side broke: end both, so neither copy waits for ever.
		a.Close()
		b.Close()
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

type frameWriter struct {
	m    *mux
	kind byte
}

func (f frameWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := min(len(p), maxFrame)
		if err := f.m.send(f.kind, 0, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func runGuest(m *mux, c Command) Exit {
	if len(c.Cmd) == 0 {
		return Exit{Code: 126, Error: "no command"}
	}
	cmd := exec.Command(c.Cmd[0], c.Cmd[1:]...)
	cmd.Env = mergeEnv(os.Environ(), c.Env)
	if !strings.Contains(c.Cmd[0], "/") {
		// Look the program up on the PATH the command will have.
		if p := lookPath(c.Cmd[0], cmd.Env); p != "" {
			cmd.Path, cmd.Err = p, nil
		}
	}
	cmd.Dir = c.Dir
	cmd.Stdout, cmd.Stderr = frameWriter{m, frameStdout}, frameWriter{m, frameStderr}
	if len(c.Stdin) > 0 {
		cmd.Stdin = strings.NewReader(string(c.Stdin))
	}
	// A program left in the background must not keep the run open.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return Exit{Code: 127, Error: err.Error()}
	}
	ended := make(chan struct{})
	go func() {
		select {
		case <-m.done:
			_ = cmd.Process.Kill()
		case <-ended:
		}
	}()
	err := cmd.Wait()
	close(ended)
	if cmd.ProcessState != nil {
		if code := cmd.ProcessState.ExitCode(); code >= 0 {
			return Exit{Code: code}
		}
		return Exit{Code: 137, Error: cmd.ProcessState.String()}
	}
	return Exit{Code: 126, Error: fmt.Sprint(err)}
}

func mergeEnv(base, extra []string) []string {
	at := map[string]int{}
	var out []string
	for _, kv := range append(append([]string(nil), base...), extra...) {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if i, dup := at[k]; dup {
			out[i] = kv
			continue
		}
		at[k] = len(out)
		out = append(out, kv)
	}
	return out
}

func lookPath(name string, env []string) string {
	for _, kv := range env {
		if dirs, ok := strings.CutPrefix(kv, "PATH="); ok {
			for _, d := range strings.Split(dirs, ":") {
				if d == "" {
					continue
				}
				p := path.Join(d, name)
				if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
					return p
				}
			}
		}
	}
	return ""
}
