// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// SSHAnswers connects to an SSH server and reads its greeting, trying again
// for a few seconds because a reload takes a moment.
func (OSSystem) SSHAnswers(ctx context.Context, addr string) error {
	var last error
	for try := 0; try < 10; try++ {
		if last = greet(ctx, addr); last == nil {
			return nil
		}
		if err := wait(ctx, 300*time.Millisecond); err != nil {
			return err
		}
	}
	return last
}

func greet(ctx context.Context, addr string) error {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 1<<10)).ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "SSH-") {
		return fmt.Errorf("something else than SSH answers")
	}
	return nil
}
