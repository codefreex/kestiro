// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Containers runs throwaway databases. A database has no network, no rights
// beyond its own, and is removed with its data when the test is over.
type Containers struct {
	// Bin is docker or podman; empty finds one.
	Bin string
	// Prefix starts the name of every container.
	Prefix string
	// Memory is the limit of one database (default 2g).
	Memory string
}

const testLabel = "io.kestiro.ref=restore-test"

func (c Containers) bin() (string, error) {
	if c.Bin != "" {
		return c.Bin, nil
	}
	for _, n := range []string{"docker", "podman"} {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	return "", errors.New("a restore test needs Docker or Podman on this computer, for the throwaway database")
}

func (c Containers) run(ctx context.Context, stdin io.Reader, args ...string) (string, string, error) {
	bin, err := c.bin()
	if err != nil {
		return "", "", err
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 5 * time.Second
	out, bad := &capped{max: 8 << 20}, &capped{max: 1 << 20}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, out, bad
	err = cmd.Run()
	return out.String(), bad.String(), err
}

// capped keeps the first bytes of an output and drops the rest.
type capped struct {
	bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if left := c.max - c.Len(); left > 0 {
		c.Buffer.Write(p[:min(left, len(p))])
	}
	return len(p), nil
}

// Ready says why no throwaway database can be started, or nil.
func (c Containers) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if _, err := c.bin(); err != nil {
		return err
	}
	if _, _, err := c.run(ctx, nil, "info", "--format", "{{.ID}}"); err != nil {
		return errors.New("Docker is installed but does not answer; start it to test a restore")
	}
	return nil
}

// image makes sure that an image is here.
func (c Containers) image(ctx context.Context, name string) error {
	if _, _, err := c.run(ctx, nil, "image", "inspect", "--format", "{{.Id}}", name); err == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if _, bad, err := c.run(ctx, nil, "pull", "-q", name); err != nil {
		return fmt.Errorf("the database image %s could not be fetched: %s", name, lastLine(bad, err))
	}
	return nil
}

func (c Containers) start(ctx context.Context, image, user string, env ...string) (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	prefix := c.Prefix
	if prefix == "" {
		prefix = orElse(os.Getenv("KESTIRO_CONTAINER_PREFIX"), "kestiro-")
	}
	name := prefix + "restore-" + hex.EncodeToString(b)
	args := []string{"run", "-d", "--rm", "--name", name, "--label", testLabel, "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--pids-limit", "512", "--memory", orElse(c.Memory, "2g"), "--user", user}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	if _, bad, err := c.run(ctx, nil, append(args, image)...); err != nil {
		c.remove(name)
		return "", fmt.Errorf("the throwaway database did not start: %s", lastLine(bad, err))
	}
	return name, nil
}

func (c Containers) exec(ctx context.Context, name string, stdin io.Reader, args ...string) (string, string, error) {
	a := []string{"exec"}
	if stdin != nil {
		a = append(a, "-i")
	}
	return c.run(ctx, stdin, append(append(a, name), args...)...)
}

// remove stops a database and deletes its data.
func (c Containers) remove(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _, _ = c.run(ctx, nil, "rm", "-f", "-v", name)
}

func lastLine(out string, err error) string {
	l := strings.Split(strings.TrimSpace(out), "\n")
	if s := strings.TrimSpace(l[len(l)-1]); s != "" {
		return s
	}
	return err.Error()
}
