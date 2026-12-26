// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package assets

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/store"
)

// RuntimeEnvVar marks a process as a Kestiro Cloud worker. Cloud workers
// never reach lab-only addresses (GAP-083); the network layer enforces the
// same rule independently.
const RuntimeEnvVar = "KESTIRO_RUNTIME"

// IsCloudWorker reports whether this process runs on a Kestiro Cloud worker.
func IsCloudWorker() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(RuntimeEnvVar)))
	return v == "cloud" || v == "cloud-worker" || v == "worker"
}

var (
	machineOnce sync.Once
	machineVal  string
	machineErr  error
)

// MachineID returns a stable, hashed identifier for this computer. Local lab
// assets are bound to it, so copying the registry to another machine (or a
// Cloud worker) does not carry lab permission along. The raw OS identifier is
// never stored.
func MachineID() (string, error) {
	machineOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		raw, err := osMachineID(ctx)
		if err != nil || raw == "" {
			raw, err = fileMachineID()
		}
		if err != nil {
			machineErr = fmt.Errorf("read machine identity: %w", err)
			return
		}
		machineVal = hashMachineID(raw)
	})
	return machineVal, machineErr
}

func hashMachineID(raw string) string {
	sum := sha256.Sum256([]byte("kestiro/machine/v1:" + strings.TrimSpace(strings.ToLower(raw))))
	return hex.EncodeToString(sum[:16])
}

func osMachineID(ctx context.Context) (string, error) {
	switch runtime.GOOS {
	case "linux":
		for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if b, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(b)) > 0 {
				return string(bytes.TrimSpace(b)), nil
			}
		}
	case "freebsd", "openbsd", "netbsd":
		if b, err := os.ReadFile("/etc/hostid"); err == nil && len(bytes.TrimSpace(b)) > 0 {
			return string(bytes.TrimSpace(b)), nil
		}
	case "windows":
		out, err := exec.CommandContext(ctx, "reg", "query",
			`HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
		if err == nil {
			if v := parseRegValue(string(out), "MachineGuid"); v != "" {
				return v, nil
			}
		}
	case "darwin":
		out, err := exec.CommandContext(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err == nil {
			if v := parseIORegUUID(string(out)); v != "" {
				return v, nil
			}
		}
	}
	return "", errors.New("no operating system machine identifier")
}

// parseRegValue reads "    Name    REG_SZ    value" from `reg query` output.
func parseRegValue(out, name string) string {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 3 && strings.EqualFold(f[0], name) && strings.HasPrefix(f[1], "REG_") {
			return strings.Join(f[2:], " ")
		}
	}
	return ""
}

// parseIORegUUID reads `"IOPlatformUUID" = "XXXX"` from ioreg output.
func parseIORegUUID(out string) string {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, `"IOPlatformUUID"`) {
			continue
		}
		if i := strings.Index(line, "="); i >= 0 {
			return strings.Trim(strings.TrimSpace(line[i+1:]), `"`)
		}
	}
	return ""
}

// fileMachineID keeps a random identifier in the Kestiro folder when the OS
// offers none.
func fileMachineID() (string, error) {
	home, err := store.Home()
	if err != nil {
		return "", err
	}
	p := filepath.Join(home, "machine-id")
	if b, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(b)) >= 16 {
		return string(bytes.TrimSpace(b)), nil
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	id := hex.EncodeToString(buf)
	if err := os.WriteFile(p, []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", p, err)
	}
	return id, nil
}
