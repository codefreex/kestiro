// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"bytes"
	"fmt"
	"io"
)

const agentPath = "/sbin/kestiro-guest"

// writeInitrd writes the small archive a guest kernel unpacks into memory and
// starts from (cpio "newc" format). It holds the agent and nothing else. The
// agent never comes from a disk, so no image can bring its own.
func writeInitrd(w io.Writer, agent []byte) error {
	var b bytes.Buffer
	b.Grow(len(agent) + 1024)
	ino := 0
	add := func(name string, mode, major, minor int, data []byte) {
		ino++
		fmt.Fprintf(&b, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name)+1, 0)
		pad := func() {
			for b.Len()%4 != 0 {
				b.WriteByte(0)
			}
		}
		b.WriteString(name)
		b.WriteByte(0)
		pad()
		b.Write(data)
		pad()
	}
	add("dev", 0o040755, 0, 0, nil)
	add("dev/console", 0o020600, 5, 1, nil)
	add("sbin", 0o040755, 0, 0, nil)
	add(agentPath[1:], 0o100755, 0, 0, agent)
	add("TRAILER!!!", 0, 0, 0, nil)
	for b.Len()%512 != 0 {
		b.WriteByte(0)
	}
	_, err := w.Write(b.Bytes())
	return err
}
