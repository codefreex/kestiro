// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ext4

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

func count(b []byte) uint32 {
	n := 0
	for _, x := range b {
		n += bits.OnesCount8(x)
	}
	return uint32(n) //nolint:gosec // at most 8 blocks of bits
}

// AddTar stores every entry of a tar stream for which keep (may be nil)
// returns true.
func (w *Writer) AddTar(r io.Reader, keep func(h *tar.Header) bool) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read the image: %w", err)
		}
		if keep != nil && !keep(h) {
			continue
		}
		if err := w.Add(h, tr); err != nil {
			return err
		}
	}
}
