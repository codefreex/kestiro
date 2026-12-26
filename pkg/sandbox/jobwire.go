// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/codefreex/kestiro/pkg/sandbox/guest/job"
)

// What the host and the agent inside a virtual machine exchange is defined in
// package guest/job, which is small because the agent is built from it.
type (
	// GuestJob is what the guest agent runs.
	GuestJob = job.Job
	// GuestResult is what the guest agent reports.
	GuestResult = job.Result
)

const (
	// JobVersion is the wire version of GuestJob.
	JobVersion = job.Version

	jobEntry   = job.Entry
	blockAlign = job.BlockAlign
)

// ErrNoResult means the guest did not write a result.
var ErrNoResult = job.ErrNoResult

// WriteJobImage writes the job and the project folder srcDir (may be empty)
// as a tar stream padded to a whole number of 4 KiB blocks.
func WriteJobImage(w io.Writer, j GuestJob, srcDir string) error {
	var fill func(*tar.Writer) error
	if srcDir != "" {
		fill = func(tw *tar.Writer) error { return addTree(tw, srcDir) }
	}
	_, err := job.Write(w, j, fill)
	return err
}

// ReadJobImage reads a job image and extracts the project into dstDir (if
// dstDir is non-empty). Entries that would land outside dstDir are refused.
func ReadJobImage(r io.Reader, dstDir string) (GuestJob, error) {
	return job.Read(r, func(GuestJob) (job.Place, error) { return job.Place{Dir: dstDir, UID: -1, GID: -1}, nil })
}

// WriteResultImage writes res at the start of w.
func WriteResultImage(w io.Writer, res GuestResult) error { return job.WriteResult(w, res) }

// ReadResultImage reads a result written by WriteResultImage. It returns
// ErrNoResult when the device is still blank (the guest never finished).
func ReadResultImage(r io.Reader, max int64) (GuestResult, error) { return job.ReadResult(r, max) }

// ResultImageSize is the size of the output device for a given output limit.
func ResultImageSize(outputLimit int) int64 { return job.ResultSize(outputLimit) }

func addTree(tw *tar.Writer, srcDir string) error {
	root, err := filepath.Abs(srcDir)
	if err != nil {
		return err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve project folder: %w", err)
	}
	// Walk the resolved folder (a root that is a link would not be entered).
	return filepath.WalkDir(realRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(realRoot, p)
		if err != nil || rel == "." {
			return err
		}
		name := job.WorkPrefix + filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return tw.WriteHeader(&tar.Header{Name: name + "/", Mode: 0o755, Typeflag: tar.TypeDir})
		case info.Mode()&fs.ModeSymlink != 0:
			link, ok := insideLink(realRoot, p)
			if !ok {
				return nil
			}
			return tw.WriteHeader(&tar.Header{Name: name, Linkname: link, Mode: 0o777, Typeflag: tar.TypeSymlink})
		case info.Mode().IsRegular():
			mode := int64(0o644)
			if info.Mode().Perm()&0o111 != 0 {
				mode = 0o755
			}
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: info.Size(), Typeflag: tar.TypeReg, ModTime: info.ModTime()}); err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.CopyN(tw, f, info.Size())
			return err
		}
		return nil
	})
}
