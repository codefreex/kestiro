// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package job is what a Kestiro virtual machine and the computer it runs on
// say to each other.
//
// The machine has no shared folders and no network. The computer hands the
// job over as a raw block device holding a tar stream (job.json, then the
// project under work/), and reads the outcome back from a second raw block
// device holding a length-prefixed JSON document.
package job

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Version is the wire version of Job.
const Version = 2

// Job is what the guest agent runs.
type Job struct {
	Version int      `json:"version"`
	Cmd     []string `json:"cmd"`
	Env     []string `json:"env"`
	WorkDir string   `json:"work_dir"`
	// ReadOnly gives the project read-only.
	ReadOnly bool `json:"read_only"`
	// ReadOnlyRoot makes everything outside the project folder read-only.
	ReadOnlyRoot bool    `json:"read_only_root,omitempty"`
	TimeoutMS    int64   `json:"timeout_ms"`
	MemoryBytes  int64   `json:"memory_bytes"`
	Pids         int     `json:"pids"`
	CPUs         float64 `json:"cpus"`
	OutputLimit  int     `json:"output_limit"`
	// DiskLimit is how much the command may write to the disk.
	DiskLimit int64 `json:"disk_limit,omitempty"`
	// Files is how many files one process may have open.
	Files int    `json:"files,omitempty"`
	Stdin []byte `json:"stdin,omitempty"`
	// EgressVsockPort, when non-zero, is the host vsock port of the egress
	// allowlist proxy; the agent exposes it inside as http://127.0.0.1:ProxyPort.
	EgressVsockPort uint32 `json:"egress_vsock_port,omitempty"`
	ProxyPort       int    `json:"proxy_port,omitempty"`
	// ReportAt, when not zero, is where on the result device the agent writes
	// the running commands every second, for the computer to look at.
	ReportAt int64 `json:"report_at,omitempty"`
	UID      int   `json:"uid"`
	GID      int   `json:"gid"`
}

// Result is what the guest agent reports.
type Result struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    []byte `json:"stdout"`
	Stderr    []byte `json:"stderr"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out"`
	OOMKilled bool   `json:"oom_killed"`
	LimitHit  string `json:"limit_hit,omitempty"`
	Error     string `json:"error,omitempty"`
	// ReadyMS is how long after its start the machine began the command.
	ReadyMS int64 `json:"ready_ms,omitempty"`
}

const (
	// Entry is the name of the job description in the tar stream.
	Entry = "job.json"
	// WorkPrefix is the folder of the project in the tar stream.
	WorkPrefix = "work/"
	// BlockAlign is the block size images are padded to.
	BlockAlign = 4096

	// ReportSize is the room for the list of running commands.
	ReportSize = 64 << 10

	resultMagic = "KSTRES1\n"
	reportMagic = "KSTPRC1\n"
)

// Write writes the job and the project (fill, may be nil, adds entries under
// work/) as a tar stream padded to a whole number of 4 KiB blocks. It returns
// the size.
func Write(w io.Writer, j Job, fill func(*tar.Writer) error) (int64, error) {
	cw := &countWriter{w: w}
	tw := tar.NewWriter(cw)
	j.Version = Version
	b, err := json.Marshal(j)
	if err != nil {
		return 0, fmt.Errorf("encode job: %w", err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: Entry, Mode: 0o600, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
		return 0, err
	}
	if _, err := tw.Write(b); err != nil {
		return 0, err
	}
	if fill != nil {
		if err := fill(tw); err != nil {
			return 0, err
		}
	}
	if err := tw.Close(); err != nil {
		return 0, err
	}
	if pad := (BlockAlign - cw.n%BlockAlign) % BlockAlign; pad > 0 {
		if _, err := cw.Write(make([]byte, pad)); err != nil {
			return 0, err
		}
	}
	return cw.n, nil
}

// Place says where the project goes and who owns it.
type Place struct {
	Dir      string // empty: the project is not unpacked
	UID, GID int    // -1 leaves the owner alone
}

// Read reads a job image. ready is called with the job before the project is
// unpacked and says where it goes. Entries that would land outside that
// folder are refused, also when links lead there.
//
// The folder may already hold what installing the packages left. A file of
// the project then replaces what is there, and never writes through a link.
func Read(r io.Reader, ready func(Job) (Place, error)) (Job, error) {
	var j Job
	tr := tar.NewReader(r)
	var x *unpacker
	defer func() {
		if x != nil {
			x.root.Close()
		}
	}()
	got := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return j, fmt.Errorf("read job image: %w", err)
		}
		if h.Name == Entry && !got {
			if h.Size > 16<<20 {
				return j, errors.New("job description too large")
			}
			b, err := io.ReadAll(io.LimitReader(tr, h.Size))
			if err != nil {
				return j, err
			}
			if err := json.Unmarshal(b, &j); err != nil {
				return j, fmt.Errorf("decode job: %w", err)
			}
			got = true
			if j.Version != Version {
				return j, fmt.Errorf("job image version %d is not supported", j.Version)
			}
			at, err := ready(j)
			if err != nil {
				return j, err
			}
			if at.Dir != "" {
				root, err := os.OpenRoot(at.Dir)
				if err != nil {
					return j, fmt.Errorf("open work folder: %w", err)
				}
				x = &unpacker{root: root, at: at, links: map[string]bool{}}
			}
			continue
		}
		if x == nil || !strings.HasPrefix(h.Name, WorkPrefix) {
			continue
		}
		if err := x.add(h, tr); err != nil {
			return j, err
		}
	}
	if !got {
		return j, errors.New("job image has no job description")
	}
	return j, nil
}

type unpacker struct {
	root *os.Root // every step below stays inside it, whatever links there are
	at   Place
	// links are the links this archive made. An archive that then writes to
	// one of them is up to something.
	links map[string]bool
}

func (x *unpacker) add(h *tar.Header, body io.Reader) error {
	rel := strings.TrimPrefix(h.Name, WorkPrefix)
	clean := path.Clean(rel)
	if clean == "." || clean == "" {
		return nil
	}
	if path.IsAbs(rel) || clean == ".." || strings.HasPrefix(clean, "../") || filepath.Separator == '\\' && strings.Contains(rel, "\\") {
		return fmt.Errorf("job image entry %q escapes the work folder", h.Name)
	}
	// Kestiro never lists anything below a link, so an archive that does is
	// trying to get somewhere.
	for dir := path.Dir(clean); dir != "."; dir = path.Dir(dir) {
		if x.links[dir] {
			return fmt.Errorf("job image entry %q goes through a link", h.Name)
		}
	}
	name := filepath.FromSlash(clean)
	switch h.Typeflag {
	case tar.TypeDir:
		return x.done(h, name, x.mkdir(name))
	case tar.TypeReg:
		if x.links[clean] {
			return fmt.Errorf("job image entry %q would write through a link", h.Name)
		}
		return x.done(h, name, x.file(h, name, body))
	case tar.TypeSymlink:
		if path.IsAbs(h.Linkname) {
			return fmt.Errorf("job image link %q is absolute", h.Name)
		}
		if to := path.Join(path.Dir(clean), h.Linkname); to == ".." || strings.HasPrefix(to, "../") {
			return fmt.Errorf("job image link %q points outside the work folder", h.Name)
		}
		x.links[clean] = true
		err := x.clear(name)
		if err == nil {
			err = x.root.Symlink(h.Linkname, name)
		}
		return x.done(h, name, err)
	}
	return nil
}

func (x *unpacker) mkdir(name string) error {
	st, err := x.root.Lstat(name)
	if err == nil && st.Mode()&fs.ModeSymlink != 0 {
		// A folder that the installation replaced by a link to another folder.
		st, err = x.root.Stat(name)
	}
	if err == nil && st.IsDir() {
		return nil
	}
	if err := x.clear(name); err != nil {
		return err
	}
	return x.root.MkdirAll(name, 0o755)
}

func (x *unpacker) file(h *tar.Header, name string, body io.Reader) error {
	if err := x.clear(name); err != nil {
		return err
	}
	f, err := x.root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, fs.FileMode(h.Mode)&0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// clear removes a file or link that is in the way, and makes the folder above.
func (x *unpacker) clear(name string) error {
	st, err := x.root.Lstat(name)
	switch {
	case err == nil && st.IsDir():
		return x.root.RemoveAll(name)
	case err == nil:
		return x.root.Remove(name)
	case errors.Is(err, fs.ErrNotExist):
		if dir := filepath.Dir(name); dir != "." {
			return x.root.MkdirAll(dir, 0o755)
		}
		return nil
	}
	return err
}

// done gives a new entry its owner and time.
func (x *unpacker) done(h *tar.Header, name string, err error) error {
	if err == nil && x.at.UID >= 0 {
		err = x.root.Lchown(name, x.at.UID, x.at.GID)
	}
	if err == nil && h.Typeflag == tar.TypeReg && !h.ModTime.IsZero() && h.ModTime.Unix() != 0 {
		err = x.root.Chtimes(name, h.ModTime, h.ModTime)
	}
	if err != nil {
		return fmt.Errorf("job image entry %q: %w", h.Name, err)
	}
	return nil
}

// WriteResult writes res at the start of w.
func WriteResult(w io.Writer, res Result) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	var hdr [len(resultMagic) + 8]byte
	copy(hdr[:], resultMagic)
	binary.BigEndian.PutUint64(hdr[len(resultMagic):], uint64(len(b)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadResult reads a result written by WriteResult. It returns ErrNoResult
// when the device is still blank (the guest never finished).
func ReadResult(r io.Reader, most int64) (Result, error) {
	var res Result
	var hdr [len(resultMagic) + 8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return res, ErrNoResult
	}
	if !bytes.Equal(hdr[:len(resultMagic)], []byte(resultMagic)) {
		return res, ErrNoResult
	}
	n := binary.BigEndian.Uint64(hdr[len(resultMagic):])
	if n > uint64(most) { //nolint:gosec // most is positive
		return res, fmt.Errorf("result too large (%d bytes)", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return res, fmt.Errorf("read result: %w", err)
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return res, fmt.Errorf("decode result: %w", err)
	}
	return res, nil
}

// WriteReport writes command lines at off, as many as fit: the first ones are
// the most important.
func WriteReport(w io.WriterAt, off int64, commands []string) error {
	const head = len(reportMagic) + 8
	b, room := []byte{'['}, ReportSize-head-2
	for _, c := range commands {
		one, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if len(b)+len(one)+1 > room {
			break
		}
		if len(b) > 1 {
			b = append(b, ',')
		}
		b = append(b, one...)
	}
	b = append(b, ']')
	out := make([]byte, 0, head+len(b))
	out = append(out, reportMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(b))) //nolint:gosec // below ReportSize
	out = binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(b))
	_, err := w.WriteAt(append(out, b...), off)
	return err
}

// ReadReport reads what WriteReport wrote. ok is false when there is nothing
// yet, or when a new list is being written just now.
func ReadReport(r io.ReaderAt, off int64) (commands []string, ok bool) {
	var hdr [len(reportMagic) + 8]byte
	if _, err := r.ReadAt(hdr[:], off); err != nil || string(hdr[:len(reportMagic)]) != reportMagic {
		return nil, false
	}
	n := binary.BigEndian.Uint32(hdr[len(reportMagic):])
	if int(n) > ReportSize-len(hdr) {
		return nil, false
	}
	b := make([]byte, n)
	if _, err := r.ReadAt(b, off+int64(len(hdr))); err != nil || crc32.ChecksumIEEE(b) != binary.BigEndian.Uint32(hdr[len(reportMagic)+4:]) {
		return nil, false
	}
	return commands, json.Unmarshal(b, &commands) == nil
}

// ErrNoResult means the guest did not write a result.
var ErrNoResult = errors.New("the isolated run finished without reporting a result")

// ResultSize is the size of the output device for a given output limit:
// header + JSON with two base64 streams + slack.
func ResultSize(outputLimit int) int64 {
	n := int64(len(resultMagic)+8) + int64(outputLimit)*2*4/3 + 64<<10
	return (n + BlockAlign - 1) / BlockAlign * BlockAlign
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
