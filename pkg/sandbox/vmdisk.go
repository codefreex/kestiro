// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/sandbox/ext4"
)

// The disks of virtual machines (ENT-010).
//
// Projects and their packages come as container images; a virtual machine
// needs a disk. The container engine streams the files of an image, and the
// ext4 writer puts them straight into one disk file. What an install script
// left in the image is never unpacked on this computer.
//
// A finished disk is read-only and shared by every run that uses the image.
// Each run gets an empty disk of its own for what it writes.

const (
	diskFormat   = "1" // raise when the content of a disk changes for the same image
	disksKept    = 8
	disksRoom    = 24 << 30 // for all kept disks together
	diskMaxSize  = 20 << 30
	diskMaxFiles = 1_500_000
	diskTimeout  = 10 * time.Minute
	diskReserve  = 1 << 30 // free space that Kestiro leaves on the computer
	// jobDiskAge is when the disk of one hosted job is certainly not used
	// any more. It is normally removed as soon as the job ends.
	jobDiskAge = 24 * time.Hour
)

var imageHashRe = regexp.MustCompile(`^[a-f0-9]{64}$`)

// diskStore keeps finished disks in one folder on the same file system as the
// folders of the machines, so that handing one over is only a second name for
// the same file.
type diskStore struct {
	dir string
}

// diskInfo is kept next to a disk.
type diskInfo struct {
	Name    string    `json:"name"` // the image as people know it
	Env     []string  `json:"env,omitempty"`
	Bytes   int64     `json:"bytes"`
	Seconds float64   `json:"seconds"`
	Made    time.Time `json:"made"`
	Job     bool      `json:"job,omitempty"` // belongs to one hosted job
}

func (s *diskStore) file(id, ext string) string {
	return filepath.Join(s.dir, "v"+diskFormat+"-"+id+ext)
}

// diskOrder asks for the disk of one image.
type diskOrder struct {
	engine *Docker
	image  string // image id
	name   string
	job    bool
	log    func(format string, a ...any)
}

// link gives the disk of an image a second name, dst, and makes the disk first
// when there is none. dst may be empty.
func (s *diskStore) link(ctx context.Context, o diskOrder, dst string) (diskInfo, error) {
	id := strings.TrimPrefix(o.image, "sha256:")
	if !imageHashRe.MatchString(id) {
		return diskInfo{}, fmt.Errorf("the container engine gave %q as the id of an image", o.image)
	}
	if err := privateDir(s.dir); err != nil {
		return diskInfo{}, fmt.Errorf("prepare the folder for disks: %w", err)
	}
	unlock, err := lockFile(ctx, s.file(id, ".lock"))
	if err != nil {
		return diskInfo{}, fmt.Errorf("wait for the disk of the virtual machine: %w", err)
	}
	defer unlock()
	info, ok := s.read(id)
	if !ok {
		if info, err = s.create(ctx, id, o); err != nil {
			return info, err
		}
		s.prune(id)
	}
	now := time.Now()
	_ = os.Chtimes(s.file(id, ".json"), now, now) // used now
	if dst == "" {
		return info, nil
	}
	if err := linkOrCopy(s.file(id, ".ext4"), dst); err != nil {
		return info, fmt.Errorf("prepare the disk of the virtual machine: %w", err)
	}
	return info, nil
}

func (s *diskStore) read(id string) (diskInfo, bool) {
	var info diskInfo
	b, err := os.ReadFile(s.file(id, ".json"))
	if err != nil || json.Unmarshal(b, &info) != nil {
		return info, false
	}
	st, err := os.Lstat(s.file(id, ".ext4"))
	return info, err == nil && st.Mode().IsRegular() && st.Size() == info.Bytes
}

// create turns one image into a disk. The caller holds the lock.
func (s *diskStore) create(ctx context.Context, id string, o diskOrder) (diskInfo, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, diskTimeout, errDiskTime)
	defer cancel()
	start := time.Now()
	info := diskInfo{Name: o.name, Job: o.job}
	arch, env, err := o.engine.imageSettings(ctx, "sha256:"+id)
	if err != nil {
		return info, err
	}
	if arch != runtime.GOARCH {
		return info, core.Refused("the image %s is made for %s computers and this one is %s; a virtual machine cannot run it", o.name, arch, runtime.GOARCH)
	}
	info.Env = env
	if o.log != nil {
		o.log("Making a disk for the virtual machine from %s", o.name)
	}
	f, err := os.CreateTemp(s.dir, "making-")
	if err != nil {
		return info, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	w := ext4.NewWriter(&roomyFile{File: f, dir: s.dir}, ext4.Options{MaxSize: diskMaxSize, MaxFiles: diskMaxFiles, Label: "kestiro"})
	if err := o.engine.exportImage(ctx, "sha256:"+id, func(r io.Reader) error { return w.AddTar(r, keepOnDisk) }); err != nil {
		return info, diskError(ctx, err)
	}
	if info.Bytes, err = w.Close(); err != nil {
		return info, diskError(ctx, err)
	}
	if !o.job {
		// A kept disk must survive a power cut whole.
		if err := f.Sync(); err != nil {
			return info, diskError(ctx, err)
		}
	}
	if err := f.Chmod(0o444); err != nil {
		return info, err
	}
	if err := f.Close(); err != nil {
		return info, diskError(ctx, err)
	}
	info.Made, info.Seconds = start.UTC(), time.Since(start).Round(100*time.Millisecond).Seconds()
	b, err := json.Marshal(info)
	if err != nil {
		return info, err
	}
	// The description goes last: a disk without one is not used.
	_ = os.Remove(s.file(id, ".json"))
	if err := os.Rename(f.Name(), s.file(id, ".ext4")); err != nil {
		return info, err
	}
	return info, os.WriteFile(s.file(id, ".json"), b, 0o600)
}

// keepOnDisk leaves out what a container engine adds to every container.
func keepOnDisk(h *tar.Header) bool {
	name := strings.TrimPrefix(h.Name, "./")
	return name != ".dockerenv" && !strings.HasPrefix(name, "dev/")
}

var errDiskTime = fmt.Errorf("making the disk of the virtual machine took longer than %d minutes", int(diskTimeout.Minutes()))

func diskError(ctx context.Context, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return context.Canceled
	case context.Cause(ctx) == errDiskTime:
		return errDiskTime
	case ctx.Err() != nil: // the time the caller had
		return errors.New("the time was over before the disk of the virtual machine was made")
	case errors.Is(err, ext4.ErrTooBig):
		return fmt.Errorf("the image is too large for a virtual machine (at most %d GB and %d files)", diskMaxSize>>30, diskMaxFiles)
	}
	return fmt.Errorf("make the disk of the virtual machine: %w", err)
}

// roomyFile stops writing before the computer's own disk is full.
type roomyFile struct {
	*os.File
	dir  string
	next int64
}

func (f *roomyFile) WriteAt(b []byte, off int64) (int, error) {
	if off+int64(len(b)) > f.next {
		if free, ok := freeSpace(f.dir); ok && free < diskReserve {
			return 0, noRoom(f.dir, free)
		}
		f.next = off + int64(len(b)) + 64<<20
	}
	return f.File.WriteAt(b, off)
}

func noRoom(dir string, free int64) error {
	return fmt.Errorf("this computer has only %d MB left on the disk of %s", free>>20, dir)
}

// remove deletes the disks of these images. Runs that use one keep it until
// they end.
func (s *diskStore) remove(ids ...string) {
	if s == nil {
		return
	}
	for _, id := range ids {
		if id = strings.TrimPrefix(id, "sha256:"); imageHashRe.MatchString(id) {
			s.drop(id, 5*time.Second)
		}
	}
}

func (s *diskStore) drop(id string, patience time.Duration) {
	if _, err := os.Lstat(s.file(id, ".ext4")); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	unlock, err := lockFile(ctx, s.file(id, ".lock"))
	if err != nil {
		return // being made or handed over just now
	}
	defer unlock()
	for _, ext := range []string{".json", ".ext4", ".lock"} {
		_ = os.Remove(s.file(id, ext))
	}
}

// keptDisk is one disk in the store.
type keptDisk struct {
	id   string
	used time.Time
	info diskInfo
}

// list returns the kept disks, the last used one first.
func (s *diskStore) list() []keptDisk {
	files, _ := filepath.Glob(s.file("*", ".json"))
	var disks []keptDisk
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".json")
		id = id[strings.LastIndexByte(id, '-')+1:]
		st, err := os.Lstat(f)
		if info, ok := s.read(id); ok && err == nil {
			disks = append(disks, keptDisk{id: id, used: st.ModTime(), info: info})
		}
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].used.After(disks[j].used) })
	return disks
}

// prune keeps the disks used last, and clears away what a killed Kestiro left.
func (s *diskStore) prune(keep string) {
	room, n := int64(disksRoom), 0
	for _, d := range s.list() {
		old := d.info.Job && time.Since(d.used) > jobDiskAge
		if !d.info.Job {
			n++
			room -= d.info.Bytes
			old = n > disksKept || room < 0
		}
		if old && d.id != keep {
			s.drop(d.id, 0)
		}
	}
	unfinished, _ := filepath.Glob(filepath.Join(s.dir, "making-*"))
	for _, f := range unfinished {
		if st, err := os.Lstat(f); err == nil && time.Since(st.ModTime()) > 2*diskTimeout {
			_ = os.Remove(f)
		}
	}
}

// clear removes every kept disk that is not being made just now.
func (s *diskStore) clear() {
	if s == nil {
		return
	}
	for _, d := range s.list() {
		if !d.info.Job {
			s.drop(d.id, 0)
		}
	}
}

// imageSettings are the processor type an image is made for and the variables
// it sets.
func (d *Docker) imageSettings(ctx context.Context, image string) (arch string, env []string, err error) {
	ictx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, errOut, code, err := d.docker(ictx, nil, "image", "inspect", "--format", "{{.Architecture}}|{{json .Config.Env}}", image)
	if ctx.Err() != nil {
		return "", nil, ctx.Err()
	}
	arch, list, ok := strings.Cut(strings.TrimSpace(string(out)), "|")
	if err != nil || code != 0 || !ok {
		return "", nil, fmt.Errorf("read image %s: %s", image, redact.String(strings.TrimSpace(firstLine(errOut))))
	}
	if err := json.Unmarshal([]byte(list), &env); err != nil {
		return "", nil, fmt.Errorf("read image %s: %w", image, err)
	}
	return arch, env, nil
}

// exportImage streams the files of an image as a tar archive to read. The
// container made for it is never started.
func (d *Docker) exportImage(ctx context.Context, image string, read func(io.Reader) error) error {
	name := d.containerName(core.NewID("sbx"))
	defer d.remove(name)
	if err := d.create(ctx, []string{"create", "--name", name, "--label", "io.kestiro.sandbox=1", "--label", untilLabel(diskTimeout),
		"--network", "none", "--entrypoint", "", image, "true"}); err != nil {
		return err
	}
	ectx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := d.command(ectx, "export", name)
	errOut := newCappedBuffer(16 << 10)
	cmd.Stderr = errOut
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", d.engine(), err)
	}
	rerr := read(bufio.NewReaderSize(out, 1<<20))
	if rerr == nil {
		_, rerr = io.Copy(io.Discard, out)
	} else {
		stop()
	}
	werr := cmd.Wait()
	if msg := strings.TrimSpace(firstLine(errOut.Bytes())); msg != "" && werr != nil && ctx.Err() == nil && ectx.Err() == nil {
		return errors.New(redact.String(msg))
	}
	if rerr != nil {
		return rerr
	}
	return werr
}

// scratchDisk makes the empty disk a run writes to. room is what must fit on
// it. The file takes no space on the computer until something is written.
func scratchDisk(f *os.File, room int64) (int64, error) {
	size := room + room/16 + 256<<20
	w := ext4.NewWriter(f, ext4.Options{Size: size, FreeFiles: int(min(size/8192, 4_000_000)), Label: "kestiro-run"})
	return w.Close()
}
