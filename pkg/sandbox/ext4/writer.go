// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package ext4 writes ext4 disk images from a tar stream, without mounting
// anything, without root and without outside programs.
//
// Kestiro turns container images into disks for virtual machines with it.
// Such an image can hold anything an install script left behind, so its files
// are never unpacked on the computer: they go straight from the tar stream
// into data blocks of one image file. Names only ever become entries of a
// tree in memory, so no name and no link can lead out of the image.
//
// The usual tool for this, mke2fs, reads a tar stream only since version
// 1.47.1 and only when a second library is installed, which common Linux
// systems do not do.
//
// The images are plain: 4 KiB blocks, extents, no journal, no checksums.
// Every kernel since 3.15 can mount them.
package ext4

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"sort"
	"strings"
	"time"
)

const (
	blockSize      = 4096
	blocksPerGroup = 8 * blockSize
	inodeSize      = 256
	inodesPerBlock = blockSize / inodeSize
	descSize       = 32
	rootIno        = 2
	firstIno       = 11
	maxExtentLen   = 32768
	inlineExtents  = 4
	leafExtents    = (blockSize - 12) / 12
	maxLinks       = 65000
	maxName        = 255
	fastLink       = 60 // shorter link targets live in the inode
)

const (
	modeFIFO = 0x1000
	modeDir  = 0x4000
	modeReg  = 0x8000
	modeLink = 0xA000
)

// ErrTooBig means that the content does not fit in Options.MaxSize.
var ErrTooBig = errors.New("the disk would be larger than allowed")

// File is where an image is written. *os.File is one. It must be empty.
type File interface {
	io.WriterAt
	Truncate(size int64) error
}

// Options tune an image.
type Options struct {
	// MaxSize is the largest image to write, in bytes (default 16 GiB).
	MaxSize int64
	// MaxFiles is the largest number of files, folders and links (default 4 million).
	MaxFiles int
	// Size makes the image at least this large. What is not used is free
	// space, and takes no room in the image file as long as it stays free.
	Size int64
	// FreeFiles is how many more files must fit in the free space.
	FreeFiles int
	// Label is the volume name (16 bytes at most).
	Label string
}

type extent struct {
	file  uint32 // first block inside the file
	start uint32 // first block on the disk
	n     uint32
}

type node struct {
	mode     uint16
	uid, gid uint32
	mtime    time.Time
	size     int64
	extents  []extent
	leaves   []uint32 // blocks that hold extents when four are not enough
	target   string
	children map[string]*node

	ino   uint32
	up    uint32 // the folder above, for folders
	links uint32
}

func (n *node) dir() bool { return n.mode&0xF000 == modeDir }

// Writer builds one image.
type Writer struct {
	f     File
	opt   Options
	root  *node
	files int
	next  uint32 // next free block
	max   uint32 // blocks that data may use
	buf   []byte
	at    int64 // where buf goes
}

// NewWriter starts an image in f.
func NewWriter(f File, opt Options) *Writer {
	if opt.MaxSize <= 0 {
		opt.MaxSize = 16 << 30
	}
	if opt.Size > opt.MaxSize {
		opt.MaxSize = opt.Size
	}
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = 4_000_000
	}
	maxBlocks := uint32(min(opt.MaxSize/blockSize, math.MaxUint32/2))
	groups := (int64(maxBlocks) + blocksPerGroup - 1) / blocksPerGroup
	w := &Writer{f: f, opt: opt, max: maxBlocks, root: &node{mode: modeDir | 0o755, children: map[string]*node{}, mtime: time.Unix(0, 0)}}
	// Block 0 holds the superblock; the list of groups follows it.
	w.next = uint32(1 + (groups*descSize+blockSize-1)/blockSize)
	w.at = int64(w.next) * blockSize
	return w
}

func parts(name string) []string {
	c := strings.Trim(path.Clean("/"+name), "/")
	if c == "" {
		return nil
	}
	return strings.Split(c, "/")
}

// parent returns the folder an entry goes in, making it when it is missing.
func (w *Writer) parent(p []string) (*node, error) {
	n := w.root
	for _, name := range p[:len(p)-1] {
		c := n.children[name]
		if c == nil {
			c = &node{mode: modeDir | 0o755, children: map[string]*node{}, mtime: time.Unix(0, 0)}
			if err := w.set(n, name, c); err != nil {
				return nil, err
			}
		}
		if !c.dir() {
			return nil, fmt.Errorf("%q is inside something that is not a folder", strings.Join(p, "/"))
		}
		n = c
	}
	return n, nil
}

func (w *Writer) set(dir *node, name string, n *node) error {
	if len(name) > maxName || strings.ContainsRune(name, 0) {
		return fmt.Errorf("a file name of %d bytes cannot be stored", len(name))
	}
	if w.files++; w.files > w.opt.MaxFiles {
		return fmt.Errorf("%w: it has more than %d files", ErrTooBig, w.opt.MaxFiles)
	}
	dir.children[name] = n
	return nil
}

// Mkdir makes a folder, or gives an existing one this owner and mode. A file
// or link of that name is replaced.
func (w *Writer) Mkdir(name string, mode int64, uid, gid int) error {
	return w.Add(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: mode, Uid: uid, Gid: gid, ModTime: time.Unix(0, 0)}, nil)
}

// Add stores one tar entry. A later entry replaces an earlier one of the same
// name, but a folder keeps what is in it. Devices, pipes and extended
// attributes (file capabilities, for example) are left out.
func (w *Writer) Add(h *tar.Header, r io.Reader) error {
	p := parts(h.Name)
	n := &node{mode: uint16(h.Mode & 0o7777), uid: uint32(h.Uid), gid: uint32(h.Gid), mtime: h.ModTime} //nolint:gosec // masked, and ids are 32 bits
	if len(p) == 0 {
		if h.Typeflag == tar.TypeDir {
			w.root.mode, w.root.uid, w.root.gid, w.root.mtime = modeDir|n.mode, n.uid, n.gid, n.mtime
		}
		return nil
	}
	dir, err := w.parent(p)
	if err != nil {
		return err
	}
	name := p[len(p)-1]
	switch h.Typeflag {
	case tar.TypeDir:
		if old := dir.children[name]; old != nil && old.dir() {
			old.mode, old.uid, old.gid, old.mtime = modeDir|n.mode, n.uid, n.gid, n.mtime
			return nil
		}
		n.mode, n.children = n.mode|modeDir, map[string]*node{}
	case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
		n.mode |= modeReg
		if err := w.data(n, r, h.Size); err != nil {
			return fmt.Errorf("store %s: %w", h.Name, err)
		}
	case tar.TypeSymlink:
		if h.Linkname == "" || len(h.Linkname) >= blockSize || strings.ContainsRune(h.Linkname, 0) {
			return fmt.Errorf("the link %s cannot be stored", h.Name)
		}
		n.mode, n.target, n.size = modeLink|0o777, h.Linkname, int64(len(h.Linkname))
	case tar.TypeLink:
		t := w.root
		for _, x := range parts(h.Linkname) {
			if t = t.children[x]; t == nil {
				break
			}
		}
		if t == nil || t.dir() {
			return fmt.Errorf("%s is a second name for %s, which is not there", h.Name, h.Linkname)
		}
		n = t
	default:
		return nil
	}
	return w.set(dir, name, n)
}

// data streams size bytes into blocks of their own.
func (w *Writer) data(n *node, r io.Reader, size int64) error {
	if size == 0 {
		return nil
	}
	if size < 0 || size > int64(w.max-min(w.next, w.max))*blockSize {
		return ErrTooBig
	}
	n.size = size
	blocks := uint32((size + blockSize - 1) / blockSize) //nolint:gosec // checked against max above
	n.extents = extents(w.next, blocks)
	w.next += blocks
	if w.buf == nil {
		w.buf = make([]byte, 0, 1<<20)
	}
	for left := size; left > 0; {
		if len(w.buf) == cap(w.buf) {
			if err := w.flush(); err != nil {
				return err
			}
		}
		room := w.buf[len(w.buf):min(int64(cap(w.buf)), int64(len(w.buf))+left)]
		got, err := io.ReadFull(r, room)
		w.buf = w.buf[:len(w.buf)+got]
		left -= int64(got)
		if err != nil {
			return fmt.Errorf("it ended %d bytes early: %w", left, err)
		}
	}
	if pad := (blockSize - size%blockSize) % blockSize; pad > 0 {
		w.buf = append(w.buf, make([]byte, pad)...) // cap is a whole number of blocks
	}
	return nil
}

func extents(start, n uint32) []extent {
	var list []extent
	for at := uint32(0); at < n; {
		l := min(n-at, maxExtentLen)
		list = append(list, extent{file: at, start: start + at, n: l})
		at += l
	}
	return list
}

func (w *Writer) flush() error {
	if len(w.buf) == 0 {
		return nil
	}
	if _, err := w.f.WriteAt(w.buf, w.at); err != nil {
		return err
	}
	w.at += int64(len(w.buf))
	w.buf = w.buf[:0]
	return nil
}

// alloc takes n blocks after all data.
func (w *Writer) alloc(n uint32) (uint32, error) {
	if n > w.max || w.next > w.max-n {
		return 0, ErrTooBig
	}
	at := w.next
	w.next += n
	return at, nil
}

func (w *Writer) putBlock(at uint32, b []byte) error {
	_, err := w.f.WriteAt(b, int64(at)*blockSize)
	return err
}

// Close writes everything that describes the files and returns the size of
// the image in bytes.
func (w *Writer) Close() (int64, error) {
	if err := w.flush(); err != nil {
		return 0, err
	}
	nodes, err := w.number()
	if err != nil {
		return 0, err
	}
	for _, n := range nodes {
		if err := w.describe(n); err != nil {
			return 0, err
		}
	}
	return w.layout(nodes)
}

// number gives every live file its inode number and counts its names.
func (w *Writer) number() ([]*node, error) {
	w.root.ino, w.root.up, w.root.links = rootIno, rootIno, 2
	nodes := []*node{w.root}
	ino := uint32(firstIno)
	for i := 0; i < len(nodes); i++ {
		n := nodes[i]
		if !n.dir() {
			continue
		}
		for _, name := range names(n) {
			c := n.children[name]
			if c.ino == 0 {
				c.ino = ino
				ino++
				nodes = append(nodes, c)
			}
			c.links++
			if c.dir() {
				c.up = n.ino
				c.links++ // its own "."
				n.links++ // its ".."
			} else if c.links > maxLinks {
				return nil, fmt.Errorf("a file has more than %d names", maxLinks)
			}
		}
	}
	return nodes, nil
}

func names(n *node) []string {
	list := make([]string, 0, len(n.children))
	for name := range n.children {
		list = append(list, name)
	}
	sort.Strings(list)
	return list
}

// describe writes the blocks of folders, long link targets and long extent lists.
func (w *Writer) describe(n *node) error {
	switch {
	case n.dir():
		b := dirBlocks(n)
		n.size = int64(len(b))
		at, err := w.alloc(uint32(len(b) / blockSize)) //nolint:gosec // bounded by MaxFiles
		if err != nil {
			return err
		}
		n.extents = extents(at, uint32(len(b)/blockSize)) //nolint:gosec // as above
		if err := w.putBlock(at, b); err != nil {
			return err
		}
	case n.target != "" && len(n.target) >= fastLink:
		b := make([]byte, blockSize)
		copy(b, n.target)
		at, err := w.alloc(1)
		if err != nil {
			return err
		}
		n.extents = extents(at, 1)
		if err := w.putBlock(at, b); err != nil {
			return err
		}
	}
	if len(n.extents) <= inlineExtents {
		return nil
	}
	if len(n.extents) > inlineExtents*leafExtents {
		return ErrTooBig
	}
	for i := 0; i < len(n.extents); i += leafExtents {
		part := n.extents[i:min(i+leafExtents, len(n.extents))]
		b := make([]byte, blockSize)
		extentHeader(b, len(part), leafExtents, 0)
		for j, e := range part {
			putExtent(b[12+12*j:], e)
		}
		at, err := w.alloc(1)
		if err != nil {
			return err
		}
		n.leaves = append(n.leaves, at)
		if err := w.putBlock(at, b); err != nil {
			return err
		}
	}
	return nil
}
