// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ext4

import (
	"crypto/rand"
	"encoding/binary"
	"time"
)

var le = binary.LittleEndian

// Feature bits, as the ext4 documentation names them.
const (
	compatExtAttr     = 0x8
	compatDirIndex    = 0x20
	compatSparseSuper = 0x200 // sparse_super2: no copies of the superblock

	incompatFiletype = 0x2
	incompatExtents  = 0x40
	incompatFlexBG   = 0x200 // a group's own blocks may be anywhere

	roCompatLargeFile  = 0x2
	roCompatHugeFile   = 0x8
	roCompatDirNlink   = 0x20
	roCompatExtraIsize = 0x40

	flagExtents = 0x80000
	extentMagic = 0xF30A
)

func extentHeader(b []byte, n, most, depth int) {
	le.PutUint16(b[0:], extentMagic)
	le.PutUint16(b[2:], uint16(n))     //nolint:gosec // at most leafExtents
	le.PutUint16(b[4:], uint16(most))  //nolint:gosec // as above
	le.PutUint16(b[6:], uint16(depth)) //nolint:gosec // 0 or 1
}

func putExtent(b []byte, e extent) {
	le.PutUint32(b[0:], e.file)
	le.PutUint16(b[4:], uint16(e.n)) //nolint:gosec // at most maxExtentLen
	le.PutUint32(b[8:], e.start)
}

// dirBlocks lists a folder the way ext4 stores it.
func dirBlocks(n *node) []byte {
	var out []byte
	block := make([]byte, 0, blockSize)
	last := 0 // where the newest entry of the block starts
	done := func() {
		le.PutUint16(block[last+4:], uint16(blockSize-last)) //nolint:gosec // at most a block
		out = append(out, block...)
		out = append(out, make([]byte, blockSize-len(block))...)
		block, last = block[:0], 0
	}
	add := func(ino uint32, name string, kind byte) {
		size := 8 + (len(name)+3)&^3
		if len(block)+size > blockSize {
			done()
		}
		last = len(block)
		e := make([]byte, size)
		le.PutUint32(e[0:], ino)
		le.PutUint16(e[4:], uint16(size)) //nolint:gosec // at most 264
		e[6], e[7] = byte(len(name)), kind
		copy(e[8:], name)
		block = append(block, e...)
	}
	add(n.ino, ".", 2)
	add(n.up, "..", 2)
	for _, name := range names(n) {
		c := n.children[name]
		kind := byte(1)
		switch c.mode & 0xF000 {
		case modeDir:
			kind = 2
		case modeLink:
			kind = 7
		}
		add(c.ino, name, kind)
	}
	done()
	return out
}

// inode is one entry of the table of files.
func (n *node) inode() []byte {
	b := make([]byte, inodeSize)
	le.PutUint16(b[0:], n.mode)
	le.PutUint16(b[2:], uint16(n.uid)) //nolint:gosec // low half
	le.PutUint32(b[4:], uint32(n.size))
	sec, extra := stamp(n.mtime)
	for _, at := range []int{8, 12, 16, 144} { // read, changed, written, made
		le.PutUint32(b[at:], sec)
	}
	le.PutUint16(b[24:], uint16(n.gid)) //nolint:gosec // low half
	links := n.links
	if n.dir() && links > maxLinks {
		links = 1 // dir_nlink: "many"
	}
	le.PutUint16(b[26:], uint16(links)) //nolint:gosec // at most maxLinks
	blocks := uint64(len(n.leaves))
	for _, e := range n.extents {
		blocks += uint64(e.n)
	}
	sectors := blocks * (blockSize / 512)
	le.PutUint32(b[28:], uint32(sectors))
	le.PutUint16(b[116:], uint16(sectors>>32)) //nolint:gosec // 48 bits
	le.PutUint32(b[108:], uint32(n.size>>32))  //nolint:gosec // high half
	le.PutUint16(b[120:], uint16(n.uid>>16))
	le.PutUint16(b[122:], uint16(n.gid>>16))
	le.PutUint16(b[128:], 32) // size of the extra fields
	for _, at := range []int{132, 136, 140, 148} {
		le.PutUint32(b[at:], extra)
	}
	area := b[40:100]
	switch {
	case n.target != "" && len(n.target) < fastLink:
		copy(area, n.target)
		return b
	case len(n.leaves) > 0:
		extentHeader(area, len(n.leaves), inlineExtents, 1)
		for i, leaf := range n.leaves {
			e := area[12+12*i:]
			le.PutUint32(e[0:], n.extents[i*leafExtents].file)
			le.PutUint32(e[4:], leaf)
		}
	default:
		extentHeader(area, len(n.extents), inlineExtents, 0)
		for i, e := range n.extents {
			putExtent(area[12+12*i:], e)
		}
	}
	le.PutUint32(b[32:], flagExtents)
	return b
}

// stamp splits a time into the old 32-bit field and the extra one.
func stamp(t time.Time) (sec, extra uint32) {
	s := t.Unix()
	if t.IsZero() || s < -1<<31 || s >= 1<<34-1<<31 {
		return 0, 0
	}
	return uint32(s), uint32(t.Nanosecond())<<2 | uint32((s-int64(int32(s)))>>32)&3 //nolint:gosec // split on purpose
}

// layout places the tables behind the data and writes them.
func (w *Writer) layout(nodes []*node) (int64, error) {
	inodes := uint32(firstIno - 1 + len(nodes) - 1 + w.opt.FreeFiles) //nolint:gosec // bounded by MaxFiles
	size := max(w.next, uint32(w.opt.Size/blockSize))                 //nolint:gosec // bounded by MaxSize
	var groups, perGroup, own uint32
	for groups = 1; ; {
		perGroup = (inodes + groups - 1) / groups
		perGroup = max(inodesPerBlock, (perGroup+inodesPerBlock-1)/inodesPerBlock*inodesPerBlock)
		if perGroup > blocksPerGroup {
			groups++
			continue
		}
		own = 2 + perGroup/inodesPerBlock
		size = max(size, w.next+groups*own, (groups-1)*blocksPerGroup+64)
		if need := (size + blocksPerGroup - 1) / blocksPerGroup; need > groups {
			groups = need
			continue
		}
		break
	}
	if uint64(size) > uint64(w.max) {
		return 0, ErrTooBig
	}
	tables := w.next
	end := tables + groups*own

	used := newBits(groups * blocksPerGroup)
	used.set(0, 1+(groups*descSize+blockSize-1)/blockSize)
	used.set(tables, end-tables)
	used.set(size, groups*blocksPerGroup-size) // past the end of the disk
	dirs := make([]uint32, groups)
	for _, n := range nodes {
		for _, e := range n.extents {
			used.set(e.start, e.n)
		}
		for _, l := range n.leaves {
			used.set(l, 1)
		}
		if n.dir() {
			dirs[(n.ino-1)/perGroup]++
		}
	}
	taken := newBits(max(groups*perGroup, blocksPerGroup))
	taken.set(0, uint32(firstIno-1+len(nodes)-1)) //nolint:gosec // bounded by MaxFiles

	if err := w.inodeTables(nodes, tables, own, perGroup); err != nil {
		return 0, err
	}
	desc := make([]byte, (groups*descSize+blockSize-1)/blockSize*blockSize)
	var freeBlocks, freeInodes uint32
	for g := range groups {
		at := tables + g*own
		blockMap := used.part(g*blocksPerGroup, blocksPerGroup)
		inodeMap := make([]byte, blockSize)
		copy(inodeMap, taken.part(g*perGroup, perGroup))
		for i := perGroup / 8; i < blockSize; i++ {
			inodeMap[i] = 0xFF // no such inodes
		}
		if err := w.putBlock(at, blockMap); err != nil {
			return 0, err
		}
		if err := w.putBlock(at+1, inodeMap); err != nil {
			return 0, err
		}
		fb := blocksPerGroup - count(blockMap)
		fi := perGroup - count(inodeMap[:perGroup/8])
		freeBlocks += fb
		freeInodes += fi
		d := desc[g*descSize:]
		le.PutUint32(d[0:], at)
		le.PutUint32(d[4:], at+1)
		le.PutUint32(d[8:], at+2)
		le.PutUint16(d[12:], uint16(fb))      //nolint:gosec // at most 32768
		le.PutUint16(d[14:], uint16(fi))      //nolint:gosec // at most 32768
		le.PutUint16(d[16:], uint16(dirs[g])) //nolint:gosec // at most 32768
	}
	if err := w.putBlock(1, desc); err != nil {
		return 0, err
	}
	if err := w.f.Truncate(int64(size) * blockSize); err != nil {
		return 0, err
	}
	sb := w.super(size, groups*perGroup, perGroup, freeBlocks, freeInodes)
	if _, err := w.f.WriteAt(sb, 1024); err != nil {
		return 0, err
	}
	return int64(size) * blockSize, nil
}

// inodeTables writes the entries, which are numbered without gaps.
func (w *Writer) inodeTables(nodes []*node, tables, own, perGroup uint32) error {
	block := make([]byte, blockSize)
	at, dirty := uint32(0), false
	for _, n := range nodes {
		i := n.ino - 1
		b := tables + i/perGroup*own + 2 + i%perGroup/inodesPerBlock
		if dirty && b != at {
			if err := w.putBlock(at, block); err != nil {
				return err
			}
			clear(block)
		}
		at, dirty = b, true
		copy(block[i%perGroup%inodesPerBlock*inodeSize:], n.inode())
	}
	return w.putBlock(at, block)
}

func (w *Writer) super(blocks, inodes, perGroup, freeBlocks, freeInodes uint32) []byte {
	b := make([]byte, 1024)
	put := func(at int, v uint32) { le.PutUint32(b[at:], v) }
	put16 := func(at int, v uint16) { le.PutUint16(b[at:], v) }
	put(0, inodes)
	put(4, blocks)
	put(12, freeBlocks)
	put(16, freeInodes)
	put(24, 2) // 1024 << 2 = 4096
	put(28, 2)
	put(32, blocksPerGroup)
	put(36, blocksPerGroup)
	put(40, perGroup)
	now := uint32(time.Now().Unix()) //nolint:gosec // good until 2106
	put(48, now)
	put16(54, 0xFFFF) // no check after so many mounts
	put16(56, 0xEF53)
	put16(58, 1) // clean
	put16(60, 2) // on an error, go read-only
	put(64, now)
	put(76, 1) // revision with these features
	put(84, firstIno)
	put16(88, inodeSize)
	put(92, compatExtAttr|compatDirIndex|compatSparseSuper)
	put(96, incompatFiletype|incompatExtents|incompatFlexBG)
	put(100, roCompatLargeFile|roCompatHugeFile|roCompatDirNlink|roCompatExtraIsize)
	_, _ = rand.Read(b[104:120]) // the volume's own number
	b[110], b[112] = b[110]&0x0F|0x40, b[112]&0x3F|0x80
	copy(b[120:136], w.opt.Label)
	_, _ = rand.Read(b[236:252]) // hash seed
	b[252] = 1                   // half MD4
	put(264, now)
	put16(348, 32)
	put16(350, 32)
	put(352, 1) // signed hash
	return b
}

// bitmap has one bit per block or inode.
type bitmap []byte

func newBits(n uint32) bitmap { return make(bitmap, (n+7)/8) }

func (b bitmap) set(from, n uint32) {
	for ; n > 0 && from%8 != 0; n-- {
		b[from/8] |= 1 << (from % 8)
		from++
	}
	for ; n >= 8; n -= 8 {
		b[from/8] = 0xFF
		from += 8
	}
	for ; n > 0; n-- {
		b[from/8] |= 1 << (from % 8)
		from++
	}
}

func (b bitmap) part(from, n uint32) []byte { return b[from/8 : (from+n)/8] }
