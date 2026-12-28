// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite" // rpm keeps its database in SQLite since 2020
)

// The rpm database of an image, in its three forms: SQLite (RHEL 9,
// Amazon Linux 2023), ndb (SUSE) and Berkeley DB (RHEL 8 and older, Amazon
// Linux 2). Each holds one header per installed package.

type rpmPackage struct {
	Name, Version, Release, Arch, Source, Vendor, Module, License string
	Epoch                                                         int
}

// evr is epoch:version-release, without an epoch of zero.
func (p rpmPackage) evr() string {
	v := p.Version + "-" + p.Release
	if p.Epoch > 0 {
		return fmt.Sprintf("%d:%s", p.Epoch, v)
	}
	return v
}

const (
	rpmMaxDB      = 512 << 20
	rpmMaxEntries = 1 << 16
)

var errRPM = errors.New("the package database is damaged")

// parseRPMHeader reads one stored header: the number of entries, the size
// of the data, the index and the data.
func parseRPMHeader(b []byte) (rpmPackage, error) {
	var p rpmPackage
	if len(b) < 8 {
		return p, errRPM
	}
	il, dl := int(binary.BigEndian.Uint32(b)), int(binary.BigEndian.Uint32(b[4:]))
	if il <= 0 || il > rpmMaxEntries || dl < 0 || dl > len(b) || 8+il*16+dl > len(b) {
		return p, errRPM
	}
	data := b[8+il*16 : 8+il*16+dl]
	// Each entry comes once; a second one with the same tag is not read.
	seen := map[uint32]bool{}
	str := func(off int) string {
		if off < 0 || off >= len(data) {
			return ""
		}
		s := data[off:]
		if i := indexByte(s, 0); i >= 0 {
			s = s[:i]
		}
		return string(s)
	}
	for i := 0; i < il; i++ {
		e := b[8+i*16:]
		tag, off := binary.BigEndian.Uint32(e), int(int32(binary.BigEndian.Uint32(e[8:])))
		if tag < 1000 || seen[tag] {
			continue
		}
		seen[tag] = true
		switch tag {
		case 1000:
			p.Name = str(off)
		case 1001:
			p.Version = str(off)
		case 1002:
			p.Release = str(off)
		case 1003:
			if off >= 0 && off+4 <= len(data) {
				p.Epoch = int(binary.BigEndian.Uint32(data[off:]))
			}
		case 1011:
			p.Vendor = str(off)
		case 1014:
			p.License = str(off)
		case 1022:
			p.Arch = str(off)
		case 1044:
			p.Source = str(off)
		case 5096:
			p.Module = str(off)
		}
	}
	if p.Name == "" || p.Version == "" {
		return p, errRPM
	}
	return p, nil
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// readRPM reads the database file name in one of the three forms.
func readRPM(fsys fs.FS, name string) ([]rpmPackage, error) {
	fi, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, err
	}
	if fi.Size() > rpmMaxDB {
		return nil, fmt.Errorf("%s is larger than %d MB", name, rpmMaxDB>>20)
	}
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, err
	}
	var blobs [][]byte
	switch {
	case strings.HasPrefix(string(b[:min(len(b), 16)]), "SQLite format 3"):
		wal, _ := readUpTo(fsys, name+"-wal", rpmMaxDB)
		blobs, err = sqliteBlobs(b, wal)
	case len(b) > 4 && string(b[:4]) == "RpmP":
		blobs, err = ndbBlobs(b)
	default:
		blobs, err = bdbBlobs(b)
	}
	if err != nil {
		return nil, err
	}
	var out []rpmPackage
	for _, h := range blobs {
		if p, err := parseRPMHeader(h); err == nil && p.Name != "gpg-pubkey" {
			out = append(out, p)
		}
	}
	if len(out) == 0 && len(blobs) > 0 {
		return nil, errRPM
	}
	return out, nil
}

// plainTableRe is a table without a computed column.
var plainTableRe = regexp.MustCompile(`(?i)^CREATE TABLE [^()]*\([\w\s,'"]*\)\s*$`)

// sqliteBlobs opens a copy, so the scanned files stay as they are.
func sqliteBlobs(b, wal []byte) ([][]byte, error) {
	dir, err := os.MkdirTemp("", "kestiro-rpm-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "rpmdb.sqlite")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return nil, err
	}
	if len(wal) > 0 {
		if err := os.WriteFile(file+"-wal", wal, 0o600); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: filepath.ToSlash(file)}).EscapedPath())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// rpm makes a plain table. A view or a computed column of that name can
	// give rows without end.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var made string
	if err := db.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'Packages'").Scan(&made); err != nil || !plainTableRe.MatchString(made) {
		return nil, errRPM
	}
	rows, err := db.QueryContext(ctx, "SELECT blob FROM Packages")
	if err != nil {
		return nil, fmt.Errorf("read the package database: %w", err)
	}
	defer rows.Close()
	var out [][]byte
	left := len(b) + len(wal)
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		if left -= len(h) + 1; left < 0 {
			return nil, errRPM
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ndbBlobs reads the ndb form: pages of slots, each naming a run of 16-byte
// blocks that starts with a small head.
func ndbBlobs(b []byte) ([][]byte, error) {
	le := binary.LittleEndian
	if len(b) < 32 {
		return nil, errRPM
	}
	pages := int(le.Uint32(b[12:]))
	if pages <= 0 || pages > 2048 || pages*4096 > len(b) {
		return nil, errRPM
	}
	var out [][]byte
	left := int64(len(b)) // each byte belongs to one package at most
	for at := 32; at+16 <= pages*4096; at += 16 {
		if string(b[at:at+4]) != "Slot" {
			continue
		}
		idx, off := le.Uint32(b[at+4:]), int64(le.Uint32(b[at+8:]))*16
		if idx == 0 || off == 0 {
			continue // a free slot
		}
		if off+16 > int64(len(b)) || string(b[off:off+4]) != "BlbS" || le.Uint32(b[off+4:]) != idx {
			return nil, errRPM
		}
		n := int64(le.Uint32(b[off+12:]))
		if left -= n; left < 0 || off+16+n > int64(len(b)) {
			return nil, errRPM
		}
		out = append(out, b[off+16:off+16+n])
	}
	return out, nil
}

// bdbBlobs reads the values of a Berkeley DB hash table.
func bdbBlobs(b []byte) ([][]byte, error) {
	if len(b) < 512 {
		return nil, errRPM
	}
	var bo binary.ByteOrder = binary.LittleEndian
	const hashMagic = 0x00061561
	if bo.Uint32(b[12:]) != hashMagic {
		if bo = binary.BigEndian; bo.Uint32(b[12:]) != hashMagic {
			return nil, errors.New("the package database has a form Kestiro does not know")
		}
	}
	size := int(bo.Uint32(b[20:]))
	last := int(bo.Uint32(b[32:]))
	if size < 512 || size > 65536 || size&(size-1) != 0 || b[24] != 0 || (last+1)*size > len(b) {
		return nil, errRPM
	}
	page := func(n int) []byte {
		if n <= 0 || n > last || (n+1)*size > len(b) {
			return nil
		}
		return b[n*size : (n+1)*size]
	}
	var out [][]byte
	left := len(b) // each byte belongs to one package at most
	for n := 1; n <= last; n++ {
		pg := page(n)
		if pg == nil {
			break
		}
		if t := pg[25]; t != 2 && t != 13 { // not a page of the table
			continue
		}
		items := int(bo.Uint16(pg[20:]))
		if 26+items*2 > size {
			return nil, errRPM
		}
		for i := 1; i < items; i += 2 { // keys and values take turns
			off, end := int(bo.Uint16(pg[26+i*2:])), int(bo.Uint16(pg[26+(i-1)*2:]))
			if off >= size || end > size || off >= end {
				continue
			}
			switch pg[off] {
			case 1: // the value stands here
				if left -= end - off; left < 0 {
					return nil, errRPM
				}
				out = append(out, pg[off+1:end])
			case 3: // the value has pages of its own
				if off+12 > size {
					return nil, errRPM
				}
				next, total := int(bo.Uint32(pg[off+4:])), int(bo.Uint32(pg[off+8:]))
				if left -= total; left < 0 || total < 0 {
					return nil, errRPM
				}
				v := make([]byte, 0, total)
				for next != 0 && len(v) < total {
					o := page(next)
					if o == nil || o[25] != 7 {
						return nil, errRPM
					}
					n := int(bo.Uint16(o[22:]))
					if 26+n > size || n == 0 {
						return nil, errRPM
					}
					v = append(v, o[26:26+n]...)
					next = int(bo.Uint32(o[16:]))
				}
				out = append(out, v)
			}
		}
	}
	// One entry only counts the packages; it is dropped when headers are read.
	return out, nil
}
