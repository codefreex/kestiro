// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package triage

// Builders for the tiny program files in testdata/. They write just enough
// of each format for the standard library readers: headers, program and
// section headers, a dynamic symbol table (ELF), an import table (PE) and a
// symbol table (Mach-O). The files are committed; TestFixtures_UpToDate
// keeps them in step with these builders (go test -run Fixtures -update).

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/binary"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the files in testdata")

var le = binary.LittleEndian

func pad(b *bytes.Buffer, align int) {
	for b.Len()%align != 0 {
		b.WriteByte(0)
	}
}

type elfSpec struct {
	pie, interp, nx, relro, bindNow, stripped bool
	imports                                   []string
}

// buildELF writes a little-endian ELF64 x86-64 file.
func buildELF(s elfSpec) []byte {
	const ehsize, phent, shent = 64, 56, 64
	// Strings.
	dynstr := []byte{0}
	nameOff := map[string]uint32{}
	addStr := func(tab *[]byte, n string) uint32 {
		off := uint32(len(*tab))
		*tab = append(append(*tab, n...), 0)
		return off
	}
	for _, n := range s.imports {
		nameOff[n] = addStr(&dynstr, n)
	}
	libc := addStr(&dynstr, "libc.so.6")
	var dynsym bytes.Buffer
	dynsym.Write(make([]byte, 24))
	for _, n := range s.imports {
		binary.Write(&dynsym, le, nameOff[n])
		dynsym.WriteByte(byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC))
		dynsym.WriteByte(0)
		binary.Write(&dynsym, le, uint16(elf.SHN_UNDEF))
		binary.Write(&dynsym, le, uint64(0))
		binary.Write(&dynsym, le, uint64(0))
	}
	var dyn bytes.Buffer
	put := func(tag elf.DynTag, v uint64) { binary.Write(&dyn, le, int64(tag)); binary.Write(&dyn, le, v) }
	put(elf.DT_NEEDED, uint64(libc))
	var f1, f uint64
	if s.pie {
		f1 |= uint64(elf.DF_1_PIE)
	}
	if s.bindNow {
		f1 |= uint64(elf.DF_1_NOW)
		f |= uint64(elf.DF_BIND_NOW)
	}
	put(elf.DT_FLAGS, f)
	put(elf.DT_FLAGS_1, f1)
	put(elf.DT_NULL, 0)
	interp := []byte("/lib64/ld-linux-x86-64.so.2\x00")
	strtab := []byte{0}
	mainOff := addStr(&strtab, "main")
	shstr := []byte{0}
	type sec struct {
		name    string
		typ     elf.SectionType
		data    []byte
		link    uint32
		entsize uint64
		off     uint64
		nameOff uint32
	}
	var secs []*sec
	add := func(name string, typ elf.SectionType, data []byte, link uint32, entsize uint64) int {
		secs = append(secs, &sec{name: name, typ: typ, data: data, link: link, entsize: entsize, nameOff: addStr(&shstr, name)})
		return len(secs) // index (the null section is 0)
	}
	if s.interp {
		add(".interp", elf.SHT_PROGBITS, interp, 0, 0)
	}
	strIdx := add(".dynstr", elf.SHT_STRTAB, dynstr, 0, 0)
	add(".dynsym", elf.SHT_DYNSYM, dynsym.Bytes(), uint32(strIdx), 24)
	dynIdx := add(".dynamic", elf.SHT_DYNAMIC, dyn.Bytes(), uint32(strIdx), 16)
	if !s.stripped {
		stIdx := add(".strtab", elf.SHT_STRTAB, strtab, 0, 0)
		var symtab bytes.Buffer
		symtab.Write(make([]byte, 24))
		binary.Write(&symtab, le, mainOff)
		symtab.WriteByte(byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_FUNC))
		symtab.WriteByte(0)
		binary.Write(&symtab, le, uint16(dynIdx))
		binary.Write(&symtab, le, uint64(0x1000))
		binary.Write(&symtab, le, uint64(16))
		add(".symtab", elf.SHT_SYMTAB, symtab.Bytes(), uint32(stIdx), 24)
	}
	shIdx := add(".shstrtab", elf.SHT_STRTAB, nil, 0, 0)
	secs[shIdx-1].data = shstr

	nph := 2 // GNU_STACK, DYNAMIC
	if s.interp {
		nph++
	}
	if s.relro {
		nph++
	}
	off := uint64(ehsize + nph*phent)
	for _, sc := range secs {
		off = (off + 7) &^ 7
		sc.off = off
		off += uint64(len(sc.data))
	}
	shoff := (off + 7) &^ 7

	var b bytes.Buffer
	ident := [16]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)}
	b.Write(ident[:])
	typ := elf.ET_EXEC
	if s.pie {
		typ = elf.ET_DYN
	}
	binary.Write(&b, le, uint16(typ))
	binary.Write(&b, le, uint16(elf.EM_X86_64))
	binary.Write(&b, le, uint32(elf.EV_CURRENT))
	binary.Write(&b, le, uint64(0x1000)) // entry
	binary.Write(&b, le, uint64(ehsize)) // phoff
	binary.Write(&b, le, shoff)
	binary.Write(&b, le, uint32(0))
	binary.Write(&b, le, uint16(ehsize))
	binary.Write(&b, le, uint16(phent))
	binary.Write(&b, le, uint16(nph))
	binary.Write(&b, le, uint16(shent))
	binary.Write(&b, le, uint16(len(secs)+1))
	binary.Write(&b, le, uint16(shIdx))
	prog := func(t elf.ProgType, flags elf.ProgFlag, off, size uint64) {
		binary.Write(&b, le, uint32(t))
		binary.Write(&b, le, uint32(flags))
		binary.Write(&b, le, off)
		binary.Write(&b, le, off) // vaddr
		binary.Write(&b, le, off) // paddr
		binary.Write(&b, le, size)
		binary.Write(&b, le, size)
		binary.Write(&b, le, uint64(8))
	}
	dynSec := secs[dynIdx-1]
	if s.interp {
		prog(elf.PT_INTERP, elf.PF_R, secs[0].off, uint64(len(interp)))
	}
	stackFlags := elf.PF_R | elf.PF_W
	if !s.nx {
		stackFlags |= elf.PF_X
	}
	prog(elf.PT_GNU_STACK, stackFlags, 0, 0)
	if s.relro {
		prog(elf.PT_GNU_RELRO, elf.PF_R, dynSec.off, uint64(len(dynSec.data)))
	}
	prog(elf.PT_DYNAMIC, elf.PF_R|elf.PF_W, dynSec.off, uint64(len(dynSec.data)))
	for _, sc := range secs {
		pad(&b, 8)
		b.Write(sc.data)
	}
	pad(&b, 8)
	b.Write(make([]byte, shent)) // null section
	for _, sc := range secs {
		binary.Write(&b, le, sc.nameOff)
		binary.Write(&b, le, uint32(sc.typ))
		binary.Write(&b, le, uint64(elf.SHF_ALLOC))
		binary.Write(&b, le, sc.off)
		binary.Write(&b, le, sc.off)
		binary.Write(&b, le, uint64(len(sc.data)))
		binary.Write(&b, le, sc.link)
		info := uint32(0)
		if sc.typ == elf.SHT_DYNSYM || sc.typ == elf.SHT_SYMTAB {
			info = 1
		}
		binary.Write(&b, le, info)
		binary.Write(&b, le, uint64(8))
		binary.Write(&b, le, sc.entsize)
	}
	return b.Bytes()
}

type peSpec struct {
	aslr, nx, cfg, gs, signed bool
	imports                   []string // all from msvcrt.dll
}

// buildPE writes a PE32+ x86-64 executable with two sections: .rdata
// (load configuration) and .idata (imports).
func buildPE(s peSpec) []byte {
	const fileAlign, rdataRVA, idataRVA = 0x200, 0x1000, 0x2000
	// .idata
	var id bytes.Buffer
	n := len(s.imports)
	descSize := 2 * 20
	iltOff := descSize
	iatOff := iltOff + (n+1)*8
	namesOff := iatOff + (n+1)*8
	var names bytes.Buffer
	var hintRVAs []uint32
	for _, imp := range s.imports {
		hintRVAs = append(hintRVAs, uint32(idataRVA+namesOff+names.Len()))
		binary.Write(&names, le, uint16(0))
		names.WriteString(imp)
		names.WriteByte(0)
		if names.Len()%2 != 0 {
			names.WriteByte(0)
		}
	}
	dllRVA := uint32(idataRVA + namesOff + names.Len())
	names.WriteString("msvcrt.dll\x00")
	binary.Write(&id, le, uint32(idataRVA+iltOff))
	binary.Write(&id, le, uint32(0))
	binary.Write(&id, le, uint32(0))
	binary.Write(&id, le, dllRVA)
	binary.Write(&id, le, uint32(idataRVA+iatOff))
	id.Write(make([]byte, 20))
	for rep := 0; rep < 2; rep++ {
		for _, r := range hintRVAs {
			binary.Write(&id, le, uint64(r))
		}
		binary.Write(&id, le, uint64(0))
	}
	id.Write(names.Bytes())
	idata := id.Bytes()
	// .rdata: a load configuration whose SecurityCookie (offset 0x58) is set for /GS.
	rdata := make([]byte, 0x100)
	le.PutUint32(rdata[0:], 0x100)
	if s.gs {
		le.PutUint64(rdata[0x58:], 0x140003000)
	}
	alignUp := func(v int) int { return (v + fileAlign - 1) &^ (fileAlign - 1) }
	rdataRaw := 0x200
	idataRaw := rdataRaw + alignUp(len(rdata))
	end := idataRaw + alignUp(len(idata))

	var dll uint16
	if s.aslr {
		dll |= peDynamicBase | peHighEntropyVA
	}
	if s.nx {
		dll |= peNXCompat
	}
	if s.cfg {
		dll |= peGuardCF
	}
	oh := pe.OptionalHeader64{
		Magic: 0x20b, MajorLinkerVersion: 14, SizeOfInitializedData: uint32(len(rdata) + len(idata)),
		AddressOfEntryPoint: rdataRVA, BaseOfCode: rdataRVA, ImageBase: 0x140000000, SectionAlignment: 0x1000, FileAlignment: fileAlign,
		MajorOperatingSystemVersion: 6, MajorSubsystemVersion: 6, SizeOfImage: 0x3000, SizeOfHeaders: 0x200, Subsystem: 3,
		DllCharacteristics: dll, SizeOfStackReserve: 0x100000, SizeOfStackCommit: 0x1000, SizeOfHeapReserve: 0x100000, SizeOfHeapCommit: 0x1000,
		NumberOfRvaAndSizes: 16,
	}
	oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_IMPORT] = pe.DataDirectory{VirtualAddress: idataRVA, Size: uint32(descSize)}
	oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG] = pe.DataDirectory{VirtualAddress: rdataRVA, Size: 0x100}
	var cert []byte
	if s.signed {
		cert = make([]byte, 16)
		le.PutUint32(cert[0:], 16)
		le.PutUint16(cert[4:], 0x200)
		le.PutUint16(cert[6:], 2)
		oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_SECURITY] = pe.DataDirectory{VirtualAddress: uint32(end), Size: 16}
	}
	var b bytes.Buffer
	dos := make([]byte, 0x80)
	dos[0], dos[1] = 'M', 'Z'
	le.PutUint32(dos[0x3c:], 0x80)
	b.Write(dos)
	b.WriteString("PE\x00\x00")
	binary.Write(&b, le, pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 2, SizeOfOptionalHeader: 240,
		Characteristics: pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_LARGE_ADDRESS_AWARE})
	binary.Write(&b, le, oh)
	sh := func(name string, rva, size, raw int) {
		var nm [8]uint8
		copy(nm[:], name)
		binary.Write(&b, le, pe.SectionHeader32{Name: nm, VirtualSize: uint32(size), VirtualAddress: uint32(rva), SizeOfRawData: uint32(alignUp(size)),
			PointerToRawData: uint32(raw), Characteristics: 0x40000040})
	}
	sh(".rdata", rdataRVA, len(rdata), rdataRaw)
	sh(".idata", idataRVA, len(idata), idataRaw)
	pad(&b, fileAlign)
	b.Write(rdata)
	pad(&b, fileAlign)
	b.Write(idata)
	pad(&b, fileAlign)
	b.Write(cert)
	return b.Bytes()
}

type machoSpec struct {
	pie, stackExec, signed bool
	imports                []string // without the leading underscore
}

// buildMachO writes a 64-bit little-endian Mach-O executable for arm64.
func buildMachO(s machoSpec) []byte {
	const hdr = 32
	strtab := []byte{' ', 0}
	var syms bytes.Buffer
	for _, n := range s.imports {
		off := uint32(len(strtab))
		strtab = append(append(strtab, "_"+n...), 0)
		binary.Write(&syms, le, off)
		syms.WriteByte(0x01) // N_EXT, undefined
		syms.WriteByte(0)
		binary.Write(&syms, le, uint16(0x0100)) // two-level library ordinal 1
		binary.Write(&syms, le, uint64(0))
	}
	for len(strtab)%8 != 0 {
		strtab = append(strtab, 0)
	}
	ncmds, cmdsize := 2, 24+80
	if s.signed {
		ncmds, cmdsize = 3, cmdsize+16
	}
	symoff := hdr + cmdsize
	stroff := symoff + syms.Len()
	sigoff := stroff + len(strtab)
	var b bytes.Buffer
	flags := uint32(0x1 | 0x4 | 0x80) // no undefined refs, dyld link, two-level
	if s.pie {
		flags |= machoPIE
	}
	if s.stackExec {
		flags |= machoAllowStackExec
	}
	for _, v := range []uint32{0xfeedfacf, 0x0100000c, 0, 2, uint32(ncmds), uint32(cmdsize), flags, 0} {
		binary.Write(&b, le, v)
	}
	for _, v := range []uint32{0x2, 24, uint32(symoff), uint32(len(s.imports)), uint32(stroff), uint32(len(strtab))} {
		binary.Write(&b, le, v)
	}
	dys := make([]uint32, 20)
	dys[0], dys[1] = 0xb, 80
	dys[6], dys[7] = 0, uint32(len(s.imports)) // iundefsym, nundefsym
	binary.Write(&b, le, dys)
	if s.signed {
		for _, v := range []uint32{machoLCCodeSignature, 16, uint32(sigoff), 16} {
			binary.Write(&b, le, v)
		}
	}
	b.Write(syms.Bytes())
	b.Write(strtab)
	if s.signed {
		sig := make([]byte, 16)
		binary.BigEndian.PutUint32(sig[0:], 0xfade0cc0)
		binary.BigEndian.PutUint32(sig[4:], 16)
		b.Write(sig)
	}
	return b.Bytes()
}

// fixtures are the committed program files and how each was built.
var fixtures = map[string]func() []byte{
	"elf-hardened.bin": func() []byte {
		return buildELF(elfSpec{pie: true, interp: true, nx: true, relro: true, bindNow: true,
			imports: []string{"__stack_chk_fail", "__memcpy_chk", "puts", "read"}})
	},
	"elf-weak.bin": func() []byte {
		return buildELF(elfSpec{stripped: true, imports: []string{"gets", "strcpy", "system", "printf", "recv"}})
	},
	"pe-hardened.bin": func() []byte {
		return buildPE(peSpec{aslr: true, nx: true, cfg: true, gs: true, signed: true, imports: []string{"fopen", "memcpy_s"}})
	},
	"pe-weak.bin": func() []byte {
		return buildPE(peSpec{imports: []string{"strcpy", "sprintf", "WinExec", "recv"}})
	},
	"macho-hardened.bin": func() []byte {
		return buildMachO(machoSpec{pie: true, signed: true, imports: []string{"__stack_chk_fail", "__strcpy_chk", "read"}})
	},
	"macho-weak.bin": func() []byte {
		return buildMachO(machoSpec{stackExec: true, imports: []string{"strcat", "popen", "tmpnam"}})
	},
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join("testdata", name)
}

func TestFixtures_UpToDate(t *testing.T) {
	for name, build := range fixtures {
		want := build()
		path := fixture(t, name)
		if *update {
			if err := os.MkdirAll("testdata", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run go test -run Fixtures -update)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from its builder (run go test -run Fixtures -update)", name)
		}
		if len(got) > 8<<10 {
			t.Errorf("%s is %d bytes; fixtures stay small", name, len(got))
		}
	}
}
