// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package triage reads a compiled program (ELF, PE or Mach-O) without
// running it and reports its format, architecture, the exploit mitigations
// it was built with, and the risky library functions it imports. It is pure
// Go (debug/elf, debug/pe, debug/macho) and needs no external tool.
package triage

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// MaxSize is the largest file triage reads.
const MaxSize = 512 << 20

// Format names.
const (
	FormatELF     = "elf"
	FormatPE      = "pe"
	FormatMachO   = "macho"
	FormatUnknown = "unknown"
)

// Mitigations are the protections a program was built with. A nil field
// does not apply to the format (RELRO is ELF only, CFG is Windows only).
type Mitigations struct {
	PIE         *bool  `json:"pie,omitempty"`
	NX          *bool  `json:"nx,omitempty"`
	RELRO       string `json:"relro,omitempty"` // none, partial, full
	StackCanary *bool  `json:"stack_canary,omitempty"`
	Fortify     *bool  `json:"fortify,omitempty"`
	CFG         *bool  `json:"cfg,omitempty"`
	ASLR        *bool  `json:"aslr,omitempty"`
	CodeSigned  *bool  `json:"code_signed,omitempty"`
}

// Import is one imported function.
type Import struct {
	Name    string `json:"name"`
	Library string `json:"library,omitempty"`
}

// DangerousCall is an imported function that often leads to memory or
// command injection bugs when used with untrusted input.
type DangerousCall struct {
	Name     string        `json:"name"`
	Library  string        `json:"library,omitempty"`
	Class    string        `json:"class"`
	CWE      string        `json:"cwe"`
	Severity core.Severity `json:"severity"`
	Why      string        `json:"why"`
}

// Report is the result of triage.
type Report struct {
	Path        string          `json:"path"`
	Format      string          `json:"format"`
	Arch        string          `json:"arch,omitempty"`
	Bits        int             `json:"bits,omitempty"`
	Type        string          `json:"type,omitempty"` // executable, library, object
	SHA256      string          `json:"sha256"`
	Size        int64           `json:"size"`
	Mitigations Mitigations     `json:"mitigations"`
	Imports     []Import        `json:"imports"`
	Dangerous   []DangerousCall `json:"dangerous_calls"`
	Static      bool            `json:"statically_linked,omitempty"`
	Stripped    bool            `json:"stripped,omitempty"`
	Notes       []string        `json:"notes,omitempty"`
}

// ErrNotBinary is returned for files that are not ELF, PE or Mach-O.
var ErrNotBinary = errors.New("not a program file Kestiro can read (ELF, PE or Mach-O)")

// File triages the program at path.
func File(path string) (*Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%s is a folder, not a program file", path)
	}
	if fi.Size() > MaxSize {
		return nil, fmt.Errorf("%s is larger than %d MB", path, MaxSize>>20)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	rep, err := Bytes(b)
	if err != nil {
		return nil, err
	}
	rep.Path = path
	return rep, nil
}

// Detect returns the format of b from its first bytes.
func Detect(b []byte) string {
	switch {
	case len(b) >= 4 && bytes.Equal(b[:4], []byte(elf.ELFMAG)):
		return FormatELF
	case len(b) >= 2 && b[0] == 'M' && b[1] == 'Z':
		return FormatPE
	case len(b) >= 4:
		m := binary.LittleEndian.Uint32(b[:4])
		mb := binary.BigEndian.Uint32(b[:4])
		for _, v := range []uint32{macho.Magic32, macho.Magic64, macho.MagicFat} {
			if m == v || mb == v {
				return FormatMachO
			}
		}
	}
	return FormatUnknown
}

// Bytes triages a program held in memory.
func Bytes(b []byte) (*Report, error) {
	sum := sha256.Sum256(b)
	rep := &Report{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b)), Imports: []Import{}, Dangerous: []DangerousCall{}}
	var err error
	switch Detect(b) {
	case FormatELF:
		err = readELF(b, rep)
	case FormatPE:
		err = readPE(b, rep)
	case FormatMachO:
		err = readMachO(b, rep)
	default:
		return nil, ErrNotBinary
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(rep.Imports, func(i, j int) bool { return rep.Imports[i].Name < rep.Imports[j].Name })
	seen := map[string]bool{}
	for _, im := range rep.Imports {
		if d, ok := lookupDangerous(im.Name); ok && !seen[d.Name] {
			seen[d.Name] = true
			d.Library = im.Library
			rep.Dangerous = append(rep.Dangerous, d)
		}
	}
	sort.SliceStable(rep.Dangerous, func(i, j int) bool {
		if a, b := rep.Dangerous[i].Severity.Rank(), rep.Dangerous[j].Severity.Rank(); a != b {
			return a > b
		}
		return rep.Dangerous[i].Name < rep.Dangerous[j].Name
	})
	return rep, nil
}

func yes(v bool) *bool { return &v }

// --------------------------------------------------------------------- ELF

func readELF(b []byte, rep *Report) error {
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("read ELF file: %w", err)
	}
	defer f.Close()
	rep.Format = FormatELF
	rep.Arch = elfArch(f.Machine)
	rep.Bits = 32
	if f.Class == elf.ELFCLASS64 {
		rep.Bits = 64
	}
	hasInterp := false
	var stack *elf.Prog
	relro := false
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			hasInterp = true
		case elf.PT_GNU_STACK:
			stack = p
		case elf.PT_GNU_RELRO:
			relro = true
		}
	}
	flags1 := dynVal(f, elf.DT_FLAGS_1)
	flags := dynVal(f, elf.DT_FLAGS)
	switch f.Type {
	case elf.ET_EXEC:
		rep.Type = "executable"
		rep.Mitigations.PIE = yes(false)
	case elf.ET_DYN:
		pie := hasInterp || flags1&uint64(elf.DF_1_PIE) != 0
		rep.Mitigations.PIE = yes(pie)
		rep.Type = "library"
		if pie {
			rep.Type = "executable"
		}
	case elf.ET_REL:
		rep.Type = "object"
	default:
		rep.Type = strings.ToLower(f.Type.String())
	}
	rep.Mitigations.NX = yes(stack != nil && stack.Flags&elf.PF_X == 0)
	bindNow := len(dynValues(f, elf.DT_BIND_NOW)) > 0 || flags&uint64(elf.DF_BIND_NOW) != 0 || flags1&uint64(elf.DF_1_NOW) != 0
	switch {
	case relro && bindNow:
		rep.Mitigations.RELRO = "full"
	case relro:
		rep.Mitigations.RELRO = "partial"
	default:
		rep.Mitigations.RELRO = "none"
	}
	names := map[string]bool{}
	imps, err := f.ImportedSymbols()
	if err != nil || f.SectionByType(elf.SHT_DYNSYM) == nil {
		rep.Static = true
		rep.Notes = append(rep.Notes, "This program is statically linked, so the functions it uses are not listed as imports.")
	}
	for _, s := range imps {
		rep.Imports = append(rep.Imports, Import{Name: s.Name, Library: s.Library})
		names[s.Name] = true
	}
	if syms, err := f.Symbols(); err == nil {
		for _, s := range syms {
			names[s.Name] = true
		}
	} else {
		rep.Stripped = true
	}
	rep.Mitigations.StackCanary = yes(names["__stack_chk_fail"] || names["__stack_chk_guard"] || names["__intel_security_cookie"])
	fortify := false
	for n := range names {
		if strings.HasPrefix(n, "__") && strings.HasSuffix(n, "_chk") && n != "__stack_chk_fail" {
			fortify = true
		}
	}
	rep.Mitigations.Fortify = yes(fortify)
	return nil
}

// dynVal ORs every value of a dynamic tag (0 when absent).
func dynVal(f *elf.File, tag elf.DynTag) uint64 {
	var v uint64
	for _, x := range dynValues(f, tag) {
		v |= x
	}
	return v
}

func elfArch(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "x86_64"
	case elf.EM_386:
		return "x86"
	case elf.EM_AARCH64:
		return "arm64"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_RISCV:
		return "riscv"
	case elf.EM_MIPS:
		return "mips"
	case elf.EM_PPC64:
		return "ppc64"
	}
	return strings.ToLower(strings.TrimPrefix(m.String(), "EM_"))
}

// ---------------------------------------------------------------------- PE

// PE DllCharacteristics bits.
const (
	peHighEntropyVA = 0x0020
	peDynamicBase   = 0x0040
	peNXCompat      = 0x0100
	peGuardCF       = 0x4000
)

func readPE(b []byte, rep *Report) error {
	f, err := pe.NewFile(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("read PE file: %w", err)
	}
	defer f.Close()
	rep.Format = FormatPE
	switch f.Machine {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		rep.Arch, rep.Bits = "x86_64", 64
	case pe.IMAGE_FILE_MACHINE_I386:
		rep.Arch, rep.Bits = "x86", 32
	case pe.IMAGE_FILE_MACHINE_ARM64:
		rep.Arch, rep.Bits = "arm64", 64
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		rep.Arch, rep.Bits = "arm", 32
	default:
		rep.Arch = fmt.Sprintf("machine 0x%x", f.Machine)
	}
	rep.Type = "executable"
	if f.Characteristics&pe.IMAGE_FILE_DLL != 0 {
		rep.Type = "library"
	}
	var dll uint16
	var dirs []pe.DataDirectory
	var is64 bool
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		dll, dirs, is64 = oh.DllCharacteristics, oh.DataDirectory[:oh.NumberOfRvaAndSizes], true
	case *pe.OptionalHeader32:
		dll, dirs = oh.DllCharacteristics, oh.DataDirectory[:oh.NumberOfRvaAndSizes]
	default:
		return errors.New("read PE file: it has no optional header")
	}
	aslr := dll&peDynamicBase != 0
	rep.Mitigations.ASLR = yes(aslr)
	rep.Mitigations.PIE = yes(aslr)
	rep.Mitigations.NX = yes(dll&peNXCompat != 0)
	rep.Mitigations.CFG = yes(dll&peGuardCF != 0)
	if aslr && is64 && dll&peHighEntropyVA == 0 {
		rep.Notes = append(rep.Notes, "Address randomisation is on but without high entropy, so addresses are easier to guess.")
	}
	dir := func(i int) pe.DataDirectory {
		if i < len(dirs) {
			return dirs[i]
		}
		return pe.DataDirectory{}
	}
	rep.Mitigations.CodeSigned = yes(dir(pe.IMAGE_DIRECTORY_ENTRY_SECURITY).Size > 0)
	if *rep.Mitigations.CodeSigned {
		rep.Notes = append(rep.Notes, "It carries an embedded signature; Kestiro does not check who signed it.")
	}
	canary := false
	if lc := dir(pe.IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG); lc.VirtualAddress != 0 && lc.Size != 0 {
		off, width := uint32(0x3C), 4
		if is64 {
			off, width = 0x58, 8
		}
		if data, ok := peRead(f, lc.VirtualAddress+off, width); ok {
			var v uint64
			if width == 8 {
				v = binary.LittleEndian.Uint64(data)
			} else {
				v = uint64(binary.LittleEndian.Uint32(data))
			}
			canary = v != 0
		}
	}
	syms, err := f.ImportedSymbols()
	if err != nil {
		rep.Notes = append(rep.Notes, "The import table could not be read.")
	}
	for _, s := range syms {
		name, lib, _ := strings.Cut(s, ":")
		rep.Imports = append(rep.Imports, Import{Name: name, Library: strings.ToLower(lib)})
		if name == "__security_check_cookie" || name == "__security_init_cookie" {
			canary = true
		}
	}
	rep.Mitigations.StackCanary = yes(canary)
	if len(syms) == 0 && err == nil {
		rep.Static = true
	}
	return nil
}

// peRead reads n bytes at a relative virtual address.
func peRead(f *pe.File, rva uint32, n int) ([]byte, bool) {
	for _, s := range f.Sections {
		size := s.VirtualSize
		if s.Size > size {
			size = s.Size
		}
		if rva < s.VirtualAddress || rva >= s.VirtualAddress+size {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return nil, false
		}
		off := int(rva - s.VirtualAddress)
		if off+n > len(data) {
			return nil, false
		}
		return data[off : off+n], true
	}
	return nil, false
}

// ------------------------------------------------------------------- Mach-O

const (
	machoPIE             = 0x200000
	machoAllowStackExec  = 0x20000
	machoLCCodeSignature = 0x1d
)

func readMachO(b []byte, rep *Report) error {
	f, err := macho.NewFile(bytes.NewReader(b))
	if err != nil {
		ff, ferr := macho.NewFatFile(bytes.NewReader(b))
		if ferr != nil {
			return fmt.Errorf("read Mach-O file: %w", err)
		}
		defer ff.Close()
		if len(ff.Arches) == 0 {
			return errors.New("read Mach-O file: the universal file holds no programs")
		}
		var names []string
		for _, a := range ff.Arches {
			names = append(names, machoArch(a.Cpu))
		}
		rep.Notes = append(rep.Notes, "Universal file with "+strings.Join(names, ", ")+"; the first one is shown.")
		f = ff.Arches[0].File
	} else {
		defer f.Close()
	}
	rep.Format = FormatMachO
	rep.Arch = machoArch(f.Cpu)
	rep.Bits = 32
	if f.Magic == macho.Magic64 {
		rep.Bits = 64
	}
	switch f.Type {
	case macho.TypeExec:
		rep.Type = "executable"
	case macho.TypeDylib, macho.TypeBundle:
		rep.Type = "library"
	case macho.TypeObj:
		rep.Type = "object"
	}
	rep.Mitigations.PIE = yes(f.Flags&machoPIE != 0)
	rep.Mitigations.NX = yes(f.Flags&machoAllowStackExec == 0)
	signed := false
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) >= 4 && f.ByteOrder.Uint32(raw[:4]) == machoLCCodeSignature {
			signed = true
		}
	}
	rep.Mitigations.CodeSigned = yes(signed)
	syms, err := f.ImportedSymbols()
	if err != nil {
		rep.Static = true
		rep.Notes = append(rep.Notes, "The import table could not be read.")
	}
	canary, fortify := false, false
	for _, s := range syms {
		name := strings.TrimPrefix(s, "_")
		rep.Imports = append(rep.Imports, Import{Name: name})
		switch {
		case name == "__stack_chk_fail" || name == "__stack_chk_guard":
			canary = true
		case strings.HasPrefix(name, "__") && strings.HasSuffix(name, "_chk"):
			fortify = true
		}
	}
	rep.Mitigations.StackCanary = yes(canary)
	rep.Mitigations.Fortify = yes(fortify)
	if f.Symtab == nil {
		rep.Stripped = true
	}
	return nil
}

func machoArch(c macho.Cpu) string {
	switch c {
	case macho.CpuAmd64:
		return "x86_64"
	case macho.Cpu386:
		return "x86"
	case macho.CpuArm64:
		return "arm64"
	case macho.CpuArm:
		return "arm"
	}
	return strings.ToLower(c.String())
}

// Weaknesses lists the missing protections in plain words, most serious first.
func (r *Report) Weaknesses() []string {
	m := r.Mitigations
	var out []string
	no := func(p *bool) bool { return p != nil && !*p }
	if no(m.NX) {
		out = append(out, "The stack or data can be run as code (no NX).")
	}
	if no(m.PIE) {
		out = append(out, "The program loads at a fixed address (not position independent), so its code is easy to locate.")
	}
	if no(m.StackCanary) {
		out = append(out, "No stack protector, so stack buffer overflows are not caught.")
	}
	if m.RELRO == "none" {
		out = append(out, "No RELRO, so function pointers in the global offset table can be overwritten.")
	} else if m.RELRO == "partial" {
		out = append(out, "Only partial RELRO; the lazy-binding part of the global offset table stays writable.")
	}
	if no(m.CFG) {
		out = append(out, "Control Flow Guard is off.")
	}
	if no(m.Fortify) && len(r.Imports) > 0 {
		out = append(out, "Not built with source fortification (no checked string and memory functions).")
	}
	return out
}

// dynValues returns the values of a dynamic tag, or none when the file has
// no dynamic section.
func dynValues(f *elf.File, tag elf.DynTag) []uint64 {
	v, err := f.DynValue(tag)
	if err != nil {
		return nil
	}
	return v
}
