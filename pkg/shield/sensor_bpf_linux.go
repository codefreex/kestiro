// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// The eBPF programs are written here as instructions, so the build needs no
// C compiler and the sensor needs no files next to it. They attach to the
// kernel's stable tracepoints and use only helpers that any program may
// use: they say what happened and which process did it, and everything else
// is read from /proc.

// What a program reports, in the order of the fields.
const (
	bpfKind = 0  // uint32
	bpfPID  = 8  // uint64: process ID in the upper half
	bpfUID  = 16 // uint64: user ID in the lower half
	bpfComm = 24 // 16 bytes
	bpfArg  = 40 // uint64
	bpfAddr = 48 // 16 bytes
	// Who started the program, as bpfPID, bpfUID and bpfComm.
	bpfParent = 64 // 32 bytes
	bpfSize   = 96
	bpfFrame  = -bpfSize
)

const (
	bpfExec = iota + 1
	bpfConnect
	bpfSyscall // bpfSyscall + index into watchedCalls
)

type watchedCall struct {
	name  string
	title string
	// only keeps calls whose first argument has one of these bits, or with
	// equal set, has this value.
	only  int32
	equal bool
}

// watchedCalls are system calls that containers have no business making.
// The common user of each on the host itself is the container engine, which
// is why only calls from inside a container count.
var watchedCalls = []watchedCall{
	{name: "setns", title: "entered another namespace"},
	{name: "unshare", title: "made a new user namespace", only: unix.CLONE_NEWUSER},
	{name: "mount", title: "mounted a file system"},
	{name: "init_module", title: "loaded a kernel module"},
	{name: "finit_module", title: "loaded a kernel module"},
	{name: "ptrace", title: "attached to another process", only: unix.PTRACE_ATTACH, equal: true},
	{name: "ptrace", title: "attached to another process", only: unix.PTRACE_SEIZE, equal: true},
}

func store64(to int16, from asm.Register) asm.Instruction {
	return asm.StoreMem(asm.RFP, bpfFrame+to, from, asm.DWord)
}

// report builds a program that fills a report and hands it over. fields are
// the instructions between, with the tracepoint record in R6.
func report(kind int32, out *ebpf.Map, filter, fields asm.Instructions) *ebpf.ProgramSpec {
	in := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1)}
	in = append(in, filter...)
	in = append(in, asm.Mov.Imm(asm.R1, 0))
	for i := int16(0); i < bpfSize; i += 8 {
		in = append(in, store64(i, asm.R1))
	}
	in = append(in, asm.StoreImm(asm.RFP, bpfFrame+bpfKind, int64(kind), asm.Word),
		asm.FnGetCurrentPidTgid.Call(), store64(bpfPID, asm.R0),
		asm.FnGetCurrentUidGid.Call(), store64(bpfUID, asm.R0),
		asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, bpfFrame+bpfComm), asm.Mov.Imm(asm.R2, 16), asm.FnGetCurrentComm.Call())
	in = append(in, fields...)
	in = append(in, asm.LoadMapPtr(asm.R1, out.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, bpfFrame), asm.Mov.Imm(asm.R3, bpfSize), asm.Mov.Imm(asm.R4, 0),
		asm.FnRingbufOutput.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"), asm.Return())
	return &ebpf.ProgramSpec{Type: ebpf.TracePoint, Instructions: in, License: "Apache-2.0"}
}

// rememberParent keeps who starts each process. A program that ends at once
// cannot be asked any more, and its parent is what gives a web shell away.
func rememberParent(started *ebpf.Map, child int16) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{Type: ebpf.TracePoint, License: "Apache-2.0", Instructions: asm.Instructions{
		asm.LoadMem(asm.R1, asm.R1, child, asm.Word), asm.StoreMem(asm.RFP, -4, asm.R1, asm.Word),
		asm.FnGetCurrentPidTgid.Call(), asm.StoreMem(asm.RFP, -40, asm.R0, asm.DWord),
		asm.FnGetCurrentUidGid.Call(), asm.StoreMem(asm.RFP, -32, asm.R0, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, -24), asm.Mov.Imm(asm.R2, 16), asm.FnGetCurrentComm.Call(),
		asm.LoadMapPtr(asm.R1, started.FD()), asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4), asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -40),
		asm.Mov.Imm(asm.R4, 0), asm.FnMapUpdateElem.Call(),
		asm.Mov.Imm(asm.R0, 0), asm.Return(),
	}}
}

// recallParent adds what rememberParent kept to a report.
func recallParent(started *ebpf.Map) asm.Instructions {
	in := asm.Instructions{asm.FnGetCurrentPidTgid.Call(), asm.RSh.Imm(asm.R0, 32), asm.StoreMem(asm.RFP, bpfFrame-8, asm.R0, asm.Word),
		asm.LoadMapPtr(asm.R1, started.FD()), asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, bpfFrame-8), asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "unknown")}
	for i := int16(0); i < 32; i += 8 {
		in = append(in, asm.LoadMem(asm.R1, asm.R0, i, asm.DWord), store64(bpfParent+i, asm.R1))
	}
	return append(in, asm.Mov.Imm(asm.R1, 0).WithSymbol("unknown"))
}

// fieldOffset finds a field in the record of a tracepoint. Some move from
// one kernel version to the next.
func fieldOffset(where, field string) (int16, error) {
	for _, dir := range []string{"/sys/kernel/tracing/events/", "/sys/kernel/debug/tracing/events/"} {
		b, err := os.ReadFile(dir + where + "/format")
		if err != nil {
			continue
		}
		if m := regexp.MustCompile(`\s` + field + `;\s*offset:(\d+);`).FindSubmatch(b); m != nil {
			n, err := strconv.ParseInt(string(m[1]), 10, 16)
			return int16(n), err
		}
	}
	return 0, fmt.Errorf("%s has no field %s", where, field)
}

func bpfPrograms(out, started *ebpf.Map) (map[string][]*ebpf.ProgramSpec, error) {
	child, err := fieldOffset("sched/sched_process_fork", "child_pid")
	if err != nil {
		return nil, err
	}
	load := func(dst asm.Register, at int16, size asm.Size) asm.Instruction {
		return asm.LoadMem(dst, asm.R6, at, size)
	}
	// A connection a program opens goes from "closed" (7) to "asked" (2),
	// while the program that opens it is running.
	connect := asm.Instructions{load(asm.R1, 16, asm.Word), asm.JNE.Imm(asm.R1, 7, "exit"), load(asm.R1, 20, asm.Word), asm.JNE.Imm(asm.R1, 2, "exit")}
	addr := asm.Instructions{load(asm.R1, 24, asm.DWord), store64(bpfArg, asm.R1),
		load(asm.R1, 56, asm.DWord), store64(bpfAddr, asm.R1), load(asm.R1, 64, asm.DWord), store64(bpfAddr+8, asm.R1)}
	ps := map[string][]*ebpf.ProgramSpec{
		"sched/sched_process_fork": {rememberParent(started, child)},
		"sched/sched_process_exec": {report(bpfExec, out, nil, recallParent(started))},
		"sock/inet_sock_set_state": {report(bpfConnect, out, connect, addr)},
	}
	for i, c := range watchedCalls {
		var filter asm.Instructions
		switch {
		case c.equal:
			filter = asm.Instructions{load(asm.R1, 16, asm.DWord), asm.JNE.Imm(asm.R1, c.only, "exit")}
		case c.only != 0:
			filter = asm.Instructions{load(asm.R1, 16, asm.DWord), asm.And.Imm(asm.R1, c.only), asm.JEq.Imm(asm.R1, 0, "exit")}
		}
		key := "syscalls/sys_enter_" + c.name
		ps[key] = append(ps[key], report(bpfSyscall+int32(i), out, filter, append(asm.Instructions{load(asm.R1, 16, asm.DWord), store64(bpfArg, asm.R1)}, recallParent(started)...)))
	}
	return ps, nil
}

// errNoBPF means that the kernel does not let the sensor use eBPF.
var errNoBPF = errors.New("this kernel does not run the eBPF programs")

type bpfSensor struct {
	out    *ebpf.Map
	reader *ringbuf.Reader
	close  []func() error
}

func (s *bpfSensor) Close() {
	for i := len(s.close) - 1; i >= 0; i-- {
		_ = s.close[i]()
	}
}

// openBPF loads the programs. A failure wraps errNoBPF, and the sensor then
// uses the older kernel interfaces.
func openBPF() (_ *bpfSensor, err error) {
	s := &bpfSensor{}
	defer func() {
		if err != nil {
			s.Close()
			err = fmt.Errorf("%w: %w", errNoBPF, err)
		}
	}()
	s.out, err = ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 1 << 20})
	if err != nil {
		return nil, err
	}
	s.close = append(s.close, s.out.Close)
	started, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LRUHash, KeySize: 4, ValueSize: 32, MaxEntries: 16384})
	if err != nil {
		return nil, err
	}
	s.close = append(s.close, started.Close)
	programs, err := bpfPrograms(s.out, started)
	if err != nil {
		return nil, err
	}
	for where, specs := range programs {
		for _, spec := range specs {
			p, err := ebpf.NewProgram(spec)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			s.close = append(s.close, p.Close)
			group, name, _ := strings.Cut(where, "/")
			l, err := link.Tracepoint(group, name, p, nil)
			if errors.Is(err, os.ErrNotExist) && group == "syscalls" {
				continue // a kernel built without this call
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", where, err)
			}
			s.close = append(s.close, l.Close)
		}
	}
	s.reader, err = ringbuf.NewReader(s.out)
	if err != nil {
		return nil, err
	}
	s.close = append(s.close, s.reader.Close)
	return s, nil
}

func (s *bpfSensor) watch(ctx context.Context, sink func(HostEvent)) error {
	stop := context.AfterFunc(ctx, func() { s.reader.Close() })
	defer stop()
	self := os.Getpid()
	known := parents{}
	var rec ringbuf.Record
	for {
		if err := s.reader.ReadInto(&rec); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read host activity: %w", err)
		}
		b := rec.RawSample
		if len(b) < bpfSize {
			continue
		}
		ne := binary.NativeEndian
		e := HostEvent{Time: time.Now().UTC(), PID: int(ne.Uint64(b[bpfPID:]) >> 32), UID: int(uint32(ne.Uint64(b[bpfUID:])))}
		if e.PID == self {
			continue
		}
		e.EUID = e.UID
		e.Comm, _, _ = strings.Cut(string(b[bpfComm:bpfComm+16]), "\x00")
		arg := ne.Uint64(b[bpfArg:])
		if by := b[bpfParent:]; ne.Uint64(by) != 0 {
			e.PPID, e.ParentUID = int(ne.Uint64(by)>>32), int(uint32(ne.Uint64(by[8:])))
			e.ParentComm, _, _ = strings.Cut(string(by[16:32]), "\x00")
		}
		switch kind := int(ne.Uint32(b[bpfKind:])); {
		case kind == bpfExec:
			e.Kind = HostExec
			fillStarted(&e, known)
			sink(e)
			if newRoot(e) {
				e.Kind, e.harmless = HostUIDChange, false
				if e.UID == 0 {
					e.UID = e.ParentUID
				}
				sink(e)
			}
		case kind == bpfConnect:
			// The kernel gives both numbers in the machine's own order.
			port, family := uint16(arg>>16), uint16(arg>>32)
			a := netip.AddrFrom16([16]byte(b[bpfAddr : bpfAddr+16])).Unmap()
			if family != unix.AF_INET && family != unix.AF_INET6 || port == 0 || !a.IsValid() || a.IsLoopback() {
				continue
			}
			e.Kind, e.Remote = HostConnect, netip.AddrPortFrom(a, port).String()
			// Most connections are harmless, so the process is read only for
			// the ones a rule looks at.
			if len(AnalyzeHostEvent(HostEvent{Kind: HostConnect, Remote: e.Remote, InContainer: true})) > 0 {
				fillProcess(&e)
			} else {
				e.harmless = true
			}
			sink(e)
		case kind >= bpfSyscall && kind < bpfSyscall+len(watchedCalls):
			c := watchedCalls[kind-bpfSyscall]
			e.Kind, e.Call = HostSyscall, c.title
			fillProcess(&e)
			if e.InContainer && !engineProcess(&e) {
				sink(e)
			}
		}
	}
}

// parents remembers for a moment who starts programs: one shell often starts
// many.
type parents map[int]parentInfo

type parentInfo struct {
	procInfo
	at time.Time
}

func (ps parents) read(pid int) (procInfo, bool) {
	if pid <= 0 {
		return procInfo{}, false
	}
	if p, ok := ps[pid]; ok && time.Since(p.at) < time.Second {
		return p.procInfo, true
	}
	pi, ok := readStatus(pid)
	if ok {
		if len(ps) > 1000 {
			clear(ps)
		}
		ps[pid] = parentInfo{pi, time.Now()}
	}
	return pi, ok
}

// fillStarted reads what /proc knows about a program that just started. A
// busy server starts hundreds a second, so it asks only what the rules need
// to decide, and the rest once a rule has found something. A program that
// has ended already keeps what the kernel reported.
func fillStarted(e *HostEvent, known parents) {
	delete(known, e.PID) // it is another program now
	before, had := recallProgram(e.PID)
	base := "/proc/" + strconv.Itoa(e.PID)
	var st unix.Stat_t
	// A program of root cannot gain rights, so only the others are looked at.
	e.seen = e.UID == 0 || unix.Stat(base, &st) == nil
	if e.PPID == 0 || e.UID != 0 && e.seen && int(st.Uid) != e.UID {
		if pi, ok := readStatus(e.PID); ok {
			e.PPID, e.UID, e.EUID = pi.ppid, pi.uid, pi.euid
		}
	}
	e.Args = readArgs(base)
	e.Exe = readLink(base + "/exe")
	if e.Exe == "" {
		e.seen = false
	}
	// The kernel takes the name of a new program from its file.
	if rootPrograms[e.Comm] || engineNames[e.Comm] {
		readOpened()
	}
	opened := takeOpened(e.PID)
	shell := shells[strings.ToLower(e.Comm)]
	if shell {
		e.Remote, e.Terminal = shellInput(e.PID)
	}
	raises := opened.raises || e.seen && givesRoot(e)
	uid, broke := brokeOut(e, before, had)
	if broke {
		e.ParentUID = uid
	}
	e.harmless = !shell && len(AnalyzeHostEvent(*e)) == 0
	if !e.harmless || newRoot(*e) {
		// The name the kernel gives may be the name of a thread.
		if parent, ok := known.read(e.PPID); ok {
			e.ParentComm = parent.comm
			if !broke {
				e.ParentUID = parent.rights()
			}
		}
		e.harmless = len(AnalyzeHostEvent(*e)) == 0
		if !e.harmless || newRoot(*e) {
			e.InContainer = inContainer(e.PID)
		}
	}
	e.Allowed = raises
	if newRoot(*e) && !broke && !raises {
		// The command that sudo was asked to run, in the process of sudo or in
		// one of its own.
		e.Allowed = e.UID == 0 && (had && before.raises || raisedBy(e.PPID))
		unknownSetuid(e)
	}
	rememberProgram(ranProgram{HostEvent: *e, raises: raises, engine: opened.engine, reads: opened.reads})
	if !opened.engine && mayBeEngine(e) {
		runsEngine(e.PID, e.PPID, 0) // while it still runs
	}
}

// newRoot reports whether a program has root rights that its user or the
// program that started it did not have.
func newRoot(e HostEvent) bool {
	return e.UID != 0 && e.EUID == 0 || e.UID == 0 && e.ParentUID > 0
}

// fillProcess reads what /proc knows about the process of e.
func fillProcess(e *HostEvent) {
	pi, ok := readProc(e.PID)
	if !ok || pi.exe == "" {
		p, found := recallProgram(e.PID)
		if !found { // its start may still be in the queue
			time.Sleep(20 * time.Millisecond)
			p, found = recallProgram(e.PID)
		}
		if found {
			e.PPID, e.UID, e.EUID, e.Comm, e.Exe, e.Args, e.ParentComm, e.ParentUID = p.PPID, p.UID, p.EUID, p.Comm, p.Exe, p.Args, p.ParentComm, p.ParentUID
			e.InContainer = p.InContainer || startedInContainer(e.PPID)
			return
		}
		if !ok {
			e.InContainer = startedInContainer(e.PPID)
			return
		}
	}
	e.PPID, e.UID, e.EUID, e.Exe, e.Args, e.InContainer = pi.ppid, pi.uid, pi.euid, pi.exe, pi.args, inContainer(e.PID)
	if pi.comm != "" {
		e.Comm = pi.comm
	}
	if parent, ok := readStatus(pi.ppid); ok {
		e.ParentComm, e.ParentUID = parent.comm, parent.rights()
	}
}

// startedInContainer answers for a process that has ended: it was in the
// container of the process that started it.
func startedInContainer(parent int) bool {
	for range 4 {
		if parent <= 1 {
			return false
		}
		if processLives(parent) {
			return inContainer(parent)
		}
		p, ok := recallProgram(parent)
		if !ok || p.InContainer {
			return ok
		}
		parent = p.PPID
	}
	return false
}

// shellInput returns the far end when a shell reads its commands from a
// connection to another computer, and whether it reads them from a terminal.
func shellInput(pid int) (remote string, terminal bool) {
	base := "/proc/" + strconv.Itoa(pid)
	from := readLink(base + "/fd/0")
	inode, ok := strings.CutPrefix(from, "socket:[")
	if !ok {
		return "", strings.HasPrefix(from, "/dev/pts/") || strings.HasPrefix(from, "/dev/tty") || from == "/dev/console"
	}
	want, _ := strconv.ParseUint(strings.TrimSuffix(inode, "]"), 10, 64)
	for _, name := range []string{"/net/tcp", "/net/tcp6"} {
		f, err := os.Open(base + name)
		if err != nil {
			continue
		}
		socks, _ := ParseProcNetTCP(f)
		f.Close()
		for _, s := range socks {
			if s.Inode == want && !s.Remote.Addr().IsLoopback() {
				return s.Remote.String(), false
			}
		}
	}
	return "", false
}

// watchOpens reports who opens sensitive files. Unlike the older file watch
// it knows the process.
func watchOpens(ctx context.Context, sink func(HostEvent)) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		return watchFiles(ctx, sink)
	}
	defer unix.Close(fd)
	mark := func() {
		// Programs replace these files when they change them, so the marks
		// are set again regularly.
		for _, g := range sensitivePaths {
			ms, _ := filepath.Glob(g)
			for _, m := range ms {
				_ = unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_OPEN, unix.AT_FDCWD, m)
			}
		}
	}
	mark()
	again := time.NewTicker(time.Minute)
	defer again.Stop()
	self := os.Getpid()
	buf := make([]byte, 16<<10)
	last := map[string]time.Time{}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		select {
		case <-again.C:
			mark()
			clear(last)
		default:
		}
		if n, err := unix.Poll(poll, 1000); err != nil && !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("watch files: %w", err)
		} else if n <= 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("watch files: %w", err)
		}
		eachOpen(buf[:n], func(file, pid int) {
			path, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(file))
			unix.Close(file)
			if pid == self || path == "" {
				return
			}
			e := HostEvent{Kind: HostFileAccess, Time: time.Now().UTC(), PID: pid, Path: path}
			fillProcess(&e)
			e.Allowed = !e.InContainer && (systemProgram(e.Exe, fileReaders) || e.Exe == ownFile() || e.Exe == "" && readPasswords(pid))
			// One program is reported once a minute. What was allowed never
			// speaks for another program, also when the file of one of them
			// could not be read any more.
			key := path + "|" + e.Exe + "|" + e.Comm + "|" + strconv.FormatBool(e.Allowed)
			if time.Since(last[key]) < time.Minute {
				return
			}
			last[key] = time.Now()
			sink(e)
		})
	}
	return nil
}

// readPasswords answers for a process that ended before anybody could ask
// which file it ran: whether that was a system program that reads the
// password files as part of its work. unix_chkpwd, which checks a password
// for sudo, takes a few milliseconds.
func readPasswords(pid int) bool {
	if p, ok := recallProgram(pid); ok && p.reads {
		return true
	}
	readOpened()
	return peekOpened(pid).reads
}

var ownFile = sync.OnceValue(func() string { p, _ := os.Readlink("/proc/self/exe"); return p })

// sensorLoad returns the share of one processor that this process used
// since the last call.
func sensorLoad() func() float64 {
	used := func() time.Duration {
		var r unix.Rusage
		if unix.Getrusage(unix.RUSAGE_SELF, &r) != nil {
			return 0
		}
		return time.Duration(r.Utime.Nano() + r.Stime.Nano())
	}
	cpu, at := used(), time.Now()
	return func() float64 {
		c, t := used(), time.Now()
		share := float64(c-cpu) / float64(max(t.Sub(at), time.Millisecond))
		cpu, at = c, t
		return math.Round(share*10000) / 100
	}
}

// stopProcess ends a process if it is still the one that was reported.
func stopProcess(e HostEvent) error {
	if e.PID <= 1 || e.PID == os.Getpid() || e.PID == os.Getppid() {
		return errors.New("this process is never stopped")
	}
	fd, err := unix.PidfdOpen(e.PID, 0)
	if err != nil {
		return fmt.Errorf("stop process: %w", err)
	}
	defer unix.Close(fd)
	// The number may belong to a new process by now.
	if pi, ok := readProc(e.PID); !ok || pi.exe != e.Exe || pi.ppid != e.PPID && pi.ppid != 1 {
		return errors.New("the process has ended")
	}
	// What it has started already goes with it.
	children := descendants(e.PID, 0)
	defer func() {
		for _, c := range children {
			_ = unix.PidfdSendSignal(c, unix.SIGKILL, nil, 0)
			unix.Close(c)
		}
	}()
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		return fmt.Errorf("stop process: %w", err)
	}
	return nil
}

// descendants opens the processes that a process has started, and those that
// they have started.
func descendants(pid, depth int) (out []int) {
	if depth > 8 {
		return nil
	}
	tasks, _ := filepath.Glob("/proc/" + strconv.Itoa(pid) + "/task/*/children")
	for _, t := range tasks {
		b, _ := os.ReadFile(t)
		for _, f := range strings.Fields(string(b)) {
			c, err := strconv.Atoi(f)
			if err != nil || c <= 1 || c == os.Getpid() || len(out) > 1000 {
				continue
			}
			fd, err := unix.PidfdOpen(c, 0)
			if err != nil {
				continue
			}
			if pi, ok := readStatus(c); !ok || pi.ppid != pid { // the number belongs to another process by now
				unix.Close(fd)
				continue
			}
			out = append(append(out, fd), descendants(c, depth+1)...)
		}
	}
	return out
}
