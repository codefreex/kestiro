// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Some system programs do on purpose what an intruder does as well: sudo
// gives root rights, and a container engine mounts file systems inside a new
// container. This file tells them apart. It never goes by the name of a
// process, because every process can choose its name. It goes by the file
// the process runs and by the process that started it.

// ranProgram is what the sensor remembers about a process.
type ranProgram struct {
	HostEvent
	dev, ino uint64 // the file whose verdict engine is
	engine   bool
	raises   bool // a system program that gives root rights
	reads    bool // a system program that reads the password files
}

var started struct {
	sync.Mutex
	m map[int]ranProgram
}

func rememberProgram(p ranProgram) {
	started.Lock()
	defer started.Unlock()
	if started.m == nil {
		started.m = make(map[int]ranProgram, 4096)
	}
	if len(started.m) >= 8192 {
		old := time.Now().Add(-time.Minute)
		for pid, p := range started.m {
			if p.Time.Before(old) && !processLives(pid) {
				delete(started.m, pid)
			}
		}
		if len(started.m) >= 8192 {
			clear(started.m)
		}
	}
	started.m[p.PID] = p
}

func processLives(pid int) bool {
	var st unix.Stat_t
	return unix.Stat("/proc/"+strconv.Itoa(pid), &st) == nil
}

// recallProgram returns the program that a process ran last. Process IDs are
// used again, so it must be the same process: one that still runs and is not
// younger than the memory, or one that ended a moment ago.
func recallProgram(pid int) (ranProgram, bool) {
	started.Lock()
	p, ok := started.m[pid]
	started.Unlock()
	if !ok {
		return p, false
	}
	if since, lives := processStart(pid); lives {
		return p, !since.After(p.Time.Add(50 * time.Millisecond))
	}
	return p, time.Since(p.Time) < time.Minute
}

// processStart returns when a process was created. Starting another program
// in the same process does not change it.
func processStart(pid int) (time.Time, bool) {
	var room [1024]byte
	b := readSmall("/proc/"+strconv.Itoa(pid)+"/stat", room[:])
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return time.Time{}, false
	}
	f := bytes.Fields(b[i+1:])
	if len(f) < 20 {
		return time.Time{}, false
	}
	ticks, err := strconv.ParseInt(string(f[19]), 10, 64)
	var up unix.Timespec
	if err != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &up) != nil {
		return time.Time{}, false
	}
	return time.Now().Add(time.Duration(ticks)*10*time.Millisecond - time.Duration(up.Nano())), true
}

func owner(f os.FileInfo) (uid, dev, ino uint64) {
	if st, ok := f.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Uid), uint64(st.Dev), st.Ino
	}
	return 1, 0, 0
}

func ownedByRoot(f os.FileInfo) bool {
	uid, _, _ := owner(f)
	return uid == 0 && f.Mode().Perm()&0o022 == 0
}

// ---------------------------------------------------------------------------
// Programs that give root rights

// rootOf returns where the files of a process begin, seen from here.
func rootOf(e *HostEvent) string {
	for _, pid := range []int{e.PID, e.PPID} {
		if pid > 0 && processLives(pid) {
			if inContainer(pid) {
				return "/proc/" + strconv.Itoa(pid) + "/root"
			}
			return ""
		}
	}
	return ""
}

// givesRoot reports whether the program that e runs now is a system program
// that gives root rights: the file itself decides, which only root could put
// there.
func givesRoot(e *HostEvent) bool {
	if !systemProgram(e.Exe, rootPrograms) {
		return false
	}
	st, err := os.Stat("/proc/" + strconv.Itoa(e.PID) + "/exe")
	if err != nil || !ownedByRoot(st) {
		return false
	}
	if st.Mode()&os.ModeSetuid != 0 {
		return true
	}
	// Anybody can show another file under this path to himself, so it must
	// also be the file that everybody else sees there.
	real, err := os.Stat(rootOf(e) + e.Exe)
	return err == nil && os.SameFile(real, st)
}

// raisedBy reports whether a process runs, or just ran, a program that gives
// root rights.
func raisedBy(pid int) bool {
	if pid <= 1 {
		return false
	}
	if p, ok := recallProgram(pid); ok && p.raises {
		return true
	}
	if e := (HostEvent{PID: pid, Exe: readLink("/proc/" + strconv.Itoa(pid) + "/exe")}); e.Exe != "" && givesRoot(&e) {
		return true
	}
	readOpened()
	return peekOpened(pid).raises
}

// hadNoRoot returns the user of a process that had no root rights when it
// started the remembered program. Unless that was a system program that gives
// them, it cannot have them now in the ordinary way.
func (p ranProgram) hadNoRoot() (uid int, yes bool) {
	return p.UID, p.seen && !p.raises && p.UID != 0 && p.EUID != 0
}

// brokeOut looks at a process, and at the one that started it, for root
// rights that nobody gave. before is what the process ran until now.
func brokeOut(e *HostEvent, before ranProgram, known bool) (uid int, yes bool) {
	if e.UID != 0 {
		return 0, false
	}
	if known {
		if uid, yes := before.hadNoRoot(); yes {
			return uid, true
		}
	}
	started.Lock()
	up, ok := started.m[e.PPID]
	started.Unlock()
	if !ok || e.PPID <= 1 {
		return 0, false
	}
	if uid, yes = up.hadNoRoot(); yes {
		_, yes = recallProgram(e.PPID) // it is still the same process
	}
	return uid, yes
}

// unknownSetuid notes why a program is only reported: it was installed as a
// system program that gives root rights, which only root can do.
func unknownSetuid(e *HostEvent) {
	if e.Allowed || e.UID == 0 || !systemFile(strings.TrimSuffix(e.Exe, " (deleted)")) || inContainer(e.PID) {
		return
	}
	if st, err := os.Stat("/proc/" + strconv.Itoa(e.PID) + "/exe"); err == nil && ownedByRoot(st) && st.Mode()&os.ModeSetuid != 0 {
		e.spare = "This program is installed as a system program that gives root rights, but Kestiro does not know it. Remove it if it does not belong there."
	}
}

// ---------------------------------------------------------------------------
// Container engines

var (
	engineNames = toSet("runc", "crun", "conmon", "runsc", "youki", "nvidia-container-runtime", "containerd-shim-runsc-v1")
	engineDirs  = []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec/podman", "/usr/lib/podman",
		"/opt/containerd/bin", "/usr/lib/cri-o-runc/sbin", "/var/lib/rancher/k3s/data/current/bin", "/usr/local/nvidia/toolkit"}
	reEnginePath = regexp.MustCompile(`(?m)^\s*(?:BinaryName|runtime_path)\s*=\s*["'](/[^"']+)["']`)
	sensorStart  = time.Now()
)

// engineList holds the files of the container engines that are installed
// here, also the ones that an update has replaced since.
var engineList struct {
	sync.Mutex
	files []os.FileInfo
	paths map[string]string // by device and inode
	read  time.Time
}

func fileKey(f os.FileInfo) string {
	_, dev, ino := owner(f)
	return strconv.FormatUint(dev, 16) + ":" + strconv.FormatUint(ino, 16)
}

// findEngines looks for container engines in the usual folders and in the
// settings of Docker, containerd and CRI-O.
func findEngines() []string {
	var out []string
	add := func(dir string) {
		for n := range engineNames {
			out = append(out, filepath.Join(dir, n))
		}
		// gVisor keeps its helpers in a folder of their own.
		more, _ := filepath.Glob(filepath.Join(dir, "gvisor-bin", "*"))
		out = append(out, more...)
	}
	for _, d := range engineDirs {
		add(d)
	}
	var docker struct {
		Runtimes map[string]struct {
			Path string `json:"path"`
		} `json:"runtimes"`
	}
	if b, err := os.ReadFile("/etc/docker/daemon.json"); err == nil && json.Unmarshal(b, &docker) == nil {
		for _, r := range docker.Runtimes {
			if filepath.IsAbs(r.Path) {
				out = append(out, r.Path)
				add(filepath.Dir(r.Path))
			}
		}
	}
	for _, g := range []string{"/etc/containerd/config.toml", "/etc/containerd/conf.d/*.toml", "/etc/crio/crio.conf", "/etc/crio/crio.conf.d/*.conf"} {
		files, _ := filepath.Glob(g)
		for _, f := range files {
			b, _ := os.ReadFile(f)
			for _, m := range reEnginePath.FindAllSubmatch(b, -1) {
				out = append(out, string(m[1]))
				add(filepath.Dir(string(m[1])))
			}
		}
	}
	return out
}

// engineFile returns the path of the installed container engine that a file
// is. With same set it must be that very file; otherwise a copy counts.
func engineFile(st os.FileInfo, copyAt string) (path string, same bool) {
	engineList.Lock()
	defer engineList.Unlock()
	for try := 0; ; try++ {
		if p, ok := engineList.paths[fileKey(st)]; ok {
			return p, true
		}
		if copyAt != "" {
			for _, f := range engineList.files {
				if p := engineList.paths[fileKey(f)]; f.Size() == st.Size() && sameContent(p, copyAt) {
					return p, false
				}
			}
		}
		if try > 0 || time.Since(engineList.read) < time.Second {
			return "", false
		}
		engineList.read = time.Now()
		if engineList.paths == nil || len(engineList.files) > 500 {
			engineList.paths, engineList.files = map[string]string{}, nil
		}
		for _, p := range findEngines() {
			f, err := os.Stat(p)
			if err != nil || !f.Mode().IsRegular() || !ownedByRoot(f) {
				continue
			}
			if k := fileKey(f); engineList.paths[k] == "" {
				engineList.paths[k] = p
				engineList.files = append(engineList.files, f)
			}
		}
	}
}

func sameContent(a, b string) bool {
	x, err := os.Open(a)
	if err != nil {
		return false
	}
	defer x.Close()
	y, err := os.Open(b)
	if err != nil {
		return false
	}
	defer y.Close()
	p, q := make([]byte, 256<<10), make([]byte, 256<<10)
	for {
		n, err1 := io.ReadFull(x, p)
		m, err2 := io.ReadFull(y, q)
		if n != m || !bytes.Equal(p[:n], q[:m]) {
			return false
		}
		if err1 != nil || err2 != nil {
			end := func(err error) bool { return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) }
			return end(err1) && end(err2)
		}
	}
}

// mayBeEngine is the cheap question for every program that starts.
func mayBeEngine(e *HostEvent) bool {
	return engineNames[e.Comm] || engineNames[filepath.Base(e.Exe)] || strings.HasPrefix(e.Exe, "/memfd:") || strings.Contains(e.Exe, "/gvisor-bin/")
}

// runsEngine reports whether a process runs the program of an installed
// container engine. parent is who started it, as far as the kernel told.
func runsEngine(pid, parent, depth int) bool {
	if pid <= 1 || depth > 4 {
		return false
	}
	exe := "/proc/" + strconv.Itoa(pid) + "/exe"
	before, known := recallProgram(pid)
	st, err := os.Stat(exe)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return false
		}
		if readOpened(); peekOpened(pid).engine {
			return true
		}
		if known { // it has ended, but was looked at when it started
			return before.engine
		}
		return runsEngine(parent, parentOf(parent), depth+1) // a copy of the process that made it
	}
	_, dev, ino := owner(st)
	if known && before.dev == dev && before.ino == ino && ino != 0 {
		return before.engine
	}
	path, same := engineFile(st, "")
	if path == "" {
		// runc shows its own file to the container through another file
		// system, or runs from a copy in memory. Then the original must have
		// started it.
		if up := parentOf(pid); up > 1 {
			parent = up
		}
		if known && before.engine || runsEngine(parent, parentOf(parent), depth+1) {
			path, same = engineFile(st, exe)
		}
	}
	yes := path != "" || same
	if !known {
		before = ranProgram{HostEvent: HostEvent{PID: pid, PPID: parent, Time: time.Now()}}
	}
	before.dev, before.ino, before.engine = dev, ino, yes
	rememberProgram(before)
	return yes
}

func parentOf(pid int) int {
	if pid <= 1 {
		return 0
	}
	if pi, ok := readStatus(pid); ok {
		return pi.ppid
	}
	if p, ok := recallProgram(pid); ok {
		return p.PPID
	}
	return 0
}

// engineProcess reports whether a process belongs to the container engine,
// which sets a container up from the inside: it runs the engine's own
// program, and the engine was started from outside of a container.
func engineProcess(e *HostEvent) bool {
	if !runsEngine(e.PID, e.PPID, 0) {
		if engineNames[strings.TrimSuffix(filepath.Base(e.Exe), " (deleted)")] || strings.Contains(e.Exe, "/gvisor-bin/") {
			// An update replaced the engine before the sensor started.
			if since, ok := processStart(e.PID); ok && since.Before(sensorStart) && strings.HasSuffix(e.Exe, " (deleted)") {
				e.spare = "The program was replaced by an update while it ran, so Kestiro cannot tell whether it is the container engine."
			}
		}
		return false
	}
	pid := e.PPID
	for range 6 {
		if pid <= 1 {
			return true
		}
		if !runsEngine(pid, parentOf(pid), 0) {
			return !inContainer(pid)
		}
		pid = parentOf(pid)
	}
	return !slices.Contains([]int{e.PID, e.PPID}, pid) && !inContainer(pid)
}

// ---------------------------------------------------------------------------
// Which file a program came from

// A program such as sudo often runs for a few milliseconds only, and then
// nobody can ask any more which file it was. So the kernel is asked to write
// down who starts these files, before they run (fanotify).
var openedFiles struct {
	sync.Mutex
	fd    int // 0 when the kernel does not offer it
	files map[string]openedProgram
	m     map[int]openedProgram
}

type openedProgram struct {
	at                    time.Time
	raises, engine, reads bool
}

// watchPrograms keeps the list of these files up to date until ctx ends.
func watchPrograms(ctx context.Context) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		return
	}
	mark := func() {
		files := map[string]openedProgram{}
		add := func(path string, f os.FileInfo, what openedProgram) {
			if unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_OPEN_EXEC, unix.AT_FDCWD, path) == nil {
				files[fileKey(f)] = what
			}
		}
		for _, d := range []string{"/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec", "/usr/lib/cargo/bin", "/usr/lib/openssh", "/usr/lib/polkit-1", "/usr/lib/dbus-1.0", "/usr/lib/snapd", "/run/wrappers/bin"} {
			for _, names := range []map[string]bool{rootPrograms, fileReaders} {
				for n := range names {
					f, err := os.Stat(filepath.Join(d, n))
					if err != nil || !f.Mode().IsRegular() || !ownedByRoot(f) {
						continue
					}
					what := openedProgram{raises: rootPrograms[n] && f.Mode()&os.ModeSetuid != 0, reads: fileReaders[n]}
					if what.raises || what.reads {
						add(filepath.Join(d, n), f, what)
					}
				}
			}
		}
		for _, p := range findEngines() {
			if f, err := os.Stat(p); err == nil && f.Mode().IsRegular() && ownedByRoot(f) {
				add(p, f, openedProgram{engine: true})
			}
		}
		openedFiles.Lock()
		openedFiles.files = files
		openedFiles.Unlock()
	}
	mark()
	openedFiles.Lock()
	openedFiles.fd, openedFiles.m = fd, map[int]openedProgram{}
	openedFiles.Unlock()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				openedFiles.Lock()
				defer openedFiles.Unlock()
				openedFiles.fd = 0
				unix.Close(fd)
				return
			case <-t.C:
				readOpened()
				mark() // an update puts new files in their place
			}
		}
	}()
}

// readOpened takes in what the kernel wrote down until now.
func readOpened() {
	openedFiles.Lock()
	defer openedFiles.Unlock()
	if openedFiles.fd == 0 {
		return
	}
	buf := make([]byte, 16<<10)
	for {
		n, err := unix.Read(openedFiles.fd, buf)
		if err != nil || n <= 0 {
			return
		}
		eachOpen(buf[:n], func(file, pid int) {
			f := os.NewFile(uintptr(file), "program")
			defer f.Close()
			st, err := f.Stat()
			if err != nil {
				return
			}
			what, ok := openedFiles.files[fileKey(st)]
			if !ok {
				return
			}
			if len(openedFiles.m) > 4096 {
				old := time.Now().Add(-time.Minute)
				for p, o := range openedFiles.m {
					if o.at.Before(old) {
						delete(openedFiles.m, p)
					}
				}
			}
			what.at = time.Now()
			openedFiles.m[pid] = what
		})
	}
}

// eachOpen calls fn for every open file in a fanotify answer. fn closes it.
func eachOpen(b []byte, fn func(file, pid int)) {
	ne := binary.NativeEndian
	for len(b) >= unix.FAN_EVENT_METADATA_LEN {
		size, file, pid := ne.Uint32(b), int32(ne.Uint32(b[16:])), int(ne.Uint32(b[20:]))
		if size < unix.FAN_EVENT_METADATA_LEN || int(size) > len(b) {
			return
		}
		b = b[size:]
		if file >= 0 {
			fn(int(file), pid)
		}
	}
}

// peekOpened returns which of these files a process started last.
func peekOpened(pid int) openedProgram {
	openedFiles.Lock()
	o, ok := openedFiles.m[pid]
	openedFiles.Unlock()
	if !ok {
		return openedProgram{}
	}
	if since, lives := processStart(pid); lives && since.After(o.at.Add(50*time.Millisecond)) || !lives && time.Since(o.at) > time.Minute {
		return openedProgram{}
	}
	return o
}

// takeOpened is for the report that the program itself has started: the next
// program of the same process is another one.
func takeOpened(pid int) openedProgram {
	openedFiles.Lock()
	_, ok := openedFiles.m[pid]
	openedFiles.Unlock()
	if !ok {
		return openedProgram{}
	}
	o := peekOpened(pid)
	openedFiles.Lock()
	delete(openedFiles.m, pid)
	openedFiles.Unlock()
	return o
}
