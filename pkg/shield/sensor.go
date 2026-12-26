// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// HostEvent is one observation from the host sensor (MON-001).
type HostEvent struct {
	Kind        string    `json:"kind"` // exec, uid_change, connect, file_access
	Time        time.Time `json:"time"`
	PID         int       `json:"pid,omitempty"`
	PPID        int       `json:"ppid,omitempty"`
	UID         int       `json:"uid"`
	EUID        int       `json:"euid"`
	Comm        string    `json:"comm,omitempty"`
	Exe         string    `json:"exe,omitempty"`
	Args        []string  `json:"args,omitempty"`
	ParentComm  string    `json:"parent_comm,omitempty"`
	ParentUID   int       `json:"parent_uid,omitempty"`
	Call        string    `json:"call,omitempty"` // what a system call did, for HostSyscall
	Path        string    `json:"path,omitempty"`
	Remote      string    `json:"remote,omitempty"`
	InContainer bool      `json:"in_container,omitempty"`
	// Allowed says that the collector looked at the program's file and at who
	// started it, and that this is the normal work of that system program. A
	// name proves nothing: every process can give itself any name.
	Allowed bool `json:"allowed,omitempty"`
	// Terminal says that a shell takes its commands from a terminal.
	Terminal bool `json:"terminal,omitempty"`

	harmless bool   // the collector has applied the rules already, and none matched
	seen     bool   // the program still ran when the collector looked at it
	spare    string // why the process is only reported, also in block mode
}

// Host event kinds.
const (
	HostExec       = "exec"
	HostUIDChange  = "uid_change"
	HostConnect    = "connect"
	HostFileAccess = "file_access"
	HostSyscall    = "syscall"
)

// HostRules are the rules of the host sensor. The ones marked as stopping
// end the process when the layer is in block mode.
var HostRules = map[string]bool{
	"host.reverse_shell": true, "host.crypto_miner": true, "host.container_escape": true, "host.web_shell": true, "host.privilege_escalation": true,
	"host.sensitive_file": false, "host.mining_pool": false, "host.metadata_from_container": false,
}

// systemFolders hold the programs of the computer itself. Only root can put
// a file there.
var systemFolders = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/lib/", "/lib64/",
	"/usr/local/bin/", "/usr/local/sbin/", "/usr/local/lib/", "/usr/local/libexec/", "/snap/", "/var/lib/snapd/", "/run/wrappers/", "/nix/store/", "/opt/google/chrome/"}

func systemFile(path string) bool {
	return path == filepath.ToSlash(filepath.Clean(path)) && slices.ContainsFunc(systemFolders, func(d string) bool { return strings.HasPrefix(path, d) })
}

// systemProgram reports whether a file is one of the named programs of the
// computer itself.
func systemProgram(path string, names map[string]bool) bool {
	path = strings.TrimSuffix(path, " (deleted)") // replaced by an update while it runs
	return names[path[strings.LastIndexByte(path, '/')+1:]] && systemFile(path)
}

// fileReaders are programs that read the password files as part of their work.
var fileReaders = toSet("sudo", "sudo.ws", "sudo-rs", "doas", "pkexec", "chsh", "chfn", "newgrp", "gdm3", "gdm-session-worker", "sssd_nss", "sssd_pam", "systemd-executor", "pwconv", "pwunconv", "grpconv", "grpunconv", "unix_update", "update-passwd", "polkit-agent-helper-1", "su", "sshd", "sshd-session", "sshd-auth", "login", "passwd", "chage", "chpasswd", "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel",
	"gpasswd", "newusers", "pwck", "grpck", "cron", "crond", "unix_chkpwd", "systemd", "systemd-sysusers", "systemd-logind", "systemd-tmpfiles", "(systemd)", "polkitd",
	"accounts-daemon", "gdm", "lightdm", "sddm", "vipw", "visudo", "nscd", "sssd", "dpkg", "rpm", "kubelet")

var (
	reReverseShell = regexp.MustCompile(`/dev/(?:tcp|udp)/|\bnc(?:at)?\b.*\s-(?:e|c)\s|\bsocat\b.*\bexec:|\bpython[23]?\b.*\bsocket\b.*\bconnect\b|\bperl\b.*\bsocket\b|\bphp\b.*\bfsockopen\b|\bruby\b.*\btcpsocket\b|\bmkfifo\b.*\bnc\b|\btelnet\b.*\|\s*(?:ba)?sh`)
	reMinerArgs    = regexp.MustCompile(`stratum\+(?:tcp|ssl|tls)://|--donate-level|\b(?:--cpu-priority|--randomx|-a\s+(?:rx/0|cryptonight|ethash|kawpow))\b`)
	reEscape       = regexp.MustCompile(`\bnsenter\b.*(?:-t\s*1\b|--target[= ]1\b)|/proc/1/root|\brelease_agent\b|/proc/sys/kernel/core_pattern|docker\.sock|\bmount\b.*\s/dev/(?:sd|nvme|xvd|vd)[a-z0-9]*|\bchroot\s+/host\b|\bunshare\b.*\s-(?:m|p|r)\b`)

	// A shell that talks as if to a person, but not through a terminal.
	reShellByPipe = regexp.MustCompile(`^(?:\S*/)?-?(?:ba|z|da)?sh\s+-i\b`)

	// Without all words of one line, the pattern cannot match. The sensor
	// looks at every program that starts, so it asks this much cheaper
	// question first.
	reverseShellWords = [][]string{{"/dev/tcp/"}, {"/dev/udp/"}, {"nc", "-e"}, {"nc", "-c"}, {"socat", "exec:"}, {"socket", "connect"},
		{"perl", "socket"}, {"fsockopen"}, {"tcpsocket"}, {"mkfifo", "nc"}, {"telnet", "sh"}}
	minerWords  = [][]string{{"stratum+"}, {"--donate-level"}, {"--cpu-priority"}, {"--randomx"}, {"-a", "rx/0"}, {"-a", "cryptonight"}, {"-a", "ethash"}, {"-a", "kawpow"}}
	escapeWords = [][]string{{"nsenter", "1"}, {"/proc/1/root"}, {"release_agent"}, {"core_pattern"}, {"docker.sock"}, {"mount", "/dev/"}, {"chroot", "/host"}, {"unshare", "-"}}

	minerNames = toSet("xmrig", "minerd", "cpuminer", "ethminer", "t-rex", "nbminer", "lolminer", "cgminer",
		"bfgminer", "xmr-stak", "ccminer", "phoenixminer", "kdevtmpfsi", "kinsing")
	webParents = toSet("nginx", "apache2", "httpd", "php-fpm", "php-fpm7", "php-fpm8", "php-cgi", "node", "java",
		"tomcat", "catalina", "gunicorn", "uwsgi", "puma", "unicorn", "w3wp", "lighttpd", "caddy", "deno", "bun")
	shells = toSet("sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "busybox", "cmd", "cmd.exe",
		"powershell", "pwsh")
	// rootPrograms give root rights to people who may have them, or drop and
	// take back their own.
	rootPrograms = toSet("sudo", "sudo.ws", "sudo-rs", "su", "su-rs", "passwd", "newgrp", "pkexec", "login", "sshd", "sshd-session", "sshd-auth", "cron", "crond", "systemd",
		"systemd-executor", "polkit-agent-helper-1", "newuidmap", "newgidmap", "bwrap", "chrome-sandbox", "ntfs-3g", "mount.nfs", "mount.cifs", "pppd", "exim4", "exim", "sendmail", "ping6",
		"traceroute", "Xorg.wrap", "gdm3",
		"polkitd", "doas", "chsh", "chfn", "gpasswd", "mount", "umount", "ping", "unix_chkpwd", "fusermount",
		"fusermount3", "sg", "at", "crontab", "dbus-daemon-launch-helper", "ssh-keysign", "Xorg", "snap-confine",
		"systemd-logind", "gdm-session-worker", "lightdm", "sddm-helper")
	miningPorts = map[uint16]bool{3333: true, 4444: true, 5555: true, 7777: true, 14444: true, 45700: true, 9999: true}
)

func hostHit(id, title string, sev core.Severity, sample string) Hit {
	return Hit{RuleID: id, Category: CatHost, Severity: sev, Title: title, Where: "host", Sample: sample}
}

func mayMatch(cmd string, lines [][]string) bool {
	return slices.ContainsFunc(lines, func(words []string) bool {
		return !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(cmd, w) })
	})
}

// AnalyzeHostEvent applies the host rules to one event.
func AnalyzeHostEvent(e HostEvent) []Hit {
	var hits []Hit
	cmd := strings.ToLower(strings.Join(e.Args, " "))
	comm := strings.ToLower(e.Comm)
	if comm == "" && e.Exe != "" {
		comm = strings.ToLower(filepath.Base(e.Exe))
	}
	switch e.Kind {
	case HostExec:
		switch {
		case e.Remote != "" && shells[comm]:
			hits = append(hits, hostHit("host.reverse_shell", "A shell takes its commands from another computer", core.SevCritical, cmd+" <- "+e.Remote))
		case mayMatch(cmd, reverseShellWords) && reReverseShell.MatchString(cmd),
			shells[comm] && !e.Terminal && reShellByPipe.MatchString(cmd) && !strings.Contains(cmd, " -c"):
			hits = append(hits, hostHit("host.reverse_shell", "Reverse shell started", core.SevCritical, cmd))
		}
		if minerNames[comm] || minerNames[strings.ToLower(filepath.Base(e.Exe))] || mayMatch(cmd, minerWords) && reMinerArgs.MatchString(cmd) {
			hits = append(hits, hostHit("host.crypto_miner", "Crypto-miner started", core.SevCritical, cmd))
		}
		if webParents[strings.ToLower(e.ParentComm)] && shells[comm] {
			hits = append(hits, hostHit("host.web_shell", "Web server started a shell", core.SevHigh,
				e.ParentComm+" -> "+cmd))
		}
		if mayMatch(cmd, escapeWords) && reEscape.MatchString(cmd) {
			if e.InContainer {
				hits = append(hits, hostHit("host.container_escape", "Container escape attempt", core.SevCritical, cmd))
			} else { // the people who run this computer may do so
				hits = append(hits, hostHit("host.container_escape", "A command on this computer reaches into containers or out of them", core.SevMedium, cmd))
			}
		}
	case HostUIDChange:
		if e.UID != 0 && e.EUID == 0 && !e.Allowed {
			hits = append(hits, hostHit("host.privilege_escalation", "Process gained root rights", core.SevCritical,
				fmt.Sprintf("%s (pid %d, uid %d -> euid 0)", e.Comm, e.PID, e.UID)))
		}
	case HostSyscall:
		hits = append(hits, hostHit("host.container_escape", "A process in a container "+e.Call, core.SevHigh, comm+" "+cmd))
	case HostFileAccess:
		if e.Allowed {
			break
		}
		hits = append(hits, hostHit("host.sensitive_file", "Sensitive file opened", core.SevMedium, e.Path))
	case HostConnect:
		if ap, err := netip.ParseAddrPort(e.Remote); err == nil {
			if miningPorts[ap.Port()] {
				hits = append(hits, hostHit("host.mining_pool", "Outbound connection to a common mining-pool port",
					core.SevMedium, e.Remote))
			}
			if hostClass(ap.Addr().String()) == "metadata" && e.InContainer {
				hits = append(hits, hostHit("host.metadata_from_container", "Container reached the cloud metadata service",
					core.SevHigh, e.Remote))
			}
		}
	}
	return hits
}

// HostEventToEvent turns a host hit into a stored event.
func HostEventToEvent(e HostEvent, h Hit) Event {
	ev := Event{At: e.Time, Source: SourceSensor, Category: h.Category, RuleID: h.RuleID, Title: h.Title,
		Severity: h.Severity, Action: ActionAlert, Path: e.Path, Sample: h.Sample, ClientIP: remoteIP(e.Remote),
		Detail: map[string]any{"pid": e.PID, "ppid": e.PPID, "uid": e.UID, "euid": e.EUID, "comm": e.Comm,
			"exe": e.Exe, "parent": e.ParentComm, "in_container": e.InContainer, "kind": e.Kind}}
	if e.PID != 0 {
		p := processByID(e.PID)
		if p == nil {
			p = &Process{PID: e.PID, Name: e.Comm, User: strconv.Itoa(e.EUID)}
			if e.ParentComm != "" {
				p.Parents = []string{e.ParentComm}
			}
		}
		id := Identity{Kind: ActorUnknown, Basis: "Nothing says whether a person or an agent started this program.", Process: p}
		if agent := p.AgentOf(); agent != "" {
			id = identify("", "", false, p, nil)
		} else {
		parents:
			for _, s := range p.Parents { // the nearest one decides
				switch {
				case webParents[strings.ToLower(s)]:
					id.Kind, id.Basis = ActorService, "The program was started by a web server."
					break parents
				case s == "sshd" || s == "sshd-session" || s == "login":
					id.Kind, id.Basis = ActorHuman, "The program was started from a signed-in terminal."
					break parents
				}
			}
		}
		id.apply(&ev)
	}
	return ev
}

func remoteIP(s string) string {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String()
	}
	return ""
}

// collector watches one kind of host activity until ctx ends.
type collector func(ctx context.Context, sink func(HostEvent)) error

// runCollectors runs every collector until ctx ends. When one fails, the
// others are stopped too and its error is returned (a sensor that silently
// lost one of its collectors would look healthy while missing activity).
func runCollectors(ctx context.Context, sink func(HostEvent), cs ...collector) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errc := make(chan error, len(cs))
	for _, c := range cs {
		wg.Add(1)
		go func(c collector) {
			defer wg.Done()
			if err := c(ctx, sink); err != nil && ctx.Err() == nil {
				errc <- err
				cancel()
			}
		}(c)
	}
	wg.Wait()
	select {
	case err := <-errc:
		return err
	default:
		return nil
	}
}

// ---------------------------------------------------------------------------
// /proc/net/tcp parsing (Linux format, parsed portably so it is testable)

// TCPSocket is one row of /proc/net/tcp or /proc/net/tcp6.
type TCPSocket struct {
	Local  netip.AddrPort
	Remote netip.AddrPort
	State  int
	UID    int
	Inode  uint64
}

// TCP states used by the sensor.
const (
	TCPEstablished = 0x01
	tcpSynReceived = 0x03
	tcpClosed      = 0x07
	TCPListen      = 0x0A
)

func parseProcAddr(s string) (netip.AddrPort, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("no port")
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	b, err := hex.DecodeString(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	// The kernel prints each 32-bit word in host byte order (little endian
	// on the platforms Kestiro supports).
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	var a netip.Addr
	switch len(b) {
	case 4:
		a = netip.AddrFrom4([4]byte(b))
	case 16:
		a = netip.AddrFrom16([16]byte(b)).Unmap()
	default:
		return netip.AddrPort{}, errors.New("bad address length")
	}
	return netip.AddrPortFrom(a, uint16(p)), nil
}

// ParseProcNetTCP reads the kernel's TCP socket table.
func ParseProcNetTCP(r io.Reader) ([]TCPSocket, error) {
	sc := bufio.NewScanner(r)
	var out []TCPSocket
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		l, err1 := parseProcAddr(f[1])
		rm, err2 := parseProcAddr(f[2])
		st, err3 := strconv.ParseUint(f[3], 16, 8)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		uid, _ := strconv.Atoi(f[7])
		ino, _ := strconv.ParseUint(f[9], 10, 64)
		out = append(out, TCPSocket{Local: l, Remote: rm, State: int(st), UID: uid, Inode: ino})
	}
	return out, sc.Err()
}

// OutboundConnections returns the connections this host opens, uses or closed
// a moment ago: the local port is not one it listens on, and the far end is
// not itself.
func OutboundConnections(socks []TCPSocket) []TCPSocket {
	listening := map[uint16]bool{}
	for _, s := range socks {
		if s.State == TCPListen {
			listening[s.Local.Port()] = true
		}
	}
	var out []TCPSocket
	for _, s := range socks {
		if s.State == TCPListen || s.State == tcpSynReceived || s.State == tcpClosed || listening[s.Local.Port()] ||
			s.Remote.Port() == 0 || s.Remote.Addr().IsLoopback() {
			continue
		}
		out = append(out, s)
	}
	return out
}

// ---------------------------------------------------------------------------
// Sensor status and service install

// SensorStatus says whether the host sensor can run here and how.
type SensorStatus struct {
	OS         string   `json:"os"`
	Kernel     string   `json:"kernel,omitempty"`
	Supported  bool     `json:"supported"`
	Reason     string   `json:"reason,omitempty"`
	Elevated   bool     `json:"elevated"`
	EBPF       bool     `json:"ebpf_ready"`
	BTF        bool     `json:"btf"`
	Collectors []string `json:"collectors,omitempty"`
	Missing    []string `json:"missing,omitempty"`
	Message    string   `json:"message"`
}

// ErrSensorUnsupported is returned by RunSensor on hosts it cannot watch.
var ErrSensorUnsupported = errors.New("the host sensor runs on Linux only (kernel 4.14 or newer, as root); on this machine use kestiro runtime proxy to watch web traffic, or kestiro runtime logs to read server logs")

// HostGuard decides what happens with each observation of the host sensor.
type HostGuard struct {
	// Policy returns the settings in force.
	Policy func() Policy
	// Stop ends a process (default: the sensor's own way).
	Stop func(HostEvent) error
	last map[string]time.Time
}

// Handle returns the events to record. In block mode the process behind a
// clear attack is ended, and only that process.
func (g *HostGuard) Handle(he HostEvent) []Event {
	if he.harmless {
		return nil
	}
	var out []Event
	p := g.Policy()
	layer := p.LayerSetting(LayerHost).Mode
	if layer == ModeOff {
		return nil
	}
	for _, h := range AnalyzeHostEvent(he) {
		mode := layer
		if m, ok := p.ruleMode(h.RuleID, h.Category); ok {
			mode = m
		}
		if mode == ModeOff {
			continue
		}
		// A program that does the same thing in a loop is one event a minute.
		key := h.RuleID + "|" + he.Exe + "|" + he.Comm + "|" + he.Path + "|" + he.Remote + "|" + strconv.FormatBool(he.InContainer)
		if g.last == nil || len(g.last) > 10000 {
			g.last = map[string]time.Time{}
		}
		again := he.Time.Sub(g.last[key]) < time.Minute
		stop := mode == ModeBlock && HostRules[h.RuleID] && (h.RuleID != "host.container_escape" || he.InContainer)
		if again && !stop {
			continue
		}
		e := HostEventToEvent(he, h)
		e.Mode = mode
		if stop && he.spare != "" {
			e.Detail["not_stopped"] = he.spare
		} else if stop {
			end := g.Stop
			if end == nil {
				end = stopProcess
			}
			if err := end(he); err != nil {
				e.Detail["not_stopped"] = err.Error()
			} else {
				e.Action = ActionBlocked
			}
		}
		if !again {
			g.last[key] = he.Time
			out = append(out, e)
		}
	}
	return out
}

// SensorLoad returns a function that reports which share of one processor,
// in percent, this program used since the last call.
func SensorLoad() func() float64 { return sensorLoad() }
