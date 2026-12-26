// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/shield"
)

const (
	idOpenPorts       = "linux.open_ports"
	idDatabaseExposed = "linux.database_exposed"
	idAdminExposed    = "linux.control_port_exposed"
	idOldServices     = "linux.old_services"
	idDebuggerExposed = "linux.debugger_exposed"
	idAppsAsRoot      = "linux.apps_run_as_root"
)

// Listener is a port that a program waits on.
type Listener struct {
	Proto   string `json:"proto"` // tcp or udp
	Addr    string `json:"address"`
	Port    int    `json:"port"`
	Program string `json:"program,omitempty"`
	PID     int    `json:"pid,omitempty"`
	UID     int    `json:"uid"`
	// Public says other machines can reach the address (a firewall may still
	// stop them).
	Public bool `json:"public"`
}

func (l Listener) String() string {
	s := fmt.Sprintf("%d/%s", l.Port, l.Proto)
	if l.Program != "" {
		s += " (" + l.Program + ")"
	}
	return s
}

// process is a running program.
type process struct {
	pid, uid int
	name     string
	args     []string
}

// readProcesses reads /proc. Other users' programs are visible, but the
// ports they hold are only known to root.
func readProcesses(sys System) []process {
	dirs, _ := sys.Glob("/proc/[0-9]*")
	out := make([]process, 0, len(dirs))
	for _, d := range dirs {
		pid, err := strconv.Atoi(path.Base(d))
		if err != nil {
			continue
		}
		st, err := sys.ReadFile(d + "/status")
		if err != nil {
			continue
		}
		p := process{pid: pid, uid: -1}
		for _, l := range strings.Split(string(st), "\n") {
			k, v, _ := strings.Cut(l, ":")
			switch f := strings.Fields(v); k {
			case "Name":
				p.name = strings.TrimSpace(v)
			case "Uid":
				if len(f) > 1 {
					p.uid = atoi(f[1]) // the effective user
				}
			}
		}
		if b, err := sys.ReadFile(d + "/cmdline"); err == nil {
			for _, a := range bytes.Split(bytes.TrimRight(b, "\x00"), []byte{0}) {
				p.args = append(p.args, string(a))
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pid < out[j].pid })
	return out
}

// linuxListeners reads the kernel's socket tables and finds the program of
// each port.
func linuxListeners(sys System, procs []process) ([]Listener, error) {
	type sock struct {
		Listener
		inode uint64
	}
	var socks []sock
	found := false
	for _, t := range []struct{ file, proto string }{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp"}, {"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp"}} {
		b, err := sys.ReadFile(t.file)
		if err != nil {
			continue
		}
		found = true
		rows, _ := shield.ParseProcNetTCP(bytes.NewReader(b))
		for _, r := range rows {
			listening := r.State == shield.TCPListen
			if t.proto == "udp" { // an unconnected UDP socket is in state 7
				listening = r.State == 7 && r.Remote.Port() == 0
			}
			if !listening || r.Local.Port() == 0 {
				continue
			}
			a := r.Local.Addr()
			socks = append(socks, sock{Listener{Proto: t.proto, Addr: a.String(), Port: int(r.Local.Port()), UID: r.UID, Public: !a.IsLoopback()}, r.Inode})
		}
	}
	if !found {
		return nil, errors.New("the list of open ports could not be read")
	}
	// Which program holds which socket. Without root only our own are visible.
	owner := map[uint64]process{}
	if links, ok := sys.(interface{ Readlink(string) (string, error) }); ok {
		want := map[string]uint64{}
		for _, s := range socks {
			want[fmt.Sprintf("socket:[%d]", s.inode)] = s.inode
		}
		for _, p := range procs {
			fds, _ := sys.Glob(fmt.Sprintf("/proc/%d/fd/*", p.pid))
			for _, fd := range fds {
				if t, err := links.Readlink(fd); err == nil {
					if n, ok := want[t]; ok {
						if _, seen := owner[n]; !seen {
							owner[n] = p
						}
					}
				}
			}
		}
	}
	seen := map[string]bool{}
	var out []Listener
	for _, s := range socks {
		if p, ok := owner[s.inode]; ok {
			s.Program, s.PID = p.name, p.pid
		}
		if k := fmt.Sprintf("%s|%s|%d", s.Proto, s.Addr, s.Port); !seen[k] {
			seen[k] = true
			out = append(out, s.Listener)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Proto < out[j].Proto
	})
	return out, nil
}

type service struct {
	name, kind string // kind: database, control, old
	sev        core.Severity
}

// knownPorts are services that should not be reachable from other machines.
var knownPorts = map[string]service{
	"3306/tcp": {"MySQL", "database", core.SevHigh}, "33060/tcp": {"MySQL", "database", core.SevHigh}, "5432/tcp": {"PostgreSQL", "database", core.SevHigh},
	"6379/tcp": {"Redis", "database", core.SevHigh}, "27017/tcp": {"MongoDB", "database", core.SevHigh}, "11211/tcp": {"Memcached", "database", core.SevHigh},
	"11211/udp": {"Memcached", "database", core.SevHigh}, "9200/tcp": {"Elasticsearch", "database", core.SevHigh}, "9300/tcp": {"Elasticsearch", "database", core.SevHigh},
	"5984/tcp": {"CouchDB", "database", core.SevHigh}, "9042/tcp": {"Cassandra", "database", core.SevHigh}, "7000/tcp": {"Cassandra", "database", core.SevHigh},
	"8123/tcp": {"ClickHouse", "database", core.SevHigh}, "8086/tcp": {"InfluxDB", "database", core.SevHigh}, "1433/tcp": {"SQL Server", "database", core.SevHigh},
	"1521/tcp": {"Oracle Database", "database", core.SevHigh}, "7687/tcp": {"Neo4j", "database", core.SevHigh},
	"2375/tcp": {"Docker without encryption", "control", core.SevCritical}, "2379/tcp": {"etcd", "control", core.SevCritical}, "2380/tcp": {"etcd", "control", core.SevHigh},
	"10250/tcp": {"Kubernetes node agent", "control", core.SevMedium}, "10255/tcp": {"Kubernetes node agent (read-only)", "control", core.SevHigh},
	"8500/tcp": {"Consul", "control", core.SevHigh}, "2181/tcp": {"ZooKeeper", "control", core.SevHigh}, "9000/tcp": {"PHP-FPM or an administration page", "control", core.SevHigh},
	"873/tcp": {"rsync", "control", core.SevMedium}, "2049/tcp": {"NFS file sharing", "control", core.SevMedium}, "111/tcp": {"RPC port list", "control", core.SevLow},
	"5900/tcp": {"VNC screen sharing", "control", core.SevHigh}, "5901/tcp": {"VNC screen sharing", "control", core.SevHigh}, "6000/tcp": {"X11 display", "control", core.SevHigh},
	"161/udp": {"SNMP", "control", core.SevMedium}, "10000/tcp": {"Webmin", "control", core.SevHigh},
	"23/tcp": {"Telnet", "old", core.SevHigh}, "512/tcp": {"rexec", "old", core.SevHigh}, "513/tcp": {"rlogin", "old", core.SevHigh}, "514/tcp": {"rsh", "old", core.SevHigh},
	"21/tcp": {"FTP", "old", core.SevMedium}, "69/udp": {"TFTP", "old", core.SevHigh}, "79/tcp": {"finger", "old", core.SevMedium}, "7/tcp": {"echo", "old", core.SevMedium}, "19/tcp": {"chargen", "old", core.SevMedium},
}

// oldUnits are the services behind the old protocols.
var oldUnits = []string{"telnet.socket", "inetutils-telnetd.service", "rsh.socket", "rlogin.socket", "rexec.socket", "tftp.socket", "tftpd-hpa.service", "vsftpd.service", "proftpd.service", "pure-ftpd.service", "ypserv.service", "finger.socket"}

func portChecks(h *linuxFacts) []Check {
	open := Check{ID: idOpenPorts, Title: "Only the ports you need are open to other machines", Severity: core.SevLow, Expected: "SSH, HTTP and HTTPS, or ports you chose",
		Fix: "Stop services you do not need (sudo systemctl disable --now <service>), or let them listen on 127.0.0.1 only."}
	db := Check{ID: idDatabaseExposed, Title: "Databases are not reachable from other machines", Severity: core.SevHigh, Expected: "Databases listen on 127.0.0.1 or a private address behind a firewall",
		Fix: "Let the database listen on 127.0.0.1 (bind-address in MySQL, listen_addresses in PostgreSQL, bind in Redis). For a container, publish the port as 127.0.0.1:5432:5432. If other machines need it, allow only their addresses in the firewall."}
	ctl := Check{ID: idAdminExposed, Title: "Control and file-sharing ports are not reachable from other machines", Severity: core.SevHigh, Expected: "Reachable from this machine only, or through a VPN",
		Fix: "Let the service listen on 127.0.0.1, or allow only the machines that need it in the firewall."}
	old := Check{ID: idOldServices, Title: "No old services that send passwords in clear text", Severity: core.SevHigh, Expected: "No Telnet, rsh, FTP or TFTP server",
		Fix: "Stop and remove the service, for example: sudo systemctl disable --now telnet.socket. Use SSH and SFTP instead."}
	dbg := Check{ID: idDebuggerExposed, Title: "No program debugger is open to other machines", Severity: core.SevCritical, Expected: "Debuggers are off, or listen on 127.0.0.1",
		Fix: "Start the program without --inspect (Node), jdwp (Java) or debugpy (Python), or give the debugger the address 127.0.0.1."}

	ls, err := h.listeners()
	if err != nil {
		for _, c := range []*Check{&open, &db, &ctl, &old} {
			c.Status, c.Detail = StatusUnknown, "The list of open ports could not be read."
		}
	} else {
		fw := linuxFirewallCheck(h.ctx, h.sys)
		var other []string
		worst := map[string]core.Severity{}
		found := map[string][]string{}
		for _, l := range ls {
			if !l.Public {
				continue
			}
			key := fmt.Sprintf("%d/%s", l.Port, l.Proto)
			if s, ok := knownPorts[key]; ok {
				found[s.kind] = appendOnce(found[s.kind], s.name+" on "+l.String())
				if s.sev.Rank() > worst[s.kind].Rank() {
					worst[s.kind] = s.sev
				}
				continue
			}
			ssh := l.Program == "sshd" || l.Port == 22
			web := l.Proto == "tcp" && (l.Port == 80 || l.Port == 443) || l.Proto == "udp" && l.Port == 443
			system := l.Proto == "udp" && (l.Port == 68 || l.Port == 546 || l.Port == 123 || l.Port == 323 || l.Port >= 32768)
			if !ssh && !web && !system {
				other = appendOnce(other, l.String())
			}
		}
		note := ""
		if fw.Status == StatusPass {
			note = " A firewall is active and may stop them. Ports that Docker publishes go around ufw."
		}
		for kind, c := range map[string]*Check{"database": &db, "control": &ctl, "old": &old} {
			c.Status, c.Current = StatusPass, "None found"
			if items := found[kind]; len(items) > 0 {
				c.Status, c.Items, c.Severity = StatusFail, items, worst[kind]
				c.Current = listOf(items, 6)
				c.Detail = map[string]string{
					"database": "Databases are searched for on the internet all day. One weak or missing password is then enough to lose the data.",
					"control":  "These services give control over this machine or its files, and many have no login.",
					"old":      "These protocols send names and passwords in clear text, so anyone on the way can read them.",
				}[kind] + note
			}
		}
		open.Status, open.Current = StatusPass, "Only expected ports"
		if len(other) > 0 {
			open.Items, open.Current = other, listOf(other, 12)
			open.Status, open.Detail = StatusFail, "Each open port is one more way in. Check that you know every program in this list."
			if fw.Status == StatusPass {
				open.Status, open.Detail = StatusPass, "Other ports are open, and a firewall is active. Check that it lets in only what you need."
			}
		}
	}
	// A unit that is on but has no port yet also counts.
	for _, u := range oldUnits {
		if active, enabled := unitState(h.ctx, h.sys, u); active || enabled {
			old.Items = appendOnce(old.Items, u+" is on")
			old.AutoFix = true
		}
	}
	if old.AutoFix {
		old.Status, old.Current = StatusFail, listOf(old.Items, 6)
		if old.Detail == "" {
			old.Detail = "These protocols send names and passwords in clear text, so anyone on the way can read them."
		}
	}

	var dbgs []string
	for _, p := range h.processes() {
		if d := openDebugger(p.args); d != "" {
			dbgs = appendOnce(dbgs, fmt.Sprintf("%s (process %d): %s", p.name, p.pid, d))
		}
	}
	dbg.Status, dbg.Current = StatusPass, "None found"
	if len(dbgs) > 0 {
		dbg.Status, dbg.Items, dbg.Current = StatusFail, dbgs, listOf(dbgs, 4)
		dbg.Detail = "A debugger runs any code it is given, without a password."
	}
	return []Check{open, db, ctl, old, dbg}
}

func appendOnce(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// openDebugger returns the argument that opens a debugger to other machines.
func openDebugger(args []string) string {
	everywhere := func(addr string) bool {
		host, _, ok := strings.Cut(addr, ":")
		if strings.HasPrefix(addr, "[::]") {
			return true
		}
		return ok && (host == "0.0.0.0" || host == "*")
	}
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--inspect"); ok {
			if _, addr, ok := strings.Cut(v, "="); ok && (everywhere(addr) || addr == "0.0.0.0") {
				return a
			}
		}
		if strings.HasPrefix(a, "-agentlib:jdwp") || strings.HasPrefix(a, "-Xrunjdwp") {
			for _, o := range strings.Split(a, ",") {
				if addr, ok := strings.CutPrefix(o, "address="); ok && everywhere(addr) {
					return a
				}
			}
		}
		if a == "debugpy" && i > 0 && args[i-1] == "-m" {
			for j := i + 1; j < len(args); j++ {
				if args[j] == "--listen" && j+1 < len(args) && everywhere(args[j+1]) {
					return "debugpy --listen " + args[j+1]
				}
			}
		}
	}
	return ""
}

// appRuntimes are programs that run people's own applications.
var appRuntimes = []string{"node", "bun", "deno", "python", "gunicorn", "uvicorn", "celery", "ruby", "puma", "java", "php-fpm", "php", "dotnet", "perl"}

func appsAsRootCheck(h *linuxFacts) []Check {
	c := Check{ID: idAppsAsRoot, Title: "Applications do not run as root", Severity: core.SevHigh, Expected: "Each application has its own user",
		Fix: "Give the application its own user: add \"User=<name>\" to its systemd service, or start it with that user in your process manager. Ports below 1024 can be allowed with AmbientCapabilities=CAP_NET_BIND_SERVICE."}
	ls, err := h.listeners()
	if err != nil {
		c.Status, c.Detail = StatusUnknown, "The list of open ports could not be read."
		return []Check{c}
	}
	if !h.sys.IsRoot() {
		c.Status, c.Detail = StatusUnknown, "Which program holds a port can only be read as root. Run with sudo."
		return []Check{c}
	}
	byPID := map[int]process{}
	kids := map[string]bool{} // PHP-FPM keeps a root parent and runs code in others
	for _, p := range h.processes() {
		byPID[p.pid] = p
		if p.uid != 0 && strings.HasPrefix(p.name, "php-fpm") {
			kids[p.name] = true
		}
	}
	for _, l := range ls {
		p, ok := byPID[l.PID]
		if !ok || p.uid != 0 || kids[p.name] {
			continue
		}
		for _, r := range appRuntimes {
			if p.name == r || strings.HasPrefix(p.name, r) && strings.Trim(p.name[len(r):], "0123456789.") == "" {
				c.Items = appendOnce(c.Items, fmt.Sprintf("%s on port %d", appName(p), l.Port))
			}
		}
	}
	c.Status, c.Current = StatusPass, "None found"
	if len(c.Items) > 0 {
		c.Status, c.Current = StatusFail, listOf(c.Items, 5)
		c.Detail = "A flaw in the application then gives control of the whole machine, not only of the application."
	}
	return []Check{c}
}

// appName is the program and the script it runs, without other arguments,
// which may hold secrets.
func appName(p process) string {
	for _, a := range p.args[min(1, len(p.args)):] {
		if !strings.HasPrefix(a, "-") && strings.ContainsAny(a, "./") && !strings.Contains(a, "=") && !strings.Contains(a, "://") {
			return p.name + " " + a
		}
	}
	return p.name
}

// notExist says that an error means "there is no such file".
func notExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
