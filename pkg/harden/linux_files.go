// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"fmt"
	"io/fs"
	"regexp"
	"sort"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idAccountFiles  = "linux.account_file_permissions"
	idSSHFiles      = "linux.ssh_file_permissions"
	idCronFiles     = "linux.schedule_file_permissions"
	idWorldWritable = "linux.files_anyone_can_change"
	idTmpSticky     = "linux.shared_temp_folders"
	idDockerSocket  = "linux.docker_socket"
)

// owners is a System that knows owners and permission bits.
type owners interface {
	Owner(path string) (uid, gid int, err error)
	SetMode(path string, mode fs.FileMode, uid, gid int) error
}

// modeRule is the most a file may allow. root says that root must own it.
type modeRule struct {
	max  fs.FileMode
	root bool
}

// modeProblem is a file that allows more than its rule, with the rights it
// has and the ones it should have.
type modeProblem struct {
	path       string
	mode, want fs.FileMode
	uid, gid   int
	wantUID    int
}

func (m modeProblem) String() string {
	s := fmt.Sprintf("%s (%04o", m.path, unixMode(m.mode))
	if m.uid != m.wantUID {
		s += fmt.Sprintf(", owned by user %d", m.uid)
	}
	return s + ")"
}

const modeBits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// unixMode gives the permission bits as chmod writes them.
func unixMode(m fs.FileMode) uint32 {
	n := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		n |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		n |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		n |= 0o1000
	}
	return n
}

func goMode(n uint32) fs.FileMode {
	m := fs.FileMode(n & 0o777)
	if n&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if n&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if n&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	return m
}

// fileMode reads a file's rights and owner.
func fileMode(sys System, p string) (mode fs.FileMode, uid, gid int, err error) {
	fi, err := sys.Stat(p)
	if err != nil {
		return 0, 0, 0, err
	}
	if own, ok := sys.(owners); ok {
		if uid, gid, err = own.Owner(p); err != nil {
			return 0, 0, 0, err
		}
	}
	return fi.Mode(), uid, gid, nil
}

func modeProblems(sys System, files []string, r modeRule) []modeProblem {
	var out []modeProblem
	for _, p := range files {
		mode, uid, gid, err := fileMode(sys, p)
		if err != nil {
			continue
		}
		m := modeProblem{path: p, mode: mode, want: mode & modeBits &^ (fs.ModePerm &^ r.max), uid: uid, gid: gid, wantUID: uid}
		if r.root {
			m.wantUID = 0
		}
		if m.want != mode&modeBits || m.uid != m.wantUID {
			out = append(out, m)
		}
	}
	return out
}

// setModeResult fills a check from the problems found.
func setModeResult(c *Check, ps []modeProblem) {
	if len(ps) == 0 {
		c.Status, c.Current = StatusPass, "Permissions are tight"
		return
	}
	c.Status, c.AutoFix = StatusFail, true
	for _, p := range ps {
		c.Items = append(c.Items, p.String())
	}
	c.Current = listOf(c.Items, 6)
}

func globAll(sys System, pats ...string) []string {
	var out []string
	for _, p := range pats {
		found, _ := sys.Glob(p)
		sort.Strings(found)
		out = append(out, found...)
	}
	return out
}

// problemsOf runs the permission rules of a check. The change for a check
// uses the same answer.
func problemsOf(sys System, id string) []modeProblem {
	switch id {
	case idAccountFiles:
		return append(modeProblems(sys, []string{"/etc/passwd", "/etc/passwd-", "/etc/group", "/etc/group-"}, modeRule{0o644, true}),
			modeProblems(sys, []string{"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-"}, modeRule{0o640, true})...)
	case idSudoFiles:
		_, files, _ := sudoLines(sys)
		if len(files) == 0 {
			files = []string{"/etc/sudoers"}
		}
		return modeProblems(sys, files, modeRule{0o644, true})
	case idSSHFiles:
		out := modeProblems(sys, append([]string{sshdConfigPath}, globAll(sys, "/etc/ssh/sshd_config.d/*.conf")...), modeRule{0o644, true})
		for _, p := range modeProblems(sys, globAll(sys, "/etc/ssh/ssh_host_*_key"), modeRule{0o600, true}) {
			// The Red Hat family gives host keys to a group of their own.
			if p.uid == 0 && p.gid != 0 && unixMode(p.mode) == 0o640 {
				continue
			}
			out = append(out, p)
		}
		return out
	case idCronFiles:
		return modeProblems(sys, append([]string{"/etc/crontab"}, globAll(sys, "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.d/*")...), modeRule{0o755, true})
	case idDockerSocket:
		return modeProblems(sys, []string{dockerSocket}, modeRule{0o660, true})
	case idWorldWritable:
		return worldWritable(sys)
	case idTmpSticky:
		var out []modeProblem
		for _, p := range sharedTemp {
			mode, uid, gid, err := fileMode(sys, p)
			if err != nil || !mode.IsDir() || mode&0o002 == 0 || mode&fs.ModeSticky != 0 {
				continue
			}
			out = append(out, modeProblem{path: p, mode: mode, want: mode&modeBits | fs.ModeSticky, uid: uid, gid: gid, wantUID: uid})
		}
		return out
	case idKeyFiles:
		return modeProblems(sys, keyFiles(sys), modeRule{0o640, false})
	}
	return nil
}

// sharedTemp are the folders every user can write to.
var sharedTemp = []string{"/tmp", "/var/tmp", "/dev/shm"}

const dockerSocket = "/var/run/docker.sock"

// sharedFolders hold programs and settings that run as root or for everyone.
var sharedFolders = []string{"/etc", "/etc/profile.d", "/etc/systemd/system", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly",
	"/etc/cron.monthly", "/etc/init.d", "/etc/pam.d", "/etc/ssh", "/etc/sudoers.d", "/etc/ld.so.conf.d", "/etc/nginx", "/etc/apache2", "/etc/httpd",
	"/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/lib/systemd/system", "/usr/lib/systemd/system"}

// ownRule matches the files that another permission check covers.
var ownRule = regexp.MustCompile(`^/etc/(sudoers|cron|ssh/|passwd|shadow|group|gshadow)`)

func worldWritable(sys System) []modeProblem {
	links, _ := sys.(interface{ Readlink(string) (string, error) })
	seen := map[string]bool{}
	var out []modeProblem
	add := func(p string) {
		if seen[p] || ownRule.MatchString(p) {
			return
		}
		seen[p] = true
		mode, uid, gid, err := fileMode(sys, p)
		if err != nil || mode&0o002 == 0 || !(mode.IsRegular() || mode.IsDir()) || mode.IsDir() && mode&fs.ModeSticky != 0 {
			return
		}
		out = append(out, modeProblem{path: p, mode: mode, want: mode & modeBits &^ 0o002, uid: uid, gid: gid, wantUID: uid})
	}
	for _, d := range sharedFolders {
		if links != nil {
			if _, err := links.Readlink(d); err == nil {
				continue // /bin is a link to /usr/bin on most systems
			}
		}
		add(d)
		for _, f := range globAll(sys, d+"/*") {
			add(f)
		}
	}
	return out
}

func fileChecks(h *linuxFacts) []Check {
	mk := func(id, title string, sev core.Severity, expected, why, fix string) Check {
		c := Check{ID: id, Title: title, Severity: sev, Expected: expected, Fix: fix}
		setModeResult(&c, problemsOf(h.sys, id))
		if c.Status == StatusFail {
			c.Detail = why
		}
		return c
	}
	out := []Check{
		mk(idAccountFiles, "Only root can read password records and change accounts", core.SevHigh, "/etc/passwd 0644, /etc/shadow 0640 or tighter, owned by root",
			"A user who can read the password records can guess passwords in peace. One who can write them can become root.",
			"Run: sudo chmod 644 /etc/passwd /etc/group && sudo chmod 640 /etc/shadow /etc/gshadow"),
		mk(idWorldWritable, "System files cannot be changed by every user", core.SevHigh, "No system file or folder that anyone can write to",
			"Any user or hacked service can change these files, and programs that run as root use them.",
			"Run: sudo chmod o-w <file>"),
		mk(idCronFiles, "Only root can change scheduled system jobs", core.SevHigh, "Owned by root, not writable by others",
			"Scheduled jobs run as root, so whoever can change them is root.",
			"Run: sudo chown root:root <file> && sudo chmod go-w <file>"),
		mk(idTmpSticky, "Users cannot delete each other's temporary files", core.SevMedium, "Shared folders have the sticky bit (1777)",
			"Without the sticky bit one user can replace the temporary files of another one, or of root.",
			"Run: sudo chmod +t <folder>"),
	}
	ssh := Check{ID: idSSHFiles, Title: "SSH server keys and settings are private", Severity: core.SevHigh, Expected: "Private keys 0600, settings writable by root only",
		Fix: "Run: sudo chmod 600 /etc/ssh/ssh_host_*_key && sudo chown root:root /etc/ssh/sshd_config && sudo chmod go-w /etc/ssh/sshd_config"}
	if !exists(h.sys, sshdConfigPath) {
		ssh.Status, ssh.Detail = StatusNotApplicable, "The SSH server is not installed."
	} else if setModeResult(&ssh, problemsOf(h.sys, idSSHFiles)); ssh.Status == StatusFail {
		ssh.Detail = "Whoever can read a private key of this server can pretend to be it. Whoever can change the settings can let themselves in."
	}
	dock := Check{ID: idDockerSocket, Title: "Only chosen users can control Docker", Severity: core.SevHigh, Expected: dockerSocket + " 0660",
		Fix: "Run: sudo chmod 660 " + dockerSocket}
	if !exists(h.sys, dockerSocket) {
		dock.Status, dock.Detail = StatusNotApplicable, "Docker is not running here."
	} else if setModeResult(&dock, problemsOf(h.sys, idDockerSocket)); dock.Status == StatusFail {
		dock.Detail = "Anyone who can talk to Docker can start a container that is root on this machine."
	}
	return append(out, ssh, dock)
}
