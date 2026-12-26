// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Setting is a value outside a file that a change sets: a kernel value, the
// permissions of a file, the state of a service, a registry value. The value
// it had is kept for undo.
type Setting struct {
	// ID is the kind and the name, for example
	// "kernel:net.ipv4.tcp_syncookies".
	ID     string `json:"id"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// notSet is the value of a setting that is not there.
const notSet = "not set"

// settingKind reads and writes one kind of setting. Undo runs with full
// rights from a record on disk, so each kind says which names and values it
// accepts; anything else is refused.
type settingKind struct {
	valid func(name, before, after string) bool
	read  func(ctx context.Context, sys System, name string) (string, error)
	write func(ctx context.Context, sys System, name, value string) error
}

func (s Setting) kind() (settingKind, string, error) {
	kind, name, _ := strings.Cut(s.ID, ":")
	k, ok := settingKinds[kind]
	if !ok || !k.valid(name, s.Before, s.After) {
		return settingKind{}, "", fmt.Errorf("it names the setting %q with a value Kestiro never writes", s.ID)
	}
	return k, name, nil
}

func (s Setting) read(ctx context.Context, sys System) (string, error) {
	k, name, err := s.kind()
	if err != nil {
		return "", err
	}
	return k.read(ctx, sys, name)
}

func (s Setting) write(ctx context.Context, sys System, value string) error {
	k, name, err := s.kind()
	if err != nil {
		return err
	}
	if err := k.write(ctx, sys, name, value); err != nil {
		return fmt.Errorf("%s: %w", s.ID, err)
	}
	return nil
}

func oneOf(v string, list ...string) bool {
	for _, x := range list {
		if v == x {
			return true
		}
	}
	return false
}

func states(a, b string) func(string, string, string) bool {
	return func(_, before, after string) bool { return oneOf(before, a, b) && oneOf(after, a, b) }
}

var (
	modeValue  = regexp.MustCompile(`^([0-7]{4}) (\d{1,10}):(\d{1,10})$`)
	userName   = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}\$?$`)
	portName   = regexp.MustCompile(`^[1-9][0-9]{0,4}/(tcp|udp)$`)
	smallValue = regexp.MustCompile(`^-?[0-9]{1,10}$`)
	regMissing = regexp.MustCompile(`^not set:[0-9]$`)
)

// kernelWriter sets a value under /proc/sys.
type kernelWriter interface {
	WriteKernel(key, value string) error
}

// regStore reads and writes numbers below HKEY_LOCAL_MACHINE. Missing says
// how many folders of the path are not there.
type regStore interface {
	ReadReg(path, name string) (value uint32, exists bool, missing int, err error)
	WriteReg(path, name string, value uint32) error
	// DeleteReg removes a value, and the last folders of the path when they
	// are empty.
	DeleteReg(path, name string, folders int) error
}

var errNotHere = errors.New("this kind of setting does not exist on this system")

func modeText(m fs.FileMode, uid, gid int) string {
	return fmt.Sprintf("%04o %d:%d", unixMode(m), uid, gid)
}

func parseMode(v string) (m fs.FileMode, uid, gid int, ok bool) {
	p := modeValue.FindStringSubmatch(v)
	if p == nil {
		return 0, 0, 0, false
	}
	n, _ := strconv.ParseUint(p[1], 8, 32)
	return goMode(uint32(n)), atoi(p[2]), atoi(p[3]), true
}

func command(name string, args ...string) func(ctx context.Context, sys System) error {
	return func(ctx context.Context, sys System) error {
		_, err := sys.Run(ctx, name, args...)
		return err
	}
}

func powershell(ctx context.Context, sys System, script string) (string, error) {
	out, err := sys.Run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; "+script)
	return strings.TrimSpace(trimBOM(out)), err
}

func onOff(v string) string {
	if macOn(v) {
		return "on"
	}
	return "off"
}

var settingKinds map[string]settingKind

func init() { // the kinds use checks that use the kinds
	settingKinds = map[string]settingKind{
		"kernel": {
			valid: func(name, before, after string) bool {
				for _, r := range kernelRules {
					for _, s := range r.settings {
						if s.key == name {
							return smallValue.MatchString(before) && after == s.want
						}
					}
				}
				return false
			},
			read: func(_ context.Context, sys System, name string) (string, error) {
				v, ok := readKernel(sys, name)
				if !ok {
					return "", errNotHere
				}
				return v, nil
			},
			write: func(_ context.Context, sys System, name, value string) error {
				w, ok := sys.(kernelWriter)
				if !ok {
					return errNotHere
				}
				return w.WriteKernel(name, value)
			},
		},
		"ufw-kernel": { // what ufw sets by itself
			valid: func(name, before, after string) bool {
				return ufwKernelName.MatchString(name) && smallValue.MatchString(before) && smallValue.MatchString(after)
			},
			read: func(_ context.Context, sys System, name string) (string, error) {
				v, ok := readKernel(sys, name)
				if !ok {
					return "", errNotHere
				}
				return v, nil
			},
			write: func(_ context.Context, sys System, name, value string) error {
				w, ok := sys.(kernelWriter)
				if !ok {
					return errNotHere
				}
				return w.WriteKernel(name, value)
			},
		},
		"permissions": {
			// A change only takes rights away or gives the file to root. It
			// never touches the bits that make a program run as its owner.
			valid: func(name, before, after string) bool {
				bm, _, _, ok1 := parseMode(before)
				am, au, _, ok2 := parseMode(after)
				special := fs.ModeSetuid | fs.ModeSetgid
				_, bu, _, _ := parseMode(before)
				return ok1 && ok2 && path.IsAbs(name) && path.Clean(name) == name && bm&special == am&special &&
					am.Perm()&^bm.Perm() == 0 && (au == 0 || au == bu)
			},
			read: func(_ context.Context, sys System, name string) (string, error) {
				m, u, g, err := fileMode(sys, name)
				if err != nil {
					return "", err
				}
				return modeText(m, u, g), nil
			},
			write: func(_ context.Context, sys System, name, value string) error {
				o, ok := sys.(owners)
				if !ok {
					return errNotHere
				}
				m, u, g, _ := parseMode(value)
				return o.SetMode(name, m, u, g)
			},
		},
		"shared-folder": { // the sticky bit of a folder such as /tmp
			valid: func(name, before, after string) bool {
				bm, bu, bg, ok1 := parseMode(before)
				am, au, ag, ok2 := parseMode(after)
				return ok1 && ok2 && oneOf(name, sharedTemp...) && am == bm|fs.ModeSticky && au == bu && ag == bg
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				return settingKinds["permissions"].read(ctx, sys, name)
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				return settingKinds["permissions"].write(ctx, sys, name, value)
			},
		},
		"service": {
			valid: func(name, before, after string) bool {
				all := append(append([]string{"firewalld.service", "auditd.service", "dnf-automatic.timer", "dnf-automatic-install.timer"}, oldUnits...), timeServices...)
				known := []string{"on", "off", "on now", "on at start"}
				return oneOf(name, all...) && oneOf(before, known...) && oneOf(after, "on", "off")
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				active, enabled := unitState(ctx, sys, name)
				switch {
				case active && enabled:
					return "on", nil
				case active:
					return "on now", nil
				case enabled:
					return "on at start", nil
				}
				return "off", nil
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				start, enable := value == "on" || value == "on now", value == "on" || value == "on at start"
				verbs := map[bool][2]string{true: {"enable", "start"}, false: {"disable", "stop"}}
				_, err1 := sys.Run(ctx, "systemctl", verbs[enable][0], name)
				_, err2 := sys.Run(ctx, "systemctl", verbs[start][1], name)
				return errors.Join(err1, err2)
			},
		},
		"account": { // an account without a password: locked or open
			valid: func(name, before, after string) bool {
				return userName.MatchString(name) && before == "no password" && after == "locked"
			},
			read: func(_ context.Context, sys System, name string) (string, error) {
				b, err := sys.ReadFile("/etc/shadow")
				if err != nil {
					return "", err
				}
				for _, l := range strings.Split(string(b), "\n") {
					if f := strings.Split(l, ":"); len(f) > 1 && f[0] == name {
						switch f[1] {
						case "":
							return "no password", nil
						case "!", "!!", "*":
							return "locked", nil
						}
						return "has a password", nil
					}
				}
				return "", fmt.Errorf("there is no account %s", name)
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				flag := "-l"
				if value == "no password" {
					flag = "-d"
				}
				return command("passwd", flag, name)(ctx, sys)
			},
		},
		"ufw-port": {
			valid: func(name, before, after string) bool {
				return portName.MatchString(name) && before == "closed" && after == "open"
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				out, err := sys.Run(ctx, "ufw", "show", "added")
				for _, l := range strings.Split(out, "\n") {
					if strings.TrimSpace(l) == "ufw allow "+name {
						return "open", nil
					}
				}
				return "closed", err
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				if value == "open" {
					return command("ufw", "allow", name)(ctx, sys)
				}
				return command("ufw", "delete", "allow", name)(ctx, sys)
			},
		},
		"ufw": {
			valid: func(name, before, after string) bool {
				return name == "firewall" && states("on", "off")("", before, after)
			},
			read: func(ctx context.Context, sys System, _ string) (string, error) {
				out, err := sys.Run(ctx, "ufw", "status")
				if strings.Contains(strings.ToLower(out), "status: active") {
					return "on", nil
				}
				return "off", err
			},
			write: func(ctx context.Context, sys System, _, value string) error {
				if value == "on" {
					return command("ufw", "--force", "enable")(ctx, sys)
				}
				return command("ufw", "disable")(ctx, sys)
			},
		},
		"firewalld-port": {
			valid: func(name, before, after string) bool {
				return portName.MatchString(name) && before == "closed" && after == "open"
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				out, _ := sys.Run(ctx, "firewall-offline-cmd", "--query-port="+name) // "no" also gives an error code
				if strings.TrimSpace(out) == "yes" {
					return "open", nil
				}
				return "closed", nil
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				if value == "open" {
					return command("firewall-offline-cmd", "--add-port="+name)(ctx, sys)
				}
				return command("firewall-offline-cmd", "--remove-port="+name)(ctx, sys)
			},
		},

		// ------------------------------------------------------- Windows
		"registry": {
			valid: func(name, before, after string) bool {
				return winRegAllowed(name, after) && (smallValue.MatchString(before) || regMissing.MatchString(before))
			},
			read: func(_ context.Context, sys System, name string) (string, error) {
				r, ok := sys.(regStore)
				if !ok {
					return "", errNotHere
				}
				p, n, _ := strings.Cut(name, "|")
				v, exists, missing, err := r.ReadReg(p, n)
				if err != nil {
					return "", err
				}
				if !exists {
					return fmt.Sprintf("%s:%d", notSet, missing), nil
				}
				return strconv.FormatUint(uint64(v), 10), nil
			},
			write: func(_ context.Context, sys System, name, value string) error {
				r, ok := sys.(regStore)
				if !ok {
					return errNotHere
				}
				p, n, _ := strings.Cut(name, "|")
				if f, ok := strings.CutPrefix(value, notSet+":"); ok {
					return r.DeleteReg(p, n, atoi(f))
				}
				v, err := strconv.ParseUint(value, 10, 32)
				if err != nil {
					return err
				}
				return r.WriteReg(p, n, uint32(v))
			},
		},
		"windows-firewall": {
			valid: func(name, before, after string) bool {
				return oneOf(name, "Domain", "Private", "Public") && states("on", "off")("", before, after)
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				out, err := powershell(ctx, sys, "[string](Get-NetFirewallProfile -Name "+name+").Enabled")
				if err != nil {
					return "", err
				}
				return onOff(out), nil
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				v := map[string]string{"on": "True", "off": "False"}[value]
				_, err := powershell(ctx, sys, "Set-NetFirewallProfile -Name "+name+" -Enabled "+v)
				return err
			},
		},
		"windows": { // single switches with a command of their own
			valid: func(name, before, after string) bool {
				if name == "lockout" {
					return smallValue.MatchString(before) && after == "10"
				}
				return oneOf(name, "guest", "smb1") && before == "on" && after == "off"
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				if name == "lockout" {
					l, ok := sys.(lockoutReader)
					if !ok {
						return "", errNotHere
					}
					n, err := l.LockoutThreshold()
					return strconv.Itoa(n), err
				}
				out, err := powershell(ctx, sys, map[string]string{
					"guest": "[string](Get-LocalUser | Where-Object { [string]$_.SID -like 'S-1-5-*-501' }).Enabled",
					"smb1":  "[string](Get-SmbServerConfiguration).EnableSMB1Protocol",
				}[name])
				if err != nil {
					return out, err
				}
				return onOff(out), nil
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				script := ""
				switch name + " " + value {
				case "guest on":
					script = "Get-LocalUser | Where-Object { [string]$_.SID -like 'S-1-5-*-501' } | Enable-LocalUser"
				case "guest off":
					script = "Get-LocalUser | Where-Object { [string]$_.SID -like 'S-1-5-*-501' } | Disable-LocalUser"
				case "smb1 on":
					script = "Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force"
				case "smb1 off":
					script = "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"
				default:
					return command("net", "accounts", "/lockoutthreshold:"+value)(ctx, sys)
				}
				_, err := powershell(ctx, sys, script)
				return err
			},
		},

		// ------------------------------------------------------- macOS
		"mac-firewall": {
			valid: func(name, before, after string) bool {
				return oneOf(name, "globalstate", "stealthmode") && states("on", "off")("", before, after)
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				out, err := sys.Run(ctx, socketFilterFW, "--get"+name)
				low := strings.ToLower(out)
				if err != nil && out == "" {
					return "", err
				}
				if strings.Contains(low, "disabled") || strings.Contains(low, "is off") {
					return "off", nil
				}
				return "on", nil
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				return command(socketFilterFW, "--set"+name, value)(ctx, sys)
			},
		},
		"mac-gatekeeper": {
			valid: func(name, before, after string) bool { return name == "checks" && before == "off" && after == "on" },
			read: func(ctx context.Context, sys System, _ string) (string, error) {
				out, err := sys.Run(ctx, "spctl", "--status")
				if strings.Contains(strings.ToLower(out), "assessments enabled") {
					return "on", nil
				}
				if out == "" {
					return "", err
				}
				return "off", nil
			},
			write: func(ctx context.Context, sys System, _, value string) error {
				return command("spctl", map[string]string{"on": "--master-enable", "off": "--master-disable"}[value])(ctx, sys)
			},
		},
		"mac-preference": {
			valid: func(name, before, after string) bool {
				ok := name == macLoginDomain+"|GuestEnabled" && after == "0"
				for _, k := range macUpdateKeys {
					ok = ok || name == macUpdateDomain+"|"+k.key && after == "1"
				}
				return ok && oneOf(before, "0", "1", notSet)
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				d, k, _ := strings.Cut(name, "|")
				v := macDefault(ctx, sys, d, k, notSet)
				if v != notSet {
					v = map[bool]string{true: "1", false: "0"}[macOn(v)]
				}
				return v, nil
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				d, k, _ := strings.Cut(name, "|")
				if value == notSet {
					return command("defaults", "delete", d, k)(ctx, sys)
				}
				return command("defaults", "write", d, k, "-bool", map[string]string{"1": "true", "0": "false"}[value])(ctx, sys)
			},
		},
		"mac-service": {
			valid: func(name, before, after string) bool {
				return oneOf(name, macSharingServices...) && before == "on" && after == "off"
			},
			read: func(ctx context.Context, sys System, name string) (string, error) {
				on := macServices(ctx, sys)
				if on == nil {
					return "", errors.New("the list of services could not be read")
				}
				return map[bool]string{true: "on", false: "off"}[on[name]], nil
			},
			write: func(ctx context.Context, sys System, name, value string) error {
				if value == "on" {
					err := command("launchctl", "enable", "system/"+name)(ctx, sys)
					_, _ = sys.Run(ctx, "launchctl", "bootstrap", "system", "/System/Library/LaunchDaemons/"+macPlists[name])
					return err
				}
				err := command("launchctl", "disable", "system/"+name)(ctx, sys)
				_, _ = sys.Run(ctx, "launchctl", "bootout", "system/"+name) // fails when it is not running
				return err
			},
		},
	}
}

var macSharingServices = []string{"com.openssh.sshd", "com.apple.smbd", "com.apple.screensharing", "com.apple.AEServer"}

var macPlists = map[string]string{"com.openssh.sshd": "ssh.plist", "com.apple.smbd": "com.apple.smbd.plist",
	"com.apple.screensharing": "com.apple.screensharing.plist", "com.apple.AEServer": "com.apple.eppc.plist"}

const winNLA = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|UserAuthentication`

// winRegAllowed says whether Kestiro ever writes this value.
func winRegAllowed(name, after string) bool {
	if name == winNLA {
		return after == "1"
	}
	for _, p := range winOldTLS {
		if name == winSchannel+p+`\Server|Enabled` {
			return after == "0"
		}
	}
	for _, r := range winRules {
		for _, g := range r.regs {
			if g.key() == name {
				return after == strconv.FormatUint(uint64(g.want), 10)
			}
		}
	}
	return false
}
