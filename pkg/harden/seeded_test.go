// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// seededSys is a fake machine that also has permissions, kernel values,
// services, a registry and macOS preferences, all of which can be changed.
type seededSys struct {
	*fakeSys
	modes map[string]string // path -> "0644 0:0"
	units map[string]string // unit -> "active enabled"
	reg   map[string]uint32
	win   map[string]string
	prefs map[string]string
	mac   map[string]string
	ssh   func() error
}

type modeInfo struct {
	fs.FileInfo
	mode fs.FileMode
}

func (m modeInfo) Mode() fs.FileMode { return m.mode }

func (s *seededSys) modeOf(p string, fi fs.FileInfo) string {
	if v, ok := s.modes[p]; ok {
		return v
	}
	if fi.IsDir() {
		return "0755 0:0"
	}
	return "0644 0:0"
}

func (s *seededSys) Stat(p string) (fs.FileInfo, error) {
	fi, err := s.fakeSys.Stat(p)
	if err != nil {
		return nil, err
	}
	m, _, _, _ := parseMode(s.modeOf(p, fi))
	return modeInfo{fi, m | fi.Mode()&fs.ModeDir}, nil
}

func (s *seededSys) Owner(p string) (int, int, error) {
	fi, err := s.fakeSys.Stat(p)
	if err != nil {
		return 0, 0, err
	}
	_, u, g, _ := parseMode(s.modeOf(p, fi))
	return u, g, nil
}

func (s *seededSys) SetMode(p string, m fs.FileMode, uid, gid int) error {
	s.modes[p] = modeText(m, uid, gid)
	return nil
}

func (s *seededSys) WriteFile(p string, b []byte, perm fs.FileMode) error {
	// Like the real one: the rights asked for, the owner it had.
	if fi, err := s.fakeSys.Stat(p); err != nil {
		s.modes[p] = modeText(perm, 0, 0)
	} else if m, uid, gid, _ := parseMode(s.modeOf(p, fi)); m != perm {
		s.modes[p] = modeText(perm, uid, gid)
	}
	return s.fakeSys.WriteFile(p, b, perm)
}

func (s *seededSys) Remove(p string) error {
	delete(s.modes, p)
	return s.fakeSys.Remove(p)
}

func (s *seededSys) WriteKernel(key, value string) error {
	return os.WriteFile(s.p(kernelPath(key)), []byte(value+"\n"), 0o644)
}

func (s *seededSys) SSHAnswers(context.Context, string) error {
	if s.ssh != nil {
		return s.ssh()
	}
	return nil
}

func (s *seededSys) ReadReg(p, n string) (uint32, bool, int, error) {
	v, ok := s.reg[p+"|"+n]
	return v, ok, 0, nil
}
func (s *seededSys) WriteReg(p, n string, v uint32) error { s.reg[p+"|"+n] = v; return nil }
func (s *seededSys) DeleteReg(p, n string, _ int) error   { delete(s.reg, p+"|"+n); return nil }

// state is everything a change can touch, for comparing before and after.
func (s *seededSys) state(t *testing.T) string {
	var sb strings.Builder
	sb.WriteString(snapshot(t, s.root))
	for _, m := range []map[string]string{s.modes, s.units, s.win, s.prefs, s.mac} {
		var ks []string
		for k := range m {
			ks = append(ks, k+"="+m[k])
		}
		sort.Strings(ks)
		sb.WriteString(strings.Join(ks, "\n") + "\n")
	}
	var ks []string
	for k, v := range s.reg {
		ks = append(ks, fmt.Sprintf("%s=%d", k, v))
	}
	sort.Strings(ks)
	return sb.String() + strings.Join(ks, "\n")
}

func (s *seededSys) unit(name, state string) {
	s.put("/usr/lib/systemd/system/"+name, "[Unit]\n")
	s.units[name] = state
}

func testCert(t *testing.T, ends time.Time) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.test"}, NotBefore: ends.Add(-90 * 24 * time.Hour), NotAfter: ends}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newSeeded(f *fakeSys) *seededSys {
	return &seededSys{fakeSys: f, modes: map[string]string{}, units: map[string]string{}, reg: map[string]uint32{}, win: map[string]string{}, prefs: map[string]string{}, mac: map[string]string{}}
}

func picker(bad bool) func(b, g string) string {
	return func(b, g string) string {
		if bad {
			return b
		}
		return g
	}
}

// tcpRow is one line of /proc/net/tcp.
func tcpRow(addr string, port int, state string, inode int) string {
	return fmt.Sprintf("   0: %s:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", addr, port, state, inode)
}

const (
	anyAddr   = "00000000"
	localAddr = "0100007F"
	procHead  = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
)

// kernelBad gives the unsafe value of a setting: most are 0 when 1 is safe.
func kernelBad(k kernelSetting) string {
	switch {
	case k.key == "fs.suid_dumpable", k.want == "0":
		return "1"
	}
	return "0"
}

// seededLinux is an Ubuntu server on which everything is set up badly
// (bad) or well.
func seededLinux(t *testing.T, bad bool) *seededSys {
	s := newSeeded(linuxHost(t))
	pick := picker(bad)
	s.put("/etc/os-release", "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu "+pick("20.04", "24.04")+"\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\""+pick("20.04", "24.04")+"\"\n")
	s.put(sshdConfigPath, pick("Port 22\nPermitRootLogin yes\nPermitEmptyPasswords yes\nHostbasedAuthentication yes\nPermitUserEnvironment yes\nMaxAuthTries 10\nLoginGraceTime 10m\nX11Forwarding yes\nCiphers aes256-ctr,aes128-cbc,3des-cbc\nMACs hmac-sha2-256,hmac-md5\nKexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1\nUsePAM yes\n",
		"Port 22\nPermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 4\nLoginGraceTime 60\nClientAliveInterval 300\nX11Forwarding no\nCiphers aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\nUsePAM yes\n"))
	s.on("sshd -T", func([]string) (string, error) {
		v := map[string]string{"permitrootlogin": "without-password", "passwordauthentication": "yes", "permitemptypasswords": "no", "hostbasedauthentication": "no", "permituserenvironment": "no",
			"maxauthtries": "6", "logingracetime": "120", "clientaliveinterval": "0", "x11forwarding": "no", "authorizedkeysfile": ".ssh/authorized_keys"}
		file := map[string]string{}
		if err := parseSSHDFile(s, sshdConfigPath, file, 0); err != nil {
			return "", err
		}
		for k, x := range file {
			v[k] = x
		}
		out := "listenaddress 0.0.0.0:22\n"
		for k, x := range v {
			out += k + " " + x + "\n"
		}
		return out, nil
	})
	s.put(aptAutoPath, "APT::Periodic::Unattended-Upgrade \""+pick("0", "1")+"\";\n")
	s.put("/etc/ssh/ssh_host_ed25519_key", "key\n")
	s.modes["/etc/ssh/ssh_host_ed25519_key"] = pick("0644 0:0", "0600 0:0")

	s.put("/etc/sudoers", "Defaults env_reset"+pick("", ", use_pty")+"\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n")
	s.modes["/etc/sudoers"] = "0440 0:0"
	s.put("/etc/sudoers.d/90-deploy", "deploy ALL=(ALL) NOPASSWD: "+pick("ALL", "/usr/bin/systemctl restart app")+"\n")
	s.modes["/etc/sudoers.d/90-deploy"] = pick("0666 0:0", "0440 0:0")
	s.on("sudo -V", func([]string) (string, error) { return "Sudo version 1.9.9\n", nil })
	s.on("visudo", func([]string) (string, error) { return "/etc/sudoers: parsed OK\n", nil })

	s.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:Admin:/home/admin:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\ndeploy:x:1006:1006::/home/deploy:/bin/sh\n"+pick("toor:x:0:0::/root:/bin/bash\n", ""))
	s.put("/etc/shadow", "root:*:19000:0:99999:7:::\nadmin:$y$j9T$abc$def:19000:0:99999:7:::\ndeploy:$y$j9T$abc$ghi:19000:0:99999:7:::\n"+pick("old:$1$abc$def:19000:0:99999:7:::\nguest::19000:0:99999:7:::\n", ""))
	s.modes["/etc/shadow"] = pick("0644 0:42", "0640 0:42")
	s.on("passwd", func(a []string) (string, error) {
		from, to := "guest::", "guest:!:"
		if a[0] == "-d" {
			from, to = to, from
		}
		s.put("/etc/shadow", strings.Replace(s.get("/etc/shadow"), from, to, 1))
		return "", nil
	})
	s.put("/etc/crontab", "17 * * * * root run-parts /etc/cron.hourly\n")
	s.modes["/etc/crontab"] = pick("0664 1000:0", "0644 0:0")
	s.put("/usr/local/bin/backup.sh", "#!/bin/sh\n")
	s.modes["/usr/local/bin/backup.sh"] = pick("0777 0:0", "0755 0:0")
	s.put("/tmp/x", "")
	s.modes["/tmp"] = pick("0777 0:0", "1777 0:0")
	s.put(dockerSocket, "")
	s.modes[dockerSocket] = pick("0666 0:999", "0660 0:999")

	for _, r := range kernelRules {
		for _, k := range r.settings {
			s.put(kernelPath(k.key), pick(kernelBad(k), k.want)+"\n")
		}
	}
	s.put("/proc/sys/kernel/osrelease", pick("5.4.0-100-generic\n", "5.4.0-216-generic\n"))
	s.put("/boot/vmlinuz-5.4.0-216-generic", "")
	s.put("/sys/module/apparmor/parameters/enabled", pick("N\n", "Y\n"))

	rows := procHead + tcpRow(anyAddr, 22, "0A", 1) + tcpRow(anyAddr, 80, "0A", 2)
	if bad {
		rows += tcpRow(anyAddr, 23, "0A", 3) + tcpRow(anyAddr, 2375, "0A", 4) + tcpRow(anyAddr, 4444, "0A", 5)
	}
	s.put("/proc/net/tcp", rows+tcpRow(pick(anyAddr, localAddr), 6379, "0A", 6)+tcpRow(localAddr, 9999, "01", 7))
	s.put("/proc/77/status", "Name:\tnode\nPPid:\t1\nUid:\t"+pick("0\t0", "1000\t1000")+"\t0\t0\n")
	s.put("/proc/77/cmdline", "node\x00--inspect="+pick("0.0.0.0", "127.0.0.1")+":9229\x00/srv/app/server.js\x00")

	s.unit("ssh.service", "active enabled")
	s.unit("telnet.socket", pick("active enabled", "inactive disabled"))
	for _, u := range []string{"nginx.service", "apache2.service", "redis-server.service", "mysql.service"} {
		s.unit(u, "active enabled")
	}
	s.unit("auditd.service", pick("inactive disabled", "active enabled"))
	s.unit("systemd-timesyncd.service", pick("inactive disabled", "active enabled"))
	seedUfw(t, s, !bad)
	s.bins["apt-get"] = true
	s.on("apt-get", func([]string) (string, error) {
		return "Reading package lists...\nInst curl [7.81.0] (7.81.1 Ubuntu:22.04/jammy-updates [amd64])\n" + pick("Inst openssl [3.0.2] (3.0.3 Ubuntu:22.04/jammy-security [amd64])\n", ""), nil
	})
	s.on("systemctl", s.systemctl)

	s.put(nginxConf, "user www-data;\nhttp {\n\t"+pick("ssl_protocols TLSv1 TLSv1.1 TLSv1.2; # old", "ssl_protocols TLSv1.2 TLSv1.3;\n\tserver_tokens off;")+"\n\tinclude /etc/nginx/sites-enabled/*;\n}\n")
	s.modes[nginxConf] = pick("0666 0:0", "0644 0:0")
	s.put("/etc/nginx/sites-enabled/shop", "server {\n\tlisten 443 ssl;\n\tssl_certificate /etc/ssl/shop.pem;\n\tssl_certificate_key /etc/ssl/private/shop.key;\n\tlocation /files { autoindex "+pick("on", "off")+"; }\n}\n")
	days := 60
	if bad {
		days = 3
	}
	s.put("/etc/ssl/shop.pem", testCert(t, time.Now().Add(time.Duration(days)*24*time.Hour+time.Hour)))
	s.put("/etc/ssl/private/shop.key", "key\n")
	s.modes["/etc/ssl/private/shop.key"] = pick("0644 0:0", "0600 0:0")
	s.on("nginx -t", func([]string) (string, error) { return "", nil })

	s.bins["apache2ctl"] = true
	s.on("apache2ctl configtest", func([]string) (string, error) { return "", nil })
	s.put("/etc/apache2/apache2.conf", "<Directory /var/www/>\n\tOptions "+pick("Indexes FollowSymLinks", "FollowSymLinks")+"\n</Directory>\nIncludeOptional mods-enabled/*.conf\nIncludeOptional conf-enabled/*.conf\n")
	s.put("/etc/apache2/mods-enabled/ssl.conf", "SSLProtocol "+pick("all -SSLv3", "-all +TLSv1.2 +TLSv1.3")+"\n")
	s.put("/etc/apache2/conf-enabled/security.conf", pick("ServerTokens OS\nServerSignature On\nTraceEnable On\n", "ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n"))

	onoff := pick("On", "Off")
	s.put("/etc/php/8.3/fpm/php.ini", "[PHP]\nexpose_php = "+onoff+"\ndisplay_errors = "+onoff+" ; shown\nallow_url_include = Off\n")
	s.put("/etc/php/8.3/fpm/pool.d/www.conf", "[www]\nuser = "+pick("root", "www-data")+"\nlisten = "+pick("9000", "/run/php/php8.3-fpm.sock")+"\n")

	s.put("/etc/redis/redis.conf", pick("bind * -::*\nprotected-mode no\n", "bind 127.0.0.1 -::1\nprotected-mode yes\n"))
	s.put("/etc/postgresql/16/main/pg_hba.conf", "local all postgres peer\nhost all all "+pick("0.0.0.0/0 trust", "127.0.0.1/32 scram-sha-256")+"\n")
	s.put("/etc/mysql/my.cnf", "[mysqld]\n"+pick("skip-grant-tables\n", "")+"bind-address = 127.0.0.1\n")
	s.put("/etc/mongod.conf", pick("net:\n  bindIp: 0.0.0.0\n", "net:\n  bindIp: 127.0.0.1\nsecurity:\n  authorization: enabled\n"))
	s.put("/etc/elasticsearch/elasticsearch.yml", "xpack.security.enabled: "+pick("false", "true")+"\n")
	return s
}

func (s *seededSys) systemctl(a []string) (string, error) {
	u := a[1]
	if !strings.Contains(u, ".") {
		u += ".service"
	}
	st, ok := s.units[u]
	if !ok {
		return "inactive\n", errors.New("exit status 4")
	}
	active, enabled, _ := strings.Cut(st, " ")
	switch a[0] {
	case "is-active":
		return active + "\n", nil
	case "is-enabled":
		return enabled + "\n", nil
	case "enable":
		enabled = "enabled"
	case "disable":
		enabled = "disabled"
	case "start", "stop":
		active = map[string]string{"start": "active", "stop": "inactive"}[a[0]]
		if u == "telnet.socket" {
			row, tcp := tcpRow(anyAddr, 23, "0A", 3), s.get("/proc/net/tcp")
			tcp = strings.Replace(tcp, row, "", 1)
			if a[0] == "start" {
				two := tcpRow(anyAddr, 80, "0A", 2)
				tcp = strings.Replace(tcp, two, two+row, 1)
			}
			s.put("/proc/net/tcp", tcp)
		}
	case "restart":
		active = "active"
	case "reload":
		if active != "active" {
			return "", errors.New(u + " is not active, cannot reload")
		}
	default:
		return "", errors.New("unexpected systemctl call " + a[0])
	}
	s.units[u] = active + " " + enabled
	return "", nil
}

func seedUfw(t *testing.T, s *seededSys, on bool) {
	s.bins["ufw"] = true
	s.win["ufw"] = strconv.FormatBool(on)
	s.put("/etc/ufw/user.rules", "### the file from the package ###\n")
	rules := func() { // written in the program's own way each time
		out := "*filter\n"
		for _, k := range slices.Sorted(maps.Keys(s.win)) {
			if p, ok := strings.CutPrefix(k, "ufw "); ok {
				out += "-A ufw-user-input " + p + "\n"
			}
		}
		s.put("/etc/ufw/user.rules", out)
	}
	s.put("/etc/ufw/sysctl.conf", "# a comment\nnet/ipv4/conf/all/accept_redirects=0\nnet/ipv4/icmp_echo_ignore_broadcasts=1\n#net/ipv4/ip_forward=1\n")
	s.on("ufw", func(a []string) (string, error) {
		switch strings.Join(a, " ") {
		case "status":
			return map[string]string{"true": "Status: active\n", "false": "Status: inactive\n"}[s.win["ufw"]], nil
		case "--force enable":
			if s.win["ufw 22/tcp"] == "" {
				t.Error("the firewall was turned on without letting SSH in first")
			}
			s.win["ufw"] = "true"
			for _, v := range ufwKernel(s) { // the real one does this too, and never puts them back
				if err := s.WriteKernel(v[0], v[1]); err != nil {
					t.Error(err)
				}
			}
		case "disable":
			s.win["ufw"] = "false"
		case "show added":
			out := ""
			for k := range s.win {
				if p, ok := strings.CutPrefix(k, "ufw "); ok {
					out += "ufw allow " + p + "\n"
				}
			}
			return out, nil
		default:
			if a[0] == "delete" {
				delete(s.win, "ufw "+a[2])
			} else {
				s.win["ufw "+a[1]] = "allowed"
			}
			rules()
		}
		return "", nil
	})
}

// seededWindows answers the read script from a registry and a few switches.
func seededWindows(t *testing.T, bad bool) *seededSys {
	s := newSeeded(newFakeSys(t, "windows"))
	s.rootUser = true
	pick := picker(bad)
	fw := pick("False", "True")
	s.win = map[string]string{"Domain": fw, "Private": fw, "Public": fw, "guest": pick("True", "False"), "smb1": pick("True", "False"), "lockout": pick("0", "10")}
	badRegs := map[string]uint32{"UseLogonCredential": 1, "RunAsPPL": 0, "LmCompatibilityLevel": 1, "RestrictAnonymousSAM": 0, "RestrictAnonymous": 0, "EnableLUA": 0, "ConsentPromptBehaviorAdmin": 0,
		"LimitBlankPasswordUse": 0, "AllowInsecureGuestAuth": 1, "auth_basic": 1, "allow_unencrypted": 1, "AllowBasic": 1, "AllowUnencryptedTraffic": 1, "Start": 2, "NoAutoUpdate": 1}
	for _, r := range winRules {
		for _, g := range r.regs {
			if v, ok := badRegs[g.name]; bad && ok {
				s.reg[g.key()] = v
			} else if !bad {
				s.reg[g.key()] = g.want
			}
		}
	}
	for _, p := range winOldTLS {
		s.reg[winSchannel+p+`\Server|Enabled`] = uint32(atoi(pick("1", "0")))
	}
	s.reg[winNLA] = uint32(atoi(pick("0", "1")))
	s.on("net", func(a []string) (string, error) {
		s.win["lockout"] = strings.TrimPrefix(a[1], "/lockoutthreshold:")
		return "", nil
	})
	s.on("powershell.exe", func(a []string) (string, error) {
		if script := a[len(a)-1]; script != windowsScript {
			return s.powershell(strings.TrimPrefix(script, "$ErrorActionPreference = 'Stop'; "))
		}
		reg := map[string]string{}
		for _, k := range strings.Split(windowsKeyList(), ",") {
			k = strings.Trim(k, "'")
			reg[k] = "-"
			if v, ok := s.reg[k]; ok {
				reg[k] = strconv.Itoa(int(v))
			}
		}
		reg[winBuild], reg[winProductType] = "26100", "WinNT"
		var profiles []any
		for _, n := range []string{"Domain", "Private", "Public"} {
			profiles = append(profiles, map[string]string{"name": n, "enabled": s.win[n]})
		}
		b, _ := json.Marshal(map[string]any{
			"firewall": profiles, "defender": map[string]bool{"realtime": !bad, "antivirus": true}, "bitlocker": map[string]any{"source": "shell", "code": atoi(pick("2", "1"))},
			"smb1": s.win["smb1"] == "True", "rdp_deny": 0, "rdp_nla": s.reg[winNLA], "reg": reg, "guest": s.win["guest"] == "True",
			"ports": []any{map[string]any{"address": pick("0.0.0.0", "127.0.0.1"), "port": 3306, "pid": 9, "program": "mysqld"}, map[string]any{"address": "::", "port": 445, "pid": 4, "program": "System"}},
		})
		return string(b), nil
	})
	return s
}

func (s *seededSys) LockoutThreshold() (int, error) { return atoi(s.win["lockout"]), nil }

func (s *seededSys) powershell(script string) (string, error) {
	if script == winRemoteDesktopRule {
		if s.win["rule"] == "off" {
			return "blocked\r\n", nil
		}
		return "fine\r\n", nil
	}
	for _, n := range []string{"Domain", "Private", "Public"} {
		if script == "[string](Get-NetFirewallProfile -Name "+n+").Enabled" {
			return s.win[n] + "\r\n", nil
		}
		if v, ok := strings.CutPrefix(script, "Set-NetFirewallProfile -Name "+n+" -Enabled "); ok {
			s.win[n] = v
			return "", nil
		}
	}
	for _, c := range []struct{ has, key, set string }{
		{"Enable-LocalUser", "guest", "True"}, {"Disable-LocalUser", "guest", "False"}, {"Get-LocalUser", "guest", ""},
		{"EnableSMB1Protocol $true", "smb1", "True"}, {"EnableSMB1Protocol $false", "smb1", "False"}, {"Get-SmbServerConfiguration", "smb1", ""},
	} {
		if strings.Contains(script, c.has) {
			if c.set != "" {
				s.win[c.key] = c.set
				return "", nil
			}
			return s.win[c.key], nil
		}
	}
	return "", errors.New("unexpected script " + script)
}

func seededMac(t *testing.T, bad bool) *seededSys {
	s := newSeeded(newFakeSys(t, "darwin"))
	s.rootUser, s.bins["defaults"] = true, true
	pick := picker(bad)
	s.mac = map[string]string{"globalstate": pick("off", "on"), "stealthmode": pick("off", "on"), "gatekeeper": pick("disabled", "enabled")}
	for _, n := range macSharingServices {
		s.mac[n] = pick("enabled", "disabled")
	}
	if bad {
		s.prefs = map[string]string{macUpdateDomain + "|AutomaticDownload": "0", macUpdateDomain + "|CriticalUpdateInstall": "0", macLoginDomain + "|GuestEnabled": "1", macLoginDomain + "|autoLoginUser": "sam"}
	}
	say := func(cmd, text string) { s.on(cmd, func([]string) (string, error) { return text, nil }) }
	say("fdesetup status", "FileVault is "+pick("Off", "On")+".\n")
	say("csrutil status", "System Integrity Protection status: "+pick("disabled", "enabled")+".\n")
	say("lsof", "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nmysqld 90 sam 20u IPv4 0x1 0t0 TCP "+pick("*", "127.0.0.1")+":3306 (LISTEN)\nControlCe 91 sam 20u IPv4 0x1 0t0 TCP *:7000 (LISTEN)\n")
	s.on("sysadminctl", func([]string) (string, error) {
		return "", errors.New("sysadminctl: exit status 0: screenLock " + pick("is off", "delay is immediate"))
	})
	s.on(socketFilterFW, func(a []string) (string, error) {
		k, get := strings.CutPrefix(a[0], "--get")
		if !get {
			s.mac[strings.TrimPrefix(a[0], "--set")] = a[1]
			return "", nil
		}
		if k == "stealthmode" {
			return "Firewall stealth mode is " + s.mac[k] + "\n", nil
		}
		return map[string]string{"on": "Firewall is enabled. (State = 1)\n", "off": "Firewall is disabled. (State = 0)\n"}[s.mac[k]], nil
	})
	s.on("spctl", func(a []string) (string, error) {
		if v, ok := strings.CutPrefix(a[0], "--master-"); ok {
			s.mac["gatekeeper"] = v + "d"
		}
		return "assessments " + s.mac["gatekeeper"] + "\n", nil
	})
	s.on("defaults", func(a []string) (string, error) {
		k := a[1] + "|" + a[2]
		switch a[0] {
		case "read":
			if v, ok := s.prefs[k]; ok {
				return v + "\n", nil
			}
			return "", errors.New("exit status 1: the domain/default pair does not exist")
		case "write":
			s.prefs[k] = map[string]string{"true": "1", "false": "0"}[a[4]]
		case "delete":
			delete(s.prefs, k)
		}
		return "", nil
	})
	s.on("launchctl", func(a []string) (string, error) {
		switch a[0] {
		case "print-disabled":
			out := "disabled services = {\n"
			for _, n := range macSharingServices {
				out += "\t\"" + n + "\" => " + s.mac[n] + "\n"
			}
			return out + "}\n", nil
		case "enable", "disable":
			s.mac[strings.TrimPrefix(a[1], "system/")] = a[0] + "d"
		}
		return "", nil
	})
	return s
}
