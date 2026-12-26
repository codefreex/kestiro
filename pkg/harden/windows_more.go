// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idWinSMBSigning     = "windows.smb_signing"
	idWinSMBGuest       = "windows.smb_guest"
	idWinLSA            = "windows.password_memory"
	idWinWDigest        = "windows.clear_text_passwords"
	idWinLLMNR          = "windows.name_lookup"
	idWinNTLM           = "windows.old_login_methods"
	idWinAnonymous      = "windows.anonymous_lists"
	idWinUAC            = "windows.admin_prompt"
	idWinGuest          = "windows.guest_account"
	idWinBlankPasswords = "windows.blank_passwords"
	idWinLockout        = "windows.account_lockout"
	idWinAutorun        = "windows.autorun"
	idWinScriptLog      = "windows.powershell_log"
	idWinUpdates        = "windows.automatic_updates"
	idWinRM             = "windows.remote_management"
	idWinRemoteRegistry = "windows.remote_registry"
	idWinSpooler        = "windows.print_spooler"
	idWinOldTLS         = "windows.old_encryption"
	idWinPorts          = "windows.exposed_services"
)

// winReg is one registry value with a safe setting. Paths are below
// HKEY_LOCAL_MACHINE.
type winReg struct {
	path, name string
	def        string // what Windows does when the value is not set
	ok         string // values that are fine, separated by spaces
	want       uint32 // the value Kestiro writes
}

func (w winReg) key() string { return w.path + "|" + w.name }

type winRule struct {
	id, title string
	area      string
	sev       core.Severity
	regs      []winReg
	good, bad string // what the setting means, for people
	why, fix  string
	byName    string
	restart   bool
}

const (
	winSchannel    = `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`
	winSystem      = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	winLsa         = `SYSTEM\CurrentControlSet\Control\Lsa`
	winProductType = `SYSTEM\CurrentControlSet\Control\ProductOptions|ProductType`
	winBuild       = `SOFTWARE\Microsoft\Windows NT\CurrentVersion|CurrentBuildNumber`
)

var winRules = []winRule{
	{id: idWinWDigest, title: "Passwords are not kept in memory as readable text", area: "Access", sev: core.SevHigh,
		regs: []winReg{{`SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", "0", "0", 0}},
		good: "Off", bad: "WDigest keeps readable passwords in memory",
		why: "Malware with administrator rights can read the password of everyone who is signed in. Attackers turn this on after a break-in.",
		fix: `Set UseLogonCredential to 0 under HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest.`},
	{id: idWinLSA, title: "The process that holds passwords is protected", area: "Access", sev: core.SevMedium,
		regs: []winReg{{winLsa, "RunAsPPL", "0", "1 2", 1}},
		good: "Protected", bad: "LSASS runs without extra protection",
		why: "Tools that steal passwords read them out of this process.", restart: true,
		fix:    `Turn on "Local Security Authority protection" in Windows Security > Device security > Core isolation, then restart.`,
		byName: "Some old smart card and password programs load into this process and stop working."},
	{id: idWinNTLM, title: "Old and weak login methods are refused", area: "Access", sev: core.SevHigh,
		regs: []winReg{{winLsa, "LmCompatibilityLevel", "3", "3 4 5", 5}},
		good: "NTLMv2 only", bad: "LM or NTLM version 1 is allowed",
		why: "Passwords sent with these methods can be found in seconds.",
		fix: "In Local Security Policy set \"Network security: LAN Manager authentication level\" to \"Send NTLMv2 response only. Refuse LM & NTLM\"."},
	{id: idWinAnonymous, title: "Strangers cannot list accounts and shared folders", area: "Access", sev: core.SevMedium,
		regs: []winReg{{winLsa, "RestrictAnonymousSAM", "1", "1", 1}, {winLsa, "RestrictAnonymous", "0", "1 2", 1}},
		good: "Refused", bad: "Anyone on the network can list names",
		why: "A list of account names is the first step of guessing passwords.",
		fix: "In Local Security Policy turn on \"Network access: Do not allow anonymous enumeration of SAM accounts and shares\"."},
	{id: idWinUAC, title: "Windows asks before a program gets administrator rights", area: "Access", sev: core.SevHigh,
		regs: []winReg{{winSystem, "EnableLUA", "1", "1", 1}, {winSystem, "ConsentPromptBehaviorAdmin", "5", "1 2 3 4 5", 2}},
		good: "Windows asks", bad: "Programs get administrator rights without a question",
		why: "Any program you start can change the whole system without you noticing.", restart: true,
		fix: "Open \"Change User Account Control settings\" and move the slider to the top position."},
	{id: idWinBlankPasswords, title: "Accounts without a password work only at the keyboard", area: "Access", sev: core.SevHigh,
		regs: []winReg{{winLsa, "LimitBlankPasswordUse", "1", "1", 1}},
		good: "Limited to the keyboard", bad: "Accounts without a password can sign in over the network",
		why: "Anyone who knows the account name can sign in from another machine.",
		fix: "In Local Security Policy turn on \"Accounts: Limit local account use of blank passwords to console logon only\"."},
	{id: idWinSMBGuest, title: "File sharing refuses guests without a login", area: "Network", sev: core.SevMedium,
		regs: []winReg{{`SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation`, "AllowInsecureGuestAuth", "-", "0 -", 0},
			{`SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`, "AllowInsecureGuestAuth", "-", "0 -", 0}},
		good: "Refused", bad: "Guest logins are allowed",
		why:    "A false file server can hand out harmful files, and nothing proves who it is.",
		fix:    "In Local Group Policy set Computer Configuration > Administrative Templates > Network > Lanman Workstation > \"Enable insecure guest logons\" to Disabled.",
		byName: "Shared folders on home storage devices without a login stop working."},
	{id: idWinSMBSigning, title: "File sharing checks that messages were not changed", area: "Network", sev: core.SevMedium,
		regs: []winReg{{`SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`, "RequireSecuritySignature", "0", "1", 1},
			{`SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "RequireSecuritySignature", "0", "1", 1}},
		good: "Signing is required", bad: "Signing is not required",
		why:    "Someone on the same network can pass on your login to another machine and use it there.",
		fix:    "Run as administrator: Set-SmbClientConfiguration -RequireSecuritySignature $true and Set-SmbServerConfiguration -RequireSecuritySignature $true",
		byName: "Old storage devices that cannot sign messages are no longer reachable."},
	{id: idWinLLMNR, title: "Names are not looked up by asking the whole network", area: "Network", sev: core.SevMedium,
		regs: []winReg{{`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", "1", "0", 0}},
		good: "Off", bad: "Any machine on the network may answer",
		why: "When a name is typed wrong, an attacker on the same network answers and receives your login.",
		fix: "In Local Group Policy set Computer Configuration > Administrative Templates > Network > DNS Client > \"Turn off multicast name resolution\" to Enabled."},
	{id: idWinRM, title: "Remote management does not send passwords in clear text", area: "Network", sev: core.SevHigh,
		regs: []winReg{{`SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service`, "auth_basic", "0", "0", 0},
			{`SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service`, "allow_unencrypted", "0", "0", 0},
			{`SOFTWARE\Policies\Microsoft\Windows\WinRM\Service`, "AllowBasic", "0", "0", 0},
			{`SOFTWARE\Policies\Microsoft\Windows\WinRM\Service`, "AllowUnencryptedTraffic", "0", "0", 0}},
		good: "Encrypted logins only", bad: "Clear text is allowed",
		why: "Anyone on the way can read the administrator password.",
		fix: "Run as administrator: winrm set winrm/config/service '@{AllowUnencrypted=\"false\"}' and winrm set winrm/config/service/auth '@{Basic=\"false\"}'"},
	{id: idWinRemoteRegistry, title: "The registry cannot be changed from other machines", area: "Network", sev: core.SevMedium,
		regs: []winReg{{`SYSTEM\CurrentControlSet\Services\RemoteRegistry`, "Start", "4", "4 3", 4}},
		good: "Off", bad: "The Remote Registry service starts by itself",
		why:    "Someone with a stolen login can change settings of this machine from anywhere on the network.",
		fix:    "Run as administrator: Set-Service RemoteRegistry -StartupType Disabled",
		byName: "Some management programs need this service.", restart: true},
	{id: idWinSpooler, title: "Printing does not accept connections from other machines", area: "Network", sev: core.SevMedium,
		regs: []winReg{{`SOFTWARE\Policies\Microsoft\Windows NT\Printers`, "RegisterSpoolerRemoteRpcEndPoint", "1", "2", 2}},
		good: "Local only", bad: "Other machines may connect to the print service",
		why:    "The print service had several flaws, such as PrintNightmare, that gave attackers full control over the network.",
		fix:    "In Local Group Policy set Computer Configuration > Administrative Templates > Printers > \"Allow Print Spooler to accept client connections\" to Disabled.",
		byName: "Printers that this machine shares with others stop working.", restart: true},
	{id: idWinAutorun, title: "Nothing starts by itself from a USB stick", area: "Protection", sev: core.SevMedium,
		regs: []winReg{{`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun", "145", "255", 255}},
		good: "Off for every drive", bad: "AutoPlay is on for some drives",
		why: "A prepared USB stick can start a program as soon as it is plugged in.",
		fix: "In Local Group Policy set Computer Configuration > Administrative Templates > Windows Components > AutoPlay Policies > \"Turn off Autoplay\" to Enabled for all drives."},
	{id: idWinScriptLog, title: "PowerShell records the scripts it runs", area: "Records", sev: core.SevLow,
		regs: []winReg{{`SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging", "0", "1", 1}},
		good: "On", bad: "Scripts are not recorded",
		why:    "Most attacks on Windows use PowerShell. Without a record nobody can see what they did.",
		fix:    "In Local Group Policy set Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell > \"Turn on PowerShell Script Block Logging\" to Enabled.",
		byName: "Passwords written inside scripts also end up in the event log."},
	{id: idWinUpdates, title: "Windows installs updates by itself", area: "Updates", sev: core.SevHigh,
		regs: []winReg{{`SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`, "NoAutoUpdate", "0", "0", 0}},
		good: "Automatic", bad: "Automatic updates are turned off",
		why: "Fixes for known flaws are not installed until someone does it by hand.",
		fix: "In Local Group Policy set Computer Configuration > Administrative Templates > Windows Components > Windows Update > \"Configure Automatic Updates\" to Enabled or Not configured."},
}

// winOldTLS are the server sides of the outdated protocols.
var winOldTLS = []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"}

func winRuleOf(id string) (winRule, bool) {
	for _, r := range winRules {
		if r.id == id {
			return r, true
		}
	}
	return winRule{}, false
}

// windowsKeyList is the list of registry values the read script asks for.
func windowsKeyList() string {
	keys := []string{winProductType, winBuild}
	for _, r := range winRules {
		for _, g := range r.regs {
			keys = append(keys, g.key())
		}
	}
	for _, p := range winOldTLS {
		keys = append(keys, winSchannel+p+`\Server|Enabled`)
	}
	for i, k := range keys {
		keys[i] = "'" + k + "'"
	}
	return strings.Join(keys, ",")
}

func winMoreChecks(f winFacts) []Check {
	var out []Check
	for _, r := range winRules {
		out = append(out, r.check(f))
	}
	return append(out, winGuest(f), winLockout(f), winEncryption(f), winPorts(f))
}

func (r winRule) check(f winFacts) Check {
	c := Check{ID: r.id, Title: r.title, Area: r.area, Severity: r.sev, Expected: r.good, Fix: r.fix, ByName: r.byName}
	known := 0
	for _, g := range r.regs {
		v, ok := f.Reg[g.key()]
		if !ok || v == "?" {
			continue
		}
		known++
		set := v
		if v == "-" {
			v, set = g.def, "not set"
		}
		if !strings.Contains(" "+g.ok+" ", " "+v+" ") {
			name := g.name
			if slices.ContainsFunc(r.regs, func(o winReg) bool { return o.name == g.name && o.path != g.path }) {
				if parts := strings.Split(g.path, `\`); len(parts) > 1 { // two services with a value of this name
					name = parts[len(parts)-2] + " " + name
				}
			}
			c.Items = append(c.Items, name+" = "+set)
		}
	}
	switch {
	case known < len(r.regs) && len(c.Items) == 0:
		c.Status, c.Detail = StatusUnknown, "The setting could not be read. Run as administrator for a complete check."
	case len(c.Items) > 0:
		c.Status, c.Detail, c.AutoFix = StatusFail, r.why, true
		c.Current = r.bad + " (" + strings.Join(c.Items, ", ") + ")"
	default:
		c.Status, c.Current = StatusPass, r.good
	}
	return c
}

func winGuest(f winFacts) Check {
	c := Check{ID: idWinGuest, Title: "The guest account is off", Area: "Access", Severity: core.SevHigh, Expected: "Off",
		Fix: "Run as administrator: Get-LocalUser | Where-Object SID -like '*-501' | Disable-LocalUser"}
	switch {
	case f.Guest == nil:
		c.Status, c.Detail = StatusUnknown, "The accounts of this machine could not be read."
	case *f.Guest:
		c.Status, c.Current, c.AutoFix, c.Detail = StatusFail, "On", true, "Anyone can sign in without a password."
	default:
		c.Status, c.Current = StatusPass, "Off"
	}
	return c
}

func winLockout(f winFacts) Check {
	c := Check{ID: idWinLockout, Title: "Wrong passwords lock an account for a while", Area: "Access", Severity: core.SevMedium, Expected: "Locked after 10 wrong passwords or fewer",
		Fix: "Run as administrator: net accounts /lockoutthreshold:10"}
	switch {
	case f.Lockout == nil:
		c.Status, c.Detail = StatusUnknown, "The password rules could not be read."
	case *f.Lockout == 0 || *f.Lockout > 10:
		c.Status, c.AutoFix, c.Detail = StatusFail, true, "Someone can try passwords without end."
		if c.Current = "Never locked"; *f.Lockout > 0 {
			c.Current = fmt.Sprintf("Locked after %d wrong passwords", *f.Lockout)
		}
	default:
		c.Status, c.Current = StatusPass, fmt.Sprintf("Locked after %d wrong passwords", *f.Lockout)
	}
	return c
}

func winEncryption(f winFacts) Check {
	c := Check{ID: idWinOldTLS, Title: "Outdated encryption is off for services", Area: "Encryption", Severity: core.SevMedium, Expected: "SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 off",
		Fix:    `For each protocol listed set Enabled to 0 under HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\<protocol>\Server, then restart.`,
		ByName: "Very old programs that connect to this machine may stop working. A restart is needed."}
	build, err := strconv.Atoi(f.Reg[winBuild])
	known := 0
	for _, p := range winOldTLS {
		v, ok := f.Reg[winSchannel+p+`\Server|Enabled`]
		if !ok || v == "?" {
			continue
		}
		known++
		if v == "-" {
			// SSL is off by default since Windows 10. TLS 1.0 and 1.1 are off by
			// default since Windows 11 24H2 and Server 2025.
			if strings.HasPrefix(p, "SSL") || err == nil && build >= 26100 {
				continue
			}
			c.Items = append(c.Items, p+" (on by default in this version of Windows)")
		} else if v != "0" {
			c.Items = append(c.Items, p)
		}
	}
	switch {
	case known < len(winOldTLS):
		c.Status, c.Detail, c.Items = StatusUnknown, "The setting could not be read.", nil
	default:
		result(&c, "Off", "Web and database services on this machine still accept encryption that can be broken.")
	}
	return c
}

// winPorts lists databases and control services that other machines can
// reach. The Windows firewall may still stop them.
func winPorts(f winFacts) Check {
	c := Check{ID: idWinPorts, Title: "Databases and control services are not open to other machines", Area: "Network", Severity: core.SevHigh, Expected: "They listen on 127.0.0.1 only",
		Fix: "Let the program listen on 127.0.0.1 in its own settings, or block its port in Windows Security > Firewall & network protection."}
	if len(f.Ports) == 0 {
		c.Status, c.Detail = StatusUnknown, "The list of open ports could not be read."
		return c
	}
	worst := core.SevInfo
	for _, p := range f.Ports {
		a, err := netip.ParseAddr(strings.SplitN(p.Address, "%", 2)[0])
		s, ok := knownPorts[fmt.Sprintf("%d/tcp", p.Port)]
		if err != nil || a.IsLoopback() || !ok || p.Port == 9000 || p.Port == 7000 || p.Port == 111 {
			continue
		}
		c.Items = appendOnce(c.Items, fmt.Sprintf("%s on %d/tcp (%s)", s.name, p.Port, p.Program))
		if s.sev.Rank() > worst.Rank() {
			worst = s.sev
		}
	}
	sort.Strings(c.Items)
	if result(&c, "None found", "Other machines on the network can try to log in to them, and some need no login. The firewall may stop this."); len(c.Items) > 0 {
		c.Severity = worst
	}
	c.AutoFix = false
	return c
}
