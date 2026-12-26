// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// windowsScript reads every Windows setting in one PowerShell run and prints
// JSON. It only reads: Get-* cmdlets, registry reads and `sc.exe qc`. The
// SMBv1 client counts as on unless its driver is missing or disabled.
var windowsScript = strings.Replace(`$ErrorActionPreference = 'Stop'
$r = [ordered]@{}
try { $r.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled } }) } catch { $r.firewall_error = $_.Exception.Message }
try { $m = Get-MpComputerStatus; $r.defender = [ordered]@{ realtime = [bool]$m.RealTimeProtectionEnabled; antivirus = [bool]$m.AntivirusEnabled } } catch { $r.defender_error = $_.Exception.Message }
try { $v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection'); if ($null -ne $v -and [int]$v -ne 0) { $r.bitlocker = [ordered]@{ source = 'shell'; code = [int]$v } } } catch {}
if (-not $r.Contains('bitlocker')) { try { $b = Get-BitLockerVolume -MountPoint $env:SystemDrive; $r.bitlocker = [ordered]@{ source = 'volume'; protection = [string]$b.ProtectionStatus; status = [string]$b.VolumeStatus } } catch { $r.bitlocker_error = $_.Exception.Message } }
try { $r.smb1 = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol } catch { $r.smb1_error = $_.Exception.Message }
try { $p = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name SMB1 -ErrorAction SilentlyContinue; if ($null -ne $p) { $r.smb1_reg = [int]$p.SMB1 } } catch {}
try { $q = & sc.exe qc mrxsmb10; if ($LASTEXITCODE -eq 0) { $r.smb1_client = -not [bool](@($q) -match 'DISABLED') } else { $r.smb1_client = $false } } catch {}
try { $r.rdp_deny = [int](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections).fDenyTSConnections } catch { $r.rdp_error = $_.Exception.Message }
try { $r.rdp_nla = [int](Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication).UserAuthentication } catch {}
$r.reg = [ordered]@{}
foreach ($k in @(%KEYS%)) { $path, $name = $k -split '\|', 2; try { $v = (Get-ItemProperty -LiteralPath ('Registry::HKEY_LOCAL_MACHINE\' + $path) -Name $name).$name; $r.reg[$k] = [string]$v } catch [System.Management.Automation.ItemNotFoundException] { $r.reg[$k] = '-' } catch [System.Management.Automation.PSArgumentException] { $r.reg[$k] = '-' } catch { $r.reg[$k] = '?' } }
try { $g = Get-LocalUser | Where-Object { [string]$_.SID -like 'S-1-5-*-501' }; if ($g) { $r.guest = [bool]$g.Enabled } } catch {}
try { $names = @{}; Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }; $r.ports = @(Get-NetTCPConnection -State Listen | ForEach-Object { [ordered]@{ address = [string]$_.LocalAddress; port = [int]$_.LocalPort; pid = [int]$_.OwningProcess; program = [string]$names[[int]$_.OwningProcess] } }) } catch {}
$r | ConvertTo-Json -Depth 4 -Compress`, "%KEYS%", windowsKeyList(), 1)

type winFacts struct {
	Firewall []struct {
		Name    string `json:"name"`
		Enabled string `json:"enabled"`
	} `json:"firewall"`
	FirewallError string `json:"firewall_error"`
	Defender      *struct {
		RealTime  *bool `json:"realtime"`
		Antivirus *bool `json:"antivirus"`
	} `json:"defender"`
	DefenderError string `json:"defender_error"`
	BitLocker     *struct {
		Source     string `json:"source"`
		Protection string `json:"protection"`
		Status     string `json:"status"`
		Code       *int   `json:"code"`
	} `json:"bitlocker"`
	BitLockerError string `json:"bitlocker_error"`
	SMB1           *bool  `json:"smb1"`
	SMB1Error      string `json:"smb1_error"`
	SMB1Reg        *int   `json:"smb1_reg"`
	SMB1Client     *bool  `json:"smb1_client"`
	RDPDeny        *int   `json:"rdp_deny"`
	RDPNLA         *int   `json:"rdp_nla"`
	RDPError       string `json:"rdp_error"`

	Reg     map[string]string `json:"reg"` // "-" is not set, "?" could not be read
	Guest   *bool             `json:"guest"`
	Lockout *int              `json:"-"` // read by lockoutReader
	Ports   []struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
		PID     int    `json:"pid"`
		Program string `json:"program"`
	} `json:"ports"`
}

// lockoutReader asks Windows after how many wrong passwords an account is
// locked. The directory interface of PowerShell no longer has it on newer
// versions, and "net accounts" answers in the language of the system.
type lockoutReader interface {
	LockoutThreshold() (int, error)
}

func readWindows(ctx context.Context, sys System) (winFacts, error) {
	out, err := sys.Run(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", windowsScript)
	var f winFacts
	if err == nil {
		err = json.Unmarshal([]byte(strings.TrimSpace(trimBOM(out))), &f)
	}
	if err != nil {
		return winFacts{}, fmt.Errorf("Windows PowerShell could not read the settings: %s", firstLine(err.Error()))
	}
	if l, ok := sys.(lockoutReader); ok {
		if n, err := l.LockoutThreshold(); err == nil {
			f.Lockout = &n
		}
	}
	return f, nil
}

func windowsChecks(ctx context.Context, sys System) []Check {
	f, err := readWindows(ctx, sys)
	cs := []Check{winFirewall(f), winDefender(f), winBitLocker(f), winSMB1(f), winRDP(f)}
	cs[0].Area, cs[1].Area, cs[2].Area, cs[3].Area, cs[4].Area = "Network", "Protection", "Encryption", "Network", "Access"
	cs[4].AutoFix = cs[4].Status == StatusFail
	cs[0].AutoFix = cs[0].Status == StatusFail
	if cs[3].Status == StatusFail && f.SMB1 != nil && *f.SMB1 {
		cs[3].AutoFix, cs[3].ByName = true, "Very old devices, such as some scanners, may no longer reach shared folders here."
	}
	cs = append(cs, winMoreChecks(f)...)
	if err != nil {
		for i := range cs {
			cs[i].Detail = err.Error()
		}
		return cs
	}
	bench, col := benchWin11, 0
	if t := f.Reg[winProductType]; t == "ServerNT" || t == "LanmanNT" {
		bench, col = benchWinSrv, 1
	}
	refer(cs, bench, col)
	return cs
}

func trimBOM(s string) string { return strings.TrimPrefix(s, "\ufeff") }

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func winFirewall(f winFacts) Check {
	c := Check{
		ID: "windows.firewall", Title: "Windows Firewall is on for every network type", Severity: core.SevHigh,
		Expected: "Domain, Private and Public: on",
		Fix:      "Open Windows Security > Firewall & network protection and turn the firewall on for each network, or run as administrator: Set-NetFirewallProfile -All -Enabled True",
	}
	if len(f.Firewall) == 0 {
		c.Status = StatusUnknown
		c.Detail = "Could not read the firewall profiles. " + firstLine(f.FirewallError)
		return c
	}
	var parts, off []string
	for _, p := range f.Firewall {
		on := strings.EqualFold(p.Enabled, "true") || p.Enabled == "1"
		parts = append(parts, p.Name+": "+yesNo(on))
		if !on {
			off = append(off, p.Name)
		}
	}
	c.Current = strings.Join(parts, ", ")
	if len(off) > 0 {
		c.Status = StatusFail
		c.Detail = "The firewall is off for: " + strings.Join(off, ", ") + "."
		return c
	}
	c.Status = StatusPass
	return c
}

func winDefender(f winFacts) Check {
	c := Check{
		ID: "windows.defender_realtime", Title: "Microsoft Defender real-time protection is on", Severity: core.SevHigh,
		Expected: "Real-time protection: on",
		Fix:      "Open Windows Security > Virus & threat protection > Manage settings and turn on Real-time protection.",
	}
	if f.Defender == nil || f.Defender.RealTime == nil {
		c.Status = StatusUnknown
		c.Detail = "Could not read Microsoft Defender status. If another antivirus product is installed, check it is running. " + firstLine(f.DefenderError)
		return c
	}
	c.Current = "Real-time protection: " + yesNo(*f.Defender.RealTime)
	if f.Defender.Antivirus != nil && !*f.Defender.Antivirus {
		c.Current += ", antivirus: off"
	}
	if *f.Defender.RealTime {
		c.Status = StatusPass
	} else {
		c.Status = StatusFail
		c.Detail = "Real-time protection is off, so malware is not blocked when it lands. If another antivirus product protects this machine, you can ignore this."
	}
	return c
}

func winBitLocker(f winFacts) Check {
	c := Check{
		ID: "windows.bitlocker", Title: "The system drive is encrypted with BitLocker", Severity: core.SevMedium,
		Expected: "Protection: on",
		Fix:      "Open Control Panel > BitLocker Drive Encryption and turn it on for the system drive (Windows Pro or Enterprise), or turn on Device encryption in Settings > Privacy & security.",
	}
	b := f.BitLocker
	if b == nil {
		c.Status = StatusUnknown
		c.Detail = "Could not read BitLocker status. Run as administrator for a complete check."
		return c
	}
	if b.Source == "volume" {
		c.Current = "Protection: " + b.Protection + ", volume: " + b.Status
		switch {
		case strings.EqualFold(b.Protection, "On"):
			c.Status = StatusPass
		case strings.EqualFold(b.Status, "EncryptionInProgress"):
			c.Status = StatusPass
			c.Detail = "Encryption is in progress."
		case strings.EqualFold(b.Protection, "Off"):
			c.Status = StatusFail
			if strings.EqualFold(b.Status, "FullyEncrypted") {
				c.Detail = "The drive is encrypted but protection is suspended."
			} else {
				c.Detail = "The system drive is not encrypted; anyone with the disk can read it."
			}
		default:
			c.Status = StatusUnknown
		}
		return c
	}
	if b.Code == nil {
		c.Status = StatusUnknown
		return c
	}
	switch *b.Code {
	case 1, 6:
		c.Status, c.Current = StatusPass, "Protection: on"
	case 3:
		c.Status, c.Current, c.Detail = StatusPass, "Encrypting", "Encryption is in progress."
	case 5:
		c.Status, c.Current, c.Detail = StatusFail, "Suspended", "The drive is encrypted but protection is suspended."
	case 2, 4:
		c.Status, c.Current, c.Detail = StatusFail, "Protection: off", "The system drive is not encrypted; anyone with the disk can read it."
	default:
		c.Status, c.Current = StatusUnknown, fmt.Sprintf("Unrecognised state %d", *b.Code)
	}
	return c
}

func winSMB1(f winFacts) Check {
	c := Check{
		ID: "windows.smb1", Title: "The old SMBv1 file-sharing protocol is off", Severity: core.SevHigh,
		Expected: "SMBv1 server and client: off",
		Fix:      "Run as administrator: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol (a restart is needed).",
	}
	var on []string
	decided := false
	switch {
	case f.SMB1 != nil:
		decided = true
		if *f.SMB1 {
			on = append(on, "server")
		}
	case f.SMB1Reg != nil:
		decided = true
		if *f.SMB1Reg != 0 {
			on = append(on, "server")
		}
	}
	if f.SMB1Client != nil {
		decided = true
		if *f.SMB1Client {
			on = append(on, "client")
		}
	}
	if !decided {
		c.Status = StatusUnknown
		c.Detail = "Could not read SMB settings. Run as administrator for a complete check."
		return c
	}
	if len(on) > 0 {
		c.Status = StatusFail
		c.Current = "SMBv1 on: " + strings.Join(on, ", ")
		c.Detail = "SMBv1 has no modern protections and was used by WannaCry and NotPetya."
		return c
	}
	c.Status, c.Current = StatusPass, "SMBv1: off"
	return c
}

func winRDP(f winFacts) Check {
	c := Check{
		ID: "windows.rdp_nla", Title: "Remote Desktop requires sign-in before a session starts", Severity: core.SevHigh,
		Expected: "Remote Desktop off, or on with Network Level Authentication",
		Fix:      "Open Settings > System > Remote Desktop > Advanced settings and tick \"Require devices to use Network Level Authentication to connect\".",
	}
	if f.RDPDeny == nil {
		c.Status = StatusUnknown
		c.Detail = "Could not read Remote Desktop settings. " + firstLine(f.RDPError)
		return c
	}
	if *f.RDPDeny == 1 {
		c.Status, c.Current = StatusPass, "Remote Desktop: off"
		return c
	}
	if f.RDPNLA == nil {
		c.Status, c.Current = StatusUnknown, "Remote Desktop: on"
		c.Detail = "Could not read the Network Level Authentication setting."
		return c
	}
	if *f.RDPNLA == 1 {
		c.Status, c.Current = StatusPass, "Remote Desktop: on, Network Level Authentication: on"
		return c
	}
	c.Status, c.Current = StatusFail, "Remote Desktop: on, Network Level Authentication: off"
	c.Detail = "Anyone who can reach this machine sees the sign-in screen before proving who they are, which exposes it to attacks such as BlueKeep."
	return c
}
