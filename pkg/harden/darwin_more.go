// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idMacStealth      = "macos.stealth_mode"
	idMacSIP          = "macos.system_protection"
	idMacUpdates      = "macos.automatic_updates"
	idMacGuest        = "macos.guest_account"
	idMacAutoLogin    = "macos.automatic_login"
	idMacScreenLock   = "macos.screen_lock"
	idMacRemoteLogin  = "macos.remote_login"
	idMacSharing      = "macos.sharing"
	idMacRemoteEvents = "macos.remote_events"
	idMacPorts        = "macos.exposed_services"

	macUpdateDomain = "/Library/Preferences/com.apple.SoftwareUpdate"
	macLoginDomain  = "/Library/Preferences/com.apple.loginwindow"
)

var macAreas = map[string]string{
	"macos.filevault": "Encryption", "macos.firewall": "Network", "macos.gatekeeper": "Protection", idMacStealth: "Network", idMacSIP: "Protection",
	idMacUpdates: "Updates", idMacGuest: "Access", idMacAutoLogin: "Access", idMacScreenLock: "Access", idMacRemoteLogin: "Access",
	idMacSharing: "Network", idMacRemoteEvents: "Access", idMacPorts: "Network",
}

// macUpdateKeys are the settings behind "Install updates automatically", with
// what macOS does when they are not set.
var macUpdateKeys = []struct{ key, what, def string }{
	{"AutomaticCheckEnabled", "look for updates", "1"},
	{"AutomaticDownload", "download updates", "1"},
	{"CriticalUpdateInstall", "install security fixes", "1"},
	{"ConfigDataInstall", "install protection data", "1"},
}

func darwinMoreChecks(ctx context.Context, sys System) []Check {
	services := macServices(ctx, sys)
	return []Check{macStealth(ctx, sys), macSIP(ctx, sys), macUpdates(ctx, sys), macGuest(ctx, sys), macAutoLogin(ctx, sys), macScreenLock(ctx, sys),
		macService(services, idMacRemoteLogin, "Remote Login (SSH) is off or not needed", core.SevLow, "com.openssh.sshd", "Remote Login",
			"Everyone with an account and a password can log in from the network.", "Open System Settings > General > Sharing and turn off Remote Login. If you need it, allow only chosen users."),
		macService(services, idMacSharing, "File and screen sharing are off or not needed", core.SevLow, "com.apple.smbd com.apple.screensharing", "File Sharing or Screen Sharing",
			"Other machines on the network can try to log in to your files or your screen.", "Open System Settings > General > Sharing and turn off File Sharing and Screen Sharing."),
		macService(services, idMacRemoteEvents, "Other machines cannot control programs here", core.SevMedium, "com.apple.AEServer", "Remote Apple Events",
			"Programs on other machines can send commands to the programs on this one.", "Open System Settings > General > Sharing and turn off Remote Apple Events."),
		macPorts(ctx, sys)}
}

// macDefault reads a preference: its value, or def when it is not set.
func macDefault(ctx context.Context, sys System, domain, key, def string) string {
	out, err := sys.Run(ctx, "defaults", "read", domain, key)
	if err != nil {
		return def
	}
	return strings.TrimSpace(out)
}

func macOn(v string) bool {
	switch strings.ToLower(v) {
	case "1", "true", "yes":
		return true
	}
	return false
}

func macStealth(ctx context.Context, sys System) Check {
	c := Check{ID: idMacStealth, Title: "This Mac does not answer to scans", Severity: core.SevLow, Expected: "Stealth mode on",
		Fix: "Open System Settings > Network > Firewall > Options and turn on stealth mode."}
	out, err := sys.Run(ctx, socketFilterFW, "--getstealthmode")
	low := strings.ToLower(out)
	switch {
	case err != nil && out == "":
		c.Status, c.Detail = StatusUnknown, "Could not read the firewall settings."
	case strings.Contains(low, "disabled") || strings.Contains(low, "is off"):
		c.Status, c.Current, c.AutoFix, c.Detail = StatusFail, "Off", true, "The Mac answers to pings and to connections on closed ports, so it is easy to find on a public network."
	case strings.Contains(low, "enabled") || strings.Contains(low, "is on"):
		c.Status, c.Current = StatusPass, "On"
	default:
		c.Status = StatusUnknown
	}
	return c
}

func macSIP(ctx context.Context, sys System) Check {
	c := Check{ID: idMacSIP, Title: "macOS protects its own files", Severity: core.SevHigh, Expected: "System Integrity Protection enabled",
		Fix: "Restart into macOS Recovery, open Terminal from the Utilities menu and run: csrutil enable"}
	out, err := sys.Run(ctx, "csrutil", "status")
	low := strings.ToLower(out)
	switch {
	case err != nil && out == "":
		c.Status, c.Detail = StatusUnknown, "Could not read the state of System Integrity Protection."
	case strings.Contains(low, "disabled") || strings.Contains(low, "unknown"):
		c.Status, c.Current, c.Detail = StatusFail, firstLine(strings.TrimSpace(out)), "Malware with administrator rights can change macOS itself and stay hidden."
	case strings.Contains(low, "enabled"):
		c.Status, c.Current = StatusPass, "Enabled"
	default:
		c.Status = StatusUnknown
	}
	return c
}

func macUpdates(ctx context.Context, sys System) Check {
	c := Check{ID: idMacUpdates, Title: "macOS installs security updates by itself", Severity: core.SevHigh, Expected: "Automatic updates on",
		Fix: "Open System Settings > General > Software Update, click the i next to Automatic Updates and turn everything on."}
	if _, err := sys.LookPath("defaults"); err != nil {
		c.Status, c.Detail = StatusUnknown, "Could not read the update settings."
		return c
	}
	for _, k := range macUpdateKeys {
		if !macOn(macDefault(ctx, sys, macUpdateDomain, k.key, k.def)) {
			c.Items = append(c.Items, "does not "+k.what)
		}
	}
	result(&c, "On", "Fixes for known flaws are not installed until someone does it by hand.")
	return c
}

func macGuest(ctx context.Context, sys System) Check {
	c := Check{ID: idMacGuest, Title: "The guest account is off", Severity: core.SevMedium, Expected: "Off",
		Fix: "Open System Settings > Users & Groups > Guest User and turn it off."}
	if _, err := sys.LookPath("defaults"); err != nil {
		c.Status, c.Detail = StatusUnknown, "Could not read the login settings."
		return c
	}
	if macOn(macDefault(ctx, sys, macLoginDomain, "GuestEnabled", "0")) {
		c.Items = []string{"On"}
	}
	result(&c, "Off", "Anyone who finds the Mac can use it without a password.")
	return c
}

func macAutoLogin(ctx context.Context, sys System) Check {
	c := Check{ID: idMacAutoLogin, Title: "The Mac asks for a password when it starts", Severity: core.SevHigh, Expected: "Automatic login off",
		Fix: "Open System Settings > Users & Groups and set \"Automatically log in as\" to Off."}
	if _, err := sys.LookPath("defaults"); err != nil {
		c.Status, c.Detail = StatusUnknown, "Could not read the login settings."
		return c
	}
	if u := macDefault(ctx, sys, macLoginDomain, "autoLoginUser", ""); u != "" {
		c.Items = []string{"Logs in as " + u}
	}
	result(&c, "Off", "Whoever turns the Mac on is logged in.")
	c.AutoFix = false // the stored password must go too, which only System Settings does
	return c
}

func macScreenLock(ctx context.Context, sys System) Check {
	c := Check{ID: idMacScreenLock, Title: "The screen locks with a password", Severity: core.SevMedium, Expected: "A password is asked within 5 seconds",
		Fix: "Open System Settings > Lock Screen and set \"Require password after screen saver begins or display is turned off\" to Immediately."}
	// The answer is printed as an error message by design.
	out, err := sys.Run(ctx, "sysadminctl", "-screenLock", "status")
	low := strings.ToLower(out)
	if err != nil {
		low += strings.ToLower(err.Error())
	}
	switch {
	case strings.Contains(low, "is off"):
		c.Status, c.Current, c.Detail = StatusFail, "Off", "Anyone who passes by can use the Mac while you are away."
	case strings.Contains(low, "immediate") || strings.Contains(low, "delay is"):
		c.Status, c.Current = StatusPass, "On"
	default:
		c.Status, c.Detail = StatusUnknown, "Could not read the lock screen setting."
	}
	return c
}

// macServices maps the name of a system service to "on" or "off".
func macServices(ctx context.Context, sys System) map[string]bool {
	out, err := sys.Run(ctx, "launchctl", "print-disabled", "system")
	if err != nil {
		return nil
	}
	m := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, "=>")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		m[strings.Trim(strings.TrimSpace(k), `"`)] = v == "enabled" || v == "false"
	}
	return m
}

func macService(on map[string]bool, id, title string, sev core.Severity, names, label, why, fix string) Check {
	c := Check{ID: id, Title: title, Severity: sev, Expected: label + " off", Fix: fix, ByName: "Someone may use it to reach this Mac."}
	if on == nil {
		c.Status, c.Detail = StatusUnknown, "Could not read which services are on."
		return c
	}
	for _, n := range strings.Fields(names) {
		if on[n] {
			c.Items = append(c.Items, n+" is on")
		}
	}
	result(&c, "Off", why)
	return c
}

func macPorts(ctx context.Context, sys System) Check {
	c := Check{ID: idMacPorts, Title: "Databases and control services are not open to other machines", Severity: core.SevHigh, Expected: "They listen on 127.0.0.1 only",
		Fix: "Let the program listen on 127.0.0.1 in its own settings, for example bind-address in MySQL."}
	out, err := sys.Run(ctx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
	if err != nil && out == "" {
		c.Status, c.Detail = StatusUnknown, "The list of open ports could not be read."
		return c
	}
	worst := core.SevInfo
	for _, l := range strings.Split(out, "\n") {
		w := strings.Fields(l)
		if len(w) < 9 || w[0] == "COMMAND" {
			continue
		}
		host, port, err := net.SplitHostPort(w[8])
		if err != nil || localOnly([]string{host}) {
			continue
		}
		if port == "7000" { // AirPlay
			continue
		}
		if s, ok := knownPorts[port+"/tcp"]; ok {
			c.Items = appendOnce(c.Items, fmt.Sprintf("%s on %s/tcp (%s)", s.name, port, w[0]))
			if s.sev.Rank() > worst.Rank() {
				worst = s.sev
			}
		}
	}
	if result(&c, "None found", "Other machines on the network can try to log in to them, and some need no login."); len(c.Items) > 0 {
		c.Severity = worst
	}
	c.AutoFix = false
	return c
}
