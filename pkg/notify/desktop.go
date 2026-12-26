// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package notify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Desktop shows alerts as a notification on this computer: a toast on
// Windows, a banner on macOS and the notification service of the desktop on
// Linux (through notify-send). A computer without a desktop session has none.
type Desktop struct {
	// Run starts a program with extra environment values (tests replace it).
	Run func(ctx context.Context, env []string, name string, args ...string) error
	// OS is the operating system (default: this one).
	OS  string
	Now func() time.Time
}

// Name implements Notifier.
func (d *Desktop) Name() string { return KindDesktop }

func (d *Desktop) goos() string {
	if d.OS != "" {
		return d.OS
	}
	return runtime.GOOS
}

// Check reports whether this computer can show notifications.
func (d *Desktop) Check() error {
	switch d.goos() {
	case "windows", "darwin":
		return nil
	case "linux", "freebsd":
		if d.Run != nil {
			return nil
		}
		if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return errors.New("this computer has no desktop session, so it cannot show notifications")
		}
		if _, err := exec.LookPath("notify-send"); err != nil {
			return errors.New("desktop notifications need the notify-send program (package libnotify-bin or libnotify)")
		}
		return nil
	}
	return fmt.Errorf("Kestiro cannot show desktop notifications on %s", d.goos())
}

// The text reaches these programs through environment values, never as part
// of a script, so nothing an agent writes can run.
const windowsToast = `$ErrorActionPreference='Stop'
[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom,ContentType=WindowsRuntime]
$x=New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$n=$x.GetElementsByTagName('text')
[void]$n.Item(0).AppendChild($x.CreateTextNode($env:KESTIRO_ALERT_TITLE))
[void]$n.Item(1).AppendChild($x.CreateTextNode($env:KESTIRO_ALERT_TEXT))
$t=New-Object Windows.UI.Notifications.ToastNotification $x
$id='{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show($t)`

const macBanner = `display notification (system attribute "KESTIRO_ALERT_TEXT") with title (system attribute "KESTIRO_ALERT_TITLE")`

// Send implements Notifier.
func (d *Desktop) Send(ctx context.Context, e Event) (int, error) {
	if err := d.Check(); err != nil {
		return 0, err
	}
	e = e.Prepared(clock(d.Now))
	title, text := DesktopText(e)
	run := d.Run
	if run == nil {
		run = runQuiet
	}
	ctx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	env := []string{"KESTIRO_ALERT_TITLE=" + title, "KESTIRO_ALERT_TEXT=" + text}
	var err error
	switch d.goos() {
	case "windows":
		err = run(ctx, env, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", windowsToast)
	case "darwin":
		err = run(ctx, env, "/usr/bin/osascript", "-e", macBanner)
	default:
		urgency := "normal"
		if e.Urgent {
			urgency = "critical"
		}
		// The notification service may read markup in the text, so an agent
		// must not be able to put a link there.
		err = run(ctx, nil, "notify-send", "--app-name=Kestiro", "--urgency="+urgency, "--", title, slackEscape(text))
	}
	if err != nil {
		return 1, fmt.Errorf("show the desktop notification: %w", err)
	}
	return 1, nil
}

// DesktopText is the title and the short text of a notification.
func DesktopText(e Event) (title, text string) {
	title = e.Title
	if lbl := FindingLabel(e.FindingSeq); lbl != "" {
		title = lbl + ": " + title
	}
	var parts []string
	if e.Summary != "" {
		parts = append(parts, truncate(oneLine(e.Summary), 180))
	}
	if e.Approval != nil && !e.Approval.ExpiresAt.IsZero() && e.Type != EventApprovalExpired {
		parts = append(parts, "Denied at "+e.Approval.ExpiresAt.Local().Format("15:04")+" if nobody answers.")
	}
	clean := func(s string) string { return strings.ReplaceAll(s, "\x00", "") }
	return clean(truncate("Kestiro: "+title, 120)), clean(strings.Join(parts, " "))
}

func runQuiet(ctx context.Context, env []string, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]); line != "" {
			return fmt.Errorf("%w: %s", err, truncate(line, 200))
		}
		return err
	}
	return nil
}
