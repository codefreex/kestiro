// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// Change states.
const (
	ChangePlanned  = "planned"
	ChangeStarted  = "started" // stopped half-way, for example by a power cut; undo puts it back
	ChangeApplied  = "applied"
	ChangeReverted = "reverted" // failed validation or health check; rolled back
	ChangeSkipped  = "skipped"
	ChangeUndone   = "undone"
)

// FileChange is one file a change edits.
type FileChange struct {
	Path      string `json:"path"`
	Existed   bool   `json:"existed"`
	Mode      uint32 `json:"mode"`
	Backup    string `json:"backup,omitempty"` // file name inside the batch folder
	BeforeSHA string `json:"before_sha256"`
	AfterSHA  string `json:"after_sha256"`
	before    []byte
	after     []byte
	// edit makes the change again on another text. It is used when an earlier
	// change of the same file was rolled back.
	edit func([]byte) []byte
}

// Change is one reversible fix.
type Change struct {
	ID       string       `json:"id"`
	CheckID  string       `json:"check_id"`
	Title    string       `json:"title"`
	Files    []FileChange `json:"files"`
	Settings []Setting    `json:"settings,omitempty"`
	// ToolFiles are files that a program rewrites when a setting changes. It
	// may write them in another way when the setting goes back, so they are
	// kept and put back as they were, unless someone changed them since.
	ToolFiles []FileChange `json:"tool_files,omitempty"`
	Diff      string       `json:"diff"`
	Commands  []string     `json:"commands"` // what runs after the edit, for display
	Status    string       `json:"status"`
	Detail    string       `json:"detail,omitempty"`
	// Warning says what may stop working because of the change.
	Warning string `json:"warning,omitempty"`
	// Running are the services that the change affects and that ran before it.
	Running []string `json:"running,omitempty"`
	// NeedsConfirm marks a change that could cut off a remote session. It is
	// undone by itself unless someone logs in again and confirms it.
	NeedsConfirm bool `json:"needs_confirm,omitempty"`
}

// made says whether the change is on this machine, at least in part.
func (c Change) made() bool { return c.Status == ChangeApplied || c.Status == ChangeStarted }

// Skip explains why a failing check gets no automatic change.
type Skip struct {
	CheckID string `json:"check_id"`
	Title   string `json:"title"`
	Reason  string `json:"reason"`
}

// Plan is the exact list of changes `apply` would make.
type Plan struct {
	Changes []Change `json:"changes"`
	Skipped []Skip   `json:"skipped,omitempty"`
}

// Batch is one `apply` run, kept on disk for undo.
type Batch struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Hostname  string    `json:"hostname"`
	Changes   []Change  `json:"changes"`
	UndoneAt  time.Time `json:"undone_at,omitzero"`
	// ConfirmBy is when unconfirmed changes are undone, and Session the
	// connection they were made from.
	ConfirmBy   time.Time `json:"confirm_by,omitzero"`
	ConfirmedAt time.Time `json:"confirmed_at,omitzero"`
	Session     string    `json:"session,omitempty"`
	// UpAt is how many seconds the machine was up when the last change was
	// made. A connection that was opened later shows that logging in works.
	UpAt float64 `json:"up_at,omitempty"`
}

// WaitsForConfirm says whether the batch is undone soon unless confirmed.
func (b Batch) WaitsForConfirm() bool {
	return !b.ConfirmBy.IsZero() && b.ConfirmedAt.IsZero() && b.UndoneAt.IsZero()
}

// Engine plans, applies and undoes changes on a System.
type Engine struct {
	Sys System
	// Dir holds undo records (default ~/.kestiro/harden).
	Dir string
	Now func() time.Time
	// ConfirmWithin is how long a remote person has to confirm a change that
	// could lock them out (default 5 minutes).
	ConfirmWithin time.Duration
	// ScheduleUndo starts something that outlives this program and calls
	// UndoUnconfirmed after a while. Without it, a remote person gets no
	// change that could lock them out.
	ScheduleUndo func(ctx context.Context, batchID string, after time.Duration) error
	// CancelUndo takes away what ScheduleUndo left, when it is not needed any
	// more.
	CancelUndo func(ctx context.Context, batchID string)
	// Health is the person's own check. It must succeed before the first
	// change and after every one.
	Health func(ctx context.Context) error
}

// NewEngine returns an engine for the real machine.
func NewEngine() (*Engine, error) {
	home, err := store.Home()
	if err != nil {
		return nil, err
	}
	return &Engine{Sys: OSSystem{}, Dir: filepath.Join(home, "harden"), Now: time.Now}, nil
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// ErrApplyUnsupported is returned when automatic changes are not offered.
var ErrApplyUnsupported = errors.New("automatic changes are available on Linux, Windows and macOS only")

func (e *Engine) supported() bool {
	return oneOf(e.Sys.OS(), "linux", "windows", "darwin")
}

func (e *Engine) needsRights(what string) error {
	if e.Sys.OS() == "windows" {
		return core.Refused("%s needs administrator rights. Open the terminal with \"Run as administrator\" and run the command again.", what)
	}
	return core.Refused("%s needs root. Run again with sudo.", what)
}

// PlanFixes builds the changes for failing checks. only limits the check ids.
func (e *Engine) PlanFixes(ctx context.Context, rep Report, only []string) (Plan, error) {
	var p Plan
	if !e.supported() {
		return p, ErrApplyUnsupported
	}
	want := map[string]bool{}
	for _, id := range only {
		want[strings.TrimSpace(id)] = true
	}
	// Whether each SSH login route will be closed once the plan is applied,
	// so the two SSH changes together cannot lock everyone out.
	willFix := func(id string) bool {
		c, ok := rep.Find(id)
		return ok && c.Status == StatusFail && c.AutoFix && (len(want) == 0 || want[id])
	}
	isOff := func(id string) bool {
		c, ok := rep.Find(id)
		return ok && c.Status == StatusPass
	}
	passwordsOffAfter := isOff(IDSSHPasswordLogin) || willFix(IDSSHPasswordLogin)
	rootOffAfter := isOff(IDSSHRootLogin)
	// How the SSH server finds keys, so the lockout prechecks look where
	// sshd looks (AuthorizedKeysFile) and know whether keys work at all.
	var keys keyAccess
	if willFix(IDSSHRootLogin) || willFix(IDSSHPasswordLogin) {
		keys = readKeyAccess(ctx, e.Sys)
	}
	virtual := map[string][]byte{} // file contents after earlier planned changes
	kernel := map[string]string{}  // kernel values after earlier planned changes
	read := func(path string) ([]byte, bool, fs.FileMode, error) {
		mode := fs.FileMode(0o644)
		if fi, err := e.Sys.Stat(path); err == nil {
			mode = fi.Mode().Perm()
		}
		if b, ok := virtual[path]; ok {
			return b, true, mode, nil
		}
		b, err := e.Sys.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, mode, nil
		}
		return b, err == nil, mode, err
	}
	for _, c := range inOrder(rep.Checks) {
		if len(want) > 0 && !want[c.ID] {
			continue
		}
		if c.Status != StatusFail {
			continue
		}
		if !c.AutoFix {
			p.Skipped = append(p.Skipped, Skip{c.ID, c.Title, byHand(c)})
			continue
		}
		if c.ByName != "" && !want[c.ID] {
			p.Skipped = append(p.Skipped, Skip{c.ID, c.Title, c.ByName + " Kestiro makes this change only when you name it: --only " + c.ID})
			continue
		}
		var (
			ch     Change
			reason string
			err    error
		)
		switch {
		case c.ID == IDSSHRootLogin:
			reason = e.rootLoginPrecheck(ctx, passwordsOffAfter, keys)
			if reason == "" {
				ch, err = e.planSSH(c, "PermitRootLogin", "no", read)
				rootOffAfter = err == nil
			}
		case c.ID == IDSSHPasswordLogin:
			reason = e.passwordPrecheck(ctx, rootOffAfter, keys)
			if reason == "" {
				ch, err = e.planSSH(c, "PasswordAuthentication", "no", read)
			}
		case c.ID == IDAutoUpdates && distroFamily(e.Sys) == "debian":
			ch, err = e.planAptAuto(c, read)
		default:
			ch, reason = e.planMore(ctx, c, read, kernel)
		}
		if err != nil {
			return p, err
		}
		if reason != "" {
			p.Skipped = append(p.Skipped, Skip{c.ID, c.Title, reason})
			continue
		}
		for _, f := range ch.Files {
			virtual[f.Path] = f.after
		}
		ch.Warning = c.ByName
		p.Changes = append(p.Changes, ch)
	}
	for _, id := range only {
		if _, ok := rep.Find(strings.TrimSpace(id)); !ok {
			return p, core.Usage("unknown check %q; run kestiro harden check to see the ids", id)
		}
	}
	return p, nil
}

// inOrder puts the changes that others depend on first. Tools that change
// accounts copy the permissions of the account files, and turning on a
// firewall also sets some kernel values.
func inOrder(checks []Check) []Check {
	rank := func(c Check) int {
		switch c.ID {
		case idAccountFiles, idSudoFiles: // sudo does not read files that others can change
			return -1
		case IDFirewall:
			return 1
		}
		return 0
	}
	out := slices.Clone(checks)
	slices.SortStableFunc(out, func(a, b Check) int { return rank(a) - rank(b) })
	return out
}

type readFunc func(path string) ([]byte, bool, fs.FileMode, error)

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func newFileChange(path string, before []byte, existed bool, mode fs.FileMode, after []byte) FileChange {
	return FileChange{Path: path, Existed: existed, Mode: uint32(mode), BeforeSHA: sha(before), AfterSHA: sha(after), before: before, after: after}
}

const (
	sshMarkBegin = "# >>> Added by Kestiro hardening (undo: kestiro harden undo) >>>"
	sshMarkEnd   = "# <<< Kestiro hardening <<<"
)

// setSSHDirective sets key=value in a Kestiro block at the very top of
// sshd_config. sshd uses the first value it reads, so a block at the top
// wins over later lines and included files.
func setSSHDirective(content []byte, key, value string) []byte {
	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	begin, end := -1, -1
	for i, l := range lines {
		if strings.TrimSpace(l) == sshMarkBegin && begin < 0 {
			begin = i
		}
		if strings.TrimSpace(l) == sshMarkEnd && begin >= 0 && end < 0 {
			end = i
		}
	}
	directive := key + " " + value
	if begin >= 0 && end > begin {
		for i := begin + 1; i < end; i++ {
			k, _ := splitDirective(strings.TrimSpace(lines[i]))
			if strings.EqualFold(k, key) {
				lines[i] = directive
				return []byte(strings.Join(lines, "\n"))
			}
		}
		out := append([]string{}, lines[:end]...)
		out = append(out, directive)
		out = append(out, lines[end:]...)
		return []byte(strings.Join(out, "\n"))
	}
	block := sshMarkBegin + "\n" + directive + "\n" + sshMarkEnd + "\n"
	return append([]byte(block), content...)
}

func (e *Engine) planSSH(c Check, key, value string, read readFunc) (Change, error) {
	before, existed, mode, err := read(sshdConfigPath)
	if err != nil {
		return Change{}, fmt.Errorf("read %s: %w", sshdConfigPath, err)
	}
	if !existed {
		return Change{}, fmt.Errorf("%s does not exist", sshdConfigPath)
	}
	edit := func(b []byte) []byte { return setSSHDirective(b, key, value) }
	if key == "PasswordAuthentication" && firstField(readSSHD(context.Background(), e.Sys).Values["kbdinteractiveauthentication"]) == "yes" {
		// The same passwords are also asked for as questions.
		edit = func(b []byte) []byte {
			return setSSHDirective(setSSHDirective(b, key, value), "KbdInteractiveAuthentication", value)
		}
	}
	after := edit(before)
	f := newFileChange(sshdConfigPath, before, existed, mode, after)
	f.edit = edit
	return Change{
		ID:       strings.TrimPrefix(c.ID, "linux."),
		CheckID:  c.ID,
		Title:    "Set " + key + " " + value + " for SSH",
		Files:    []FileChange{f},
		Diff:     lineDiff(sshdConfigPath, before, after),
		Commands: []string{"sshd -t (check the new configuration)", "reload the SSH service", "confirm SSH is still running and uses " + key + " " + value},
		Status:   ChangePlanned,

		NeedsConfirm: true,
	}, nil
}

var (
	aptUnattendedLine = regexp.MustCompile(`(?m)^[ \t]*APT::Periodic::Unattended-Upgrade[ \t]+"[^"]*"[ \t]*;?[ \t]*$`)
	aptListsLine      = regexp.MustCompile(`(?m)^[ \t]*APT::Periodic::Update-Package-Lists[ \t]+"[^"]*"[ \t]*;?[ \t]*$`)
)

func setAptPeriodic(content []byte) []byte {
	out := content
	if aptListsLine.Match(out) {
		out = aptListsLine.ReplaceAll(out, []byte(`APT::Periodic::Update-Package-Lists "1";`))
	} else {
		out = appendLine(out, `APT::Periodic::Update-Package-Lists "1";`)
	}
	if aptUnattendedLine.Match(out) {
		out = aptUnattendedLine.ReplaceAll(out, []byte(`APT::Periodic::Unattended-Upgrade "1";`))
	} else {
		out = appendLine(out, `APT::Periodic::Unattended-Upgrade "1";`)
	}
	return out
}

func appendLine(b []byte, line string) []byte {
	out := append([]byte{}, b...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, line+"\n"...)
}

func (e *Engine) planAptAuto(c Check, read readFunc) (Change, error) {
	before, existed, mode, err := read(aptAutoPath)
	if err != nil {
		return Change{}, fmt.Errorf("read %s: %w", aptAutoPath, err)
	}
	after := setAptPeriodic(before)
	return Change{
		ID:       "automatic_updates",
		CheckID:  c.ID,
		Title:    "Turn on automatic security updates (unattended-upgrades)",
		Files:    []FileChange{newFileChange(aptAutoPath, before, existed, mode, after)},
		Diff:     lineDiff(aptAutoPath, before, after),
		Commands: []string{"confirm apt now reports Unattended-Upgrade \"1\""},
		Status:   ChangePlanned,
	}, nil
}

// keyAccess is how the SSH server finds users' public keys.
type keyAccess struct {
	// pubkeyOff is true when "PubkeyAuthentication no": keys do not work.
	pubkeyOff bool
	// files are the AuthorizedKeysFile patterns (none when empty).
	files []string
}

var defaultKeyFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// readKeyAccess reads PubkeyAuthentication and AuthorizedKeysFile from the
// effective SSH configuration.
func readKeyAccess(ctx context.Context, sys System) keyAccess {
	st := readSSHD(ctx, sys)
	ka := keyAccess{files: defaultKeyFiles}
	if firstField(st.Values["pubkeyauthentication"]) == "no" {
		ka.pubkeyOff = true
	}
	if v, ok := st.Values["authorizedkeysfile"]; ok {
		f := strings.Fields(v)
		switch {
		case len(f) == 1 && strings.EqualFold(f[0], "none"):
			ka.files = nil
		case len(f) > 0:
			ka.files = f
		}
	}
	return ka
}

// rootLoginPrecheck refuses to block root SSH logins when that would lock
// the user out. passwordsOff is true when password logins are, or will be,
// turned off, so the remaining sudo users need an SSH key.
func (e *Engine) rootLoginPrecheck(ctx context.Context, passwordsOff bool, keys keyAccess) string {
	if e.Sys.Getenv("SSH_CONNECTION") != "" && e.Sys.Getenv("SUDO_USER") == "" && e.loginUser() == "root" {
		return "You are logged in as root over SSH. Create a user who can use sudo and log in as that user first, or you would lock yourself out."
	}
	users := sudoUsers(e.Sys)
	if len(users) == 0 {
		return "No other user can use sudo on this machine. Add one first, or you would lose administrator access over SSH."
	}
	if passwordsOff && len(e.sudoUsersWithKey(users, keys)) == 0 {
		return "Password logins are off (or about to be), and no user who can use sudo has an SSH key. Add a key for one of them (" + strings.Join(users, ", ") + ") first, or nobody could log in over SSH as an administrator."
	}
	return ""
}

// passwordPrecheck refuses to turn off password logins unless the person
// running Kestiro has an SSH key installed. rootOff is true when root SSH
// logins are, or will be, blocked; root's own key then does not help.
func (e *Engine) passwordPrecheck(ctx context.Context, rootOff bool, keys keyAccess) string {
	if keys.pubkeyOff {
		return "Key logins are turned off on this SSH server (PubkeyAuthentication no), so turning off passwords would lock everyone out. Turn key logins on and test one first."
	}
	user := e.loginUser()
	if user == "" {
		return "Could not tell which user you are logged in as, so Kestiro cannot confirm you have an SSH key. Turning off passwords could lock you out."
	}
	if !e.userHasKey(user, keys) {
		return "No SSH key is installed for " + user + ". Add your public key to ~/.ssh/authorized_keys and test a key login first, or turning off passwords would lock you out."
	}
	if user == "root" && rootOff && len(e.sudoUsersWithKey(sudoUsers(e.Sys), keys)) == 0 {
		return "Root cannot log in over SSH, and no user who can use sudo has an SSH key. Add a key for one of them and test a key login first, or turning off passwords would lock everyone out."
	}
	return ""
}

// userHasKey reports whether a user has at least one SSH public key in a
// file the SSH server reads (AuthorizedKeysFile, ~/.ssh/authorized_keys by
// default), and key logins are on.
func (e *Engine) userHasKey(user string, keys keyAccess) bool {
	if keys.pubkeyOff {
		return false
	}
	home, uid := passwdEntry(e.Sys, user)
	if home == "" {
		return false
	}
	for _, pat := range keys.files {
		p := expandKeyPath(pat, user, filepath.ToSlash(home), uid)
		if p == "" {
			continue
		}
		if b, err := e.Sys.ReadFile(p); err == nil && hasSSHKey(b) {
			return true
		}
	}
	return false
}

// expandKeyPath expands an AuthorizedKeysFile pattern (%h home, %u user,
// %U uid, %% percent, ~/ home) into an absolute path. It returns "" for a
// pattern it cannot expand, which counts as "no key found".
func expandKeyPath(pat, user, home, uid string) string {
	var sb strings.Builder
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c != '%' {
			sb.WriteByte(c)
			continue
		}
		if i+1 == len(pat) {
			return ""
		}
		i++
		switch pat[i] {
		case '%':
			sb.WriteByte('%')
		case 'h':
			sb.WriteString(home)
		case 'u':
			sb.WriteString(user)
		case 'U':
			if uid == "" {
				return ""
			}
			sb.WriteString(uid)
		default:
			return ""
		}
	}
	p := sb.String()
	if p == "~" || strings.HasPrefix(p, "~/") {
		p = home + p[1:]
	}
	if !strings.HasPrefix(p, "/") {
		p = path.Join(home, p)
	}
	return path.Clean(p)
}

func (e *Engine) sudoUsersWithKey(users []string, keys keyAccess) []string {
	var out []string
	for _, u := range users {
		if e.userHasKey(u, keys) {
			out = append(out, u)
		}
	}
	return out
}

func (e *Engine) loginUser() string {
	if u := e.Sys.Getenv("SUDO_USER"); u != "" {
		return u
	}
	if u := e.Sys.Getenv("USER"); u != "" {
		return u
	}
	if e.Sys.IsRoot() {
		return "root"
	}
	return ""
}

var keyLine = regexp.MustCompile(`(^|\s)(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+|sk-(ssh-ed25519|ecdsa-sha2-\S+)@openssh\.com)\s+[A-Za-z0-9+/=]{40,}`)

func hasSSHKey(b []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if keyLine.MatchString(l) {
			return true
		}
	}
	return false
}

// passwdEntry returns a user's home folder and numeric id from /etc/passwd.
func passwdEntry(sys System, user string) (home, uid string) {
	if user == "" {
		return "", ""
	}
	b, err := sys.ReadFile("/etc/passwd")
	if err != nil {
		if user == "root" {
			return "/root", "0"
		}
		return "", ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), ":")
		if len(f) >= 6 && f[0] == user {
			return f[5], f[2]
		}
	}
	return "", ""
}

// sudoUsers lists non-root members of the sudo, wheel and admin groups.
func sudoUsers(sys System) []string {
	b, err := sys.ReadFile("/etc/group")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 {
			continue
		}
		switch f[0] {
		case "sudo", "wheel", "admin":
			for _, m := range strings.Split(f[3], ",") {
				if m = strings.TrimSpace(m); m != "" && m != "root" {
					out = append(out, m)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// sshUnit finds the SSH service name ("ssh" on Debian, "sshd" elsewhere),
// and whether a socket unit starts it on demand (Ubuntu 22.10 and later).
func (e *Engine) sshUnit(ctx context.Context) (unit string, socket bool) {
	state := func(verb, u string) string {
		out, _ := e.Sys.Run(ctx, "systemctl", verb, u)
		return strings.TrimSpace(out)
	}
	for _, u := range []string{"ssh", "sshd"} {
		if state("is-active", u) == "active" {
			return u, state("is-active", u+".socket") == "active"
		}
	}
	for _, u := range []string{"ssh", "sshd"} {
		if state("is-active", u+".socket") == "active" {
			return u, true
		}
	}
	for _, u := range []string{"ssh", "sshd"} {
		if state("is-enabled", u) == "enabled" {
			return u, false
		}
	}
	return "sshd", false
}

// serviceActive reports whether a systemd unit is running.
func (e *Engine) serviceActive(ctx context.Context, unit string) (bool, string) {
	for try := 0; ; try++ {
		out, _ := e.Sys.Run(ctx, "systemctl", "is-active", unit)
		out = strings.TrimSpace(out)
		// A service may take a moment to read its files again.
		if out != "reloading" && out != "activating" || try == 60 || wait(ctx, 250*time.Millisecond) != nil {
			return out == "active", out
		}
	}
}

// steps are the validate, reload and health hooks for a kind of change.
type steps struct {
	validate func(ctx context.Context) error
	reload   func(ctx context.Context) error
	health   func(ctx context.Context) error
	running  []string // the services that the change affects and that ran before
}

func (e *Engine) stepsFor(ctx context.Context, c Change, applying bool) steps {
	switch {
	case isSSHChange(c.CheckID):
		bin := findSSHD(e.Sys)
		if bin == "" {
			bin = "sshd"
		}
		unit, socket := e.sshUnit(ctx)
		runs, _ := e.serviceActive(ctx, unit)
		_, err := e.Sys.LookPath("systemctl")
		// SSH is switched off on this machine: the new file counts from its
		// next start, and there is nothing to reload or to ask.
		off := err == nil && !runs && !socket
		key, want := "", "no"
		switch c.CheckID {
		case IDSSHRootLogin:
			key = "permitrootlogin"
		case IDSSHPasswordLogin:
			key = "passwordauthentication"
		}
		s := steps{
			validate: func(ctx context.Context) error {
				if _, err := runSSHD(ctx, e.Sys, bin, "-t", "-f", sshdConfigPath); err != nil {
					return fmt.Errorf("the SSH server rejected the new configuration: %v", err)
				}
				return nil
			},
			reload: func(ctx context.Context) error {
				if off {
					return nil
				}
				if _, err := e.Sys.LookPath("systemctl"); err == nil {
					if socket {
						// Started on demand: when no SSH server is running,
						// the next connection starts one with the new file.
						if ok, _ := e.serviceActive(ctx, unit); !ok {
							return nil
						}
					}
					if _, err := e.Sys.Run(ctx, "systemctl", "reload", unit); err != nil {
						return fmt.Errorf("could not reload the SSH service: %v", err)
					}
					return nil
				}
				if _, err := e.Sys.Run(ctx, "service", unit, "reload"); err != nil {
					return fmt.Errorf("could not reload the SSH service: %v", err)
				}
				return nil
			},
		}
		if runs {
			s.running = []string{unit}
		}
		s.health = func(ctx context.Context) error {
			if _, err := e.Sys.LookPath("systemctl"); err == nil && !off {
				ok, state := e.serviceActive(ctx, unit)
				if !ok && socket {
					// Nothing was running; the socket must still accept
					// connections.
					ok, state = e.serviceActive(ctx, unit+".socket")
				}
				if !ok {
					return fmt.Errorf("the SSH service is not running after the change (%s)", state)
				}
			}
			if !off {
				if err := e.sshAnswers(ctx); err != nil {
					return err
				}
			}
			if !applying {
				return nil
			}
			if key == "" {
				if now, ok := e.recheck(ctx, c.CheckID); ok && now.Status == StatusFail {
					return fmt.Errorf("SSH still uses the old setting (%s); another setting overrides it", now.Current)
				}
				return nil
			}
			out, err := runSSHD(ctx, e.Sys, bin, "-T")
			if err != nil {
				return fmt.Errorf("could not read the SSH settings back: %v", err)
			}
			for _, line := range strings.Split(out, "\n") {
				k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
				if strings.EqualFold(k, key) {
					if !strings.EqualFold(strings.TrimSpace(v), want) {
						return fmt.Errorf("SSH still reports %s %s; another setting overrides it", k, v)
					}
					return nil
				}
			}
			return nil
		}
		return s
	case c.CheckID == IDAutoUpdates && distroFamily(e.Sys) == "debian":
		return steps{
			health: func(ctx context.Context) error {
				if !applying {
					return nil
				}
				v, found := aptUnattendedValue(ctx, e.Sys)
				if found && v != "1" {
					return fmt.Errorf("apt still reports Unattended-Upgrade %q; another file overrides it", v)
				}
				return nil
			},
		}
	}
	return e.moreSteps(ctx, c, applying)
}

func isSSHChange(id string) bool {
	return oneOf(id, append([]string{IDSSHRootLogin, IDSSHPasswordLogin}, sshMoreIDs...)...)
}

// Apply makes the planned changes one at a time. Each change is backed up,
// validated, reloaded and health-checked; a failure rolls that change back
// at once (FIX-018). The batch is saved for `kestiro harden undo`.
func (e *Engine) Apply(ctx context.Context, p Plan) (Batch, error) {
	if !e.supported() {
		return Batch{}, ErrApplyUnsupported
	}
	if !e.Sys.IsRoot() {
		return Batch{}, e.needsRights("Changing system settings")
	}
	b := Batch{ID: core.NewID("hdn"), CreatedAt: e.now(), Hostname: e.Sys.Hostname()}
	if len(p.Changes) == 0 {
		return b, nil
	}
	release, err := e.alone(ctx, 30*time.Second)
	if err != nil {
		return b, err
	}
	defer release()
	hist, err := e.History()
	if err != nil {
		return b, err
	}
	for _, h := range hist {
		if slices.ContainsFunc(h.Changes, func(c Change) bool { return c.Status == ChangeStarted }) {
			return b, core.Refused("An earlier run was cut off in the middle of a change. Put everything back first with: kestiro harden undo %s", h.ID)
		}
	}
	if e.Health != nil {
		if err := e.Health(ctx); err != nil {
			return b, core.Refused("Your own health check fails before anything was changed, so Kestiro could not tell a good change from a bad one: %v", err)
		}
	}
	dir := filepath.Join(e.Dir, b.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return b, fmt.Errorf("create undo folder: %w", err)
	}
	changes := append([]Change(nil), p.Changes...)
	if b.Session = Session(e.Sys); b.Session != "" {
		// Changes that wait for a confirmation go last, so the time to
		// confirm them starts late.
		sort.SliceStable(changes, func(i, j int) bool { return !changes[i].NeedsConfirm && changes[j].NeedsConfirm })
	}
	left := map[string]string{} // the text each file was left with
	noUndo := ""
	for _, planned := range changes {
		c := planned
		c.Files = append([]FileChange(nil), planned.Files...)
		c.Settings = append([]Setting(nil), planned.Settings...)
		b.Changes = append(b.Changes, c)
		idx := len(b.Changes) - 1
		if c.NeedsConfirm && b.Session != "" && b.ConfirmBy.IsZero() && noUndo == "" {
			noUndo = e.startClock(ctx, &b)
		}
		if err := ctx.Err(); err != nil {
			b.Changes[idx].Status, b.Changes[idx].Detail = ChangeSkipped, "stopped before this change"
		} else if c.NeedsConfirm && noUndo != "" {
			b.Changes[idx].Status, b.Changes[idx].Detail = ChangeSkipped, noUndo
		} else {
			e.applyOne(ctx, dir, idx, &b.Changes[idx], left, func() error { return e.save(b) })
			if c.NeedsConfirm {
				b.UpAt = upTime(e.Sys)
			}
		}
		if err := e.save(b); err != nil {
			return b, err
		}
	}
	waits := false
	for _, c := range b.Changes {
		waits = waits || c.NeedsConfirm && c.Status == ChangeApplied
	}
	if !waits && !b.ConfirmBy.IsZero() {
		b.ConfirmBy = time.Time{}
		e.cancelUndo(ctx, b.ID)
		return b, e.save(b)
	}
	return b, nil
}

func (e *Engine) cancelUndo(ctx context.Context, id string) {
	if e.CancelUndo != nil {
		e.CancelUndo(context.WithoutCancel(ctx), id)
	}
}

// alone keeps two programs from changing settings at the same time, such as
// apply and the way back that is planned for it.
func (e *Engine) alone(ctx context.Context, patience time.Duration) (release func(), err error) {
	if err := os.MkdirAll(e.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create undo folder: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(e.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open undo folder: %w", err)
	}
	for began := time.Now(); lockFile(f) != nil; {
		err := wait(ctx, 200*time.Millisecond)
		if err == nil && time.Since(began) > patience {
			err = core.Refused("Another kestiro harden command is still changing settings. Try again when it is done.")
		}
		if err != nil {
			f.Close()
			return nil, err
		}
	}
	return func() { f.Close() }, nil
}

// startClock makes sure that changes which could lock the person out are
// undone by themselves. It returns why that is not possible, or "".
func (e *Engine) startClock(ctx context.Context, b *Batch) string {
	d := e.ConfirmWithin
	if d <= 0 {
		d = 5 * time.Minute
	}
	err := errors.New("no way to run something later was found")
	if e.ScheduleUndo != nil {
		b.ConfirmBy = e.now().Add(d)
		if err = e.save(*b); err == nil {
			err = e.ScheduleUndo(ctx, b.ID, d)
		}
	}
	if err != nil {
		b.ConfirmBy = time.Time{}
		return "You are connected from another machine, and Kestiro could not arrange for this change to be undone by itself if it locks you out: " + err.Error()
	}
	return ""
}

func (e *Engine) applyOne(ctx context.Context, dir string, idx int, c *Change, left map[string]string, begin func() error) {
	// 1. The files and settings must still be exactly as planned.
	for i := range c.Files {
		f := &c.Files[i]
		cur, err := e.Sys.ReadFile(f.Path)
		if errors.Is(err, fs.ErrNotExist) {
			cur, err = nil, nil
		}
		if err != nil {
			c.Status, c.Detail = ChangeSkipped, fmt.Sprintf("could not read %s: %v", f.Path, err)
			return
		}
		if sha(cur) != f.BeforeSHA && f.edit != nil && left[f.Path] == sha(cur) {
			// An earlier change of this file was rolled back. Make this one on
			// the text that is there.
			f.before, f.after = cur, f.edit(cur)
			f.BeforeSHA, f.AfterSHA = sha(f.before), sha(f.after)
			c.Diff = lineDiff(f.Path, f.before, f.after)
		}
		if sha(cur) != f.BeforeSHA {
			c.Status, c.Detail = ChangeSkipped, f.Path+" changed after the plan was made; run apply again"
			return
		}
		// An earlier change may have taken rights away from the file.
		if fi, err := e.Sys.Stat(f.Path); err == nil && f.Existed {
			f.Mode = uint32(fi.Mode().Perm())
		}
		f.Backup = fmt.Sprintf("%02d-%d-%s.bak", idx, i, plainName.ReplaceAllString(filepath.Base(f.Path), "_"))
		if err := writeSafe(filepath.Join(dir, f.Backup), cur); err != nil {
			c.Status, c.Detail = ChangeSkipped, "could not save a backup: "+err.Error()
			return
		}
	}
	for _, s := range c.Settings {
		if cur, err := s.read(ctx, e.Sys); err != nil || cur != s.Before {
			c.Status, c.Detail = ChangeSkipped, s.ID+" changed after the plan was made; run apply again"
			return
		}
	}
	for i := range c.ToolFiles {
		f := &c.ToolFiles[i]
		cur, err := e.Sys.ReadFile(f.Path)
		f.Existed = err == nil
		if fi, err := e.Sys.Stat(f.Path); err == nil {
			f.Mode = uint32(fi.Mode().Perm())
		}
		f.BeforeSHA, f.Backup = sha(cur), fmt.Sprintf("%02d-%d-%s.bak", idx, len(c.Files)+i, plainName.ReplaceAllString(filepath.Base(f.Path), "_"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			c.Status, c.Detail = ChangeSkipped, fmt.Sprintf("could not read %s: %v", f.Path, err)
			return
		}
		if err := writeSafe(filepath.Join(dir, f.Backup), cur); err != nil {
			c.Status, c.Detail = ChangeSkipped, "could not save a backup: "+err.Error()
			return
		}
	}
	st := e.stepsFor(ctx, *c, true)
	ports := e.openPorts()
	stop := func(why string) {
		if ctx.Err() != nil {
			if why = "Kestiro was stopped before the change was checked"; !errors.Is(context.Cause(ctx), ctx.Err()) {
				why += " (" + context.Cause(ctx).Error() + ")"
			}
		}
		// The way back must finish even when the person stops the command.
		err := e.rollback(context.WithoutCancel(ctx), dir, c, st)
		for _, f := range c.Files {
			left[f.Path] = f.BeforeSHA
		}
		c.Status, c.Detail = ChangeReverted, "Undone automatically: "+why
		if err != nil {
			c.Detail += ". Going back also failed: " + err.Error() + ". The backup is in " + dir
		}
	}
	// The record says that the change is under way before anything is touched,
	// so undo also works when this program or the machine dies half-way.
	c.Status, c.Running = ChangeStarted, st.running
	if err := begin(); err != nil {
		c.Status, c.Detail = ChangeSkipped, err.Error()
		return
	}
	// 2. Write.
	for i := range c.Files {
		f := &c.Files[i]
		if err := e.Sys.WriteFile(f.Path, f.after, fs.FileMode(f.Mode)); err != nil {
			stop("could not write " + f.Path + ": " + err.Error())
			return
		}
		left[f.Path] = f.AfterSHA
	}
	// 3. Validate, set, reload, health check. Any failure goes back.
	set := func(ctx context.Context) error {
		for _, s := range c.Settings {
			if err := s.write(ctx, e.Sys, s.After); err != nil {
				return err
			}
			if cur, err := s.read(ctx, e.Sys); err != nil || cur != s.After {
				return fmt.Errorf("%s did not take the new value", s.ID)
			}
		}
		return nil
	}
	same := func(ctx context.Context) error {
		if c.CheckID == idOldServices { // closing ports is the point
			return nil
		}
		return e.portsLost(ctx, ports)
	}
	settle := func(ctx context.Context) error {
		if st.reload == nil {
			return nil
		}
		return wait(ctx, settleTime)
	}
	for _, step := range []func(context.Context) error{st.validate, set, st.reload, settle, same, st.health, e.Health} {
		if step == nil {
			continue
		}
		if err := step(ctx); err != nil {
			stop(err.Error())
			return
		}
	}
	for i := range c.ToolFiles {
		f := &c.ToolFiles[i]
		cur, _ := e.Sys.ReadFile(f.Path)
		f.AfterSHA = sha(cur)
	}
	c.Status = ChangeApplied
}

// settleTime is how long a service gets after it was told to read its new
// settings. One that dies from them still answers in the first moments.
var settleTime = 1500 * time.Millisecond

var plainName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// rollback restores the backups and settings of a change and reloads the
// service.
func (e *Engine) rollback(ctx context.Context, dir string, c *Change, st steps) error {
	errs := append(e.restore(ctx, dir, c), e.startAgain(ctx, st.running)...)
	if st.reload != nil {
		if err := st.reload(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// startAgain starts services that a change stopped: a stopped one cannot be
// told to read its files again.
func (e *Engine) startAgain(ctx context.Context, units []string) (errs []error) {
	for _, u := range units {
		if ok, _ := e.serviceActive(ctx, u); !ok {
			if _, err := e.Sys.Run(ctx, "systemctl", "restart", u); err != nil {
				errs = append(errs, fmt.Errorf("could not start %s again: %w", u, err))
			}
		}
	}
	return errs
}

// restore puts the files and settings of a change back, last one first.
func (e *Engine) restore(ctx context.Context, dir string, c *Change) []error {
	var errs []error
	var tool []FileChange
	for _, f := range c.ToolFiles {
		cur, _ := e.Sys.ReadFile(f.Path)
		if f.AfterSHA == "" || f.AfterSHA == sha(cur) {
			tool = append(tool, f)
		}
	}
	for i := len(c.Files) - 1; i >= 0; i-- {
		if err := e.restoreFile(dir, c.Files[i]); err != nil {
			errs = append(errs, err)
		}
	}
	for i := len(c.Settings) - 1; i >= 0; i-- {
		s := c.Settings[i]
		if cur, err := s.read(ctx, e.Sys); err == nil && cur == s.Before {
			continue
		}
		if err := s.write(ctx, e.Sys, s.Before); err != nil {
			errs = append(errs, err)
		} else if cur, err := s.read(ctx, e.Sys); err != nil || cur != s.Before {
			errs = append(errs, fmt.Errorf("%s did not go back to %q", s.ID, s.Before))
		}
	}
	for _, f := range tool {
		cur, err := e.Sys.ReadFile(f.Path)
		if len(errs) > 0 || (err == nil) == f.Existed && sha(cur) == f.BeforeSHA {
			continue
		}
		if err := e.restoreFile(dir, f); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func (e *Engine) restoreFile(dir string, f FileChange) error {
	if !f.Existed {
		if err := e.Sys.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", f.Path, err)
		}
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, f.Backup))
	if err != nil {
		return fmt.Errorf("read backup of %s: %w", f.Path, err)
	}
	if sha(b) != f.BeforeSHA {
		return fmt.Errorf("the backup of %s is damaged, so the file was left as it is", f.Path)
	}
	if err := e.Sys.WriteFile(f.Path, b, fs.FileMode(f.Mode)); err != nil {
		return fmt.Errorf("restore %s: %w", f.Path, err)
	}
	return nil
}

func (e *Engine) save(b Batch) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	p := filepath.Join(e.Dir, b.ID, "manifest.json")
	tmp := p + ".tmp"
	if err := writeSafe(tmp, data); err != nil {
		return fmt.Errorf("save undo record: %w", err)
	}
	if err := moveOver(tmp, p); err != nil {
		return fmt.Errorf("save undo record: %w", err)
	}
	return nil
}

// moveOver replaces p with tmp. Windows refuses that while another program
// reads p, so it is tried again for a moment.
func moveOver(tmp, p string) error {
	for i := 0; ; i++ {
		err := os.Rename(tmp, p)
		if err == nil || i == 60 || !errors.Is(err, fs.ErrPermission) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// writeSafe writes a private file and waits until it is on the disk.
func writeSafe(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

// History lists saved batches, newest first.
func (e *Engine) History() ([]Batch, error) {
	entries, err := os.ReadDir(e.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read undo records: %w", err)
	}
	var out []Batch
	for _, en := range entries {
		if !en.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(e.Dir, en.Name(), "manifest.json"))
		if err != nil {
			continue
		}
		var b Batch
		// The id must name its own folder, so a record cannot point undo
		// at another folder's backups.
		if json.Unmarshal(data, &b) == nil && b.ID != "" && b.ID == en.Name() {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// ErrNothingToUndo means no applied change is waiting to be undone.
var ErrNothingToUndo = errors.New("there are no applied hardening changes to undo")

// Undo reverses a batch (the newest one when id is empty), newest change
// first. A file edited by someone else since the change is left alone
// unless force is set.
func (e *Engine) Undo(ctx context.Context, id string, force bool) (Batch, error) {
	return e.undo(ctx, id, force, 30*time.Second, func(Change) bool { return true })
}

func (e *Engine) undo(ctx context.Context, id string, force bool, patience time.Duration, take func(Change) bool) (Batch, error) {
	hist, err := e.History()
	if err == nil && len(hist) > 0 {
		var release func()
		if release, err = e.alone(ctx, patience); err == nil {
			defer release()
			hist, err = e.History() // the program before may have changed it
		}
	}
	if err != nil {
		return Batch{}, err
	}
	var b *Batch
	for i := range hist {
		if (id == "" && hist[i].UndoneAt.IsZero() && hasApplied(hist[i])) || hist[i].ID == id {
			b = &hist[i]
			break
		}
	}
	if b == nil {
		if id != "" {
			return Batch{}, core.Usage("no hardening change with id %s", id)
		}
		return Batch{}, ErrNothingToUndo
	}
	if !hasApplied(*b) {
		return *b, ErrNothingToUndo
	}
	if !e.Sys.IsRoot() {
		return *b, e.needsRights("Undoing system settings")
	}
	dir := filepath.Join(e.Dir, b.ID)
	if err := validateBatch(*b, dir); err != nil {
		return *b, core.Refused("The undo record %s has been changed or is not private, so Kestiro will not use it: %v", b.ID, err)
	}
	var problems []string
	for i := len(b.Changes) - 1; i >= 0; i-- {
		c := &b.Changes[i]
		if !c.made() || !take(*c) {
			continue
		}
		half := c.Status == ChangeStarted
		conflict := ""
		for _, f := range c.Files {
			cur, err := e.Sys.ReadFile(f.Path)
			if errors.Is(err, fs.ErrNotExist) {
				cur, err = nil, nil
			}
			if err != nil {
				conflict = fmt.Sprintf("could not read %s: %v", f.Path, err)
				break
			}
			if sha(cur) != f.AfterSHA && !(half && sha(cur) == f.BeforeSHA) && !force {
				conflict = f.Path + " was changed after Kestiro edited it; undo skipped (use --force to restore the backup anyway)"
				break
			}
		}
		for _, s := range c.Settings {
			if conflict != "" || force || half {
				break
			}
			if cur, err := s.read(ctx, e.Sys); err != nil {
				conflict = fmt.Sprintf("could not read %s: %v", s.ID, err)
			} else if cur != s.After {
				conflict = s.ID + " was changed to " + cur + " after Kestiro set it; undo skipped (use --force to restore the old value anyway)"
			}
		}
		if conflict != "" {
			problems = append(problems, c.Title+": "+conflict)
			c.Detail = conflict
			continue
		}
		errs := e.restore(ctx, dir, c)
		if half {
			errs = append(errs, e.startAgain(ctx, c.Running)...)
		}
		st := e.stepsFor(ctx, *c, false)
		if len(errs) == 0 {
			for _, step := range []func(context.Context) error{st.validate, st.reload, st.health} {
				if step == nil {
					continue
				}
				if err := step(ctx); err != nil {
					errs = append(errs, err)
					break
				}
			}
		}
		if len(errs) > 0 {
			c.Detail = errors.Join(errs...).Error()
			problems = append(problems, c.Title+": "+c.Detail)
			continue
		}
		c.Status, c.Detail = ChangeUndone, ""
	}
	if !hasApplied(*b) {
		b.UndoneAt = e.now()
	}
	if !b.ConfirmBy.IsZero() && !slices.ContainsFunc(b.Changes, func(c Change) bool { return c.NeedsConfirm && c.made() }) {
		b.ConfirmBy = time.Time{} // nothing waits any more
		e.cancelUndo(ctx, b.ID)
	}
	if err := e.save(*b); err != nil {
		return *b, err
	}
	if len(problems) > 0 {
		return *b, &core.ExitError{Code: core.ExitPartial, Err: fmt.Errorf("some changes were not undone: %s", strings.Join(problems, "; "))}
	}
	return *b, nil
}

var backupNameRe = regexp.MustCompile(`^[0-9]{2,}-[0-9]+-[A-Za-z0-9._-]+\.bak$`)

// validateBatch checks an undo record before root acts on it: known files
// only, backups inside the batch folder, and every file private to the
// account running undo.
func validateBatch(b Batch, dir string) error {
	if err := checkPrivateFile(filepath.Join(dir, "manifest.json")); err != nil {
		return err
	}
	for _, c := range b.Changes {
		if !c.made() {
			continue
		}
		for i, f := range slices.Concat(c.Files, c.ToolFiles) {
			if i < len(c.Files) && !managedFile(f.Path) || i >= len(c.Files) && !toolFile(f.Path) {
				return fmt.Errorf("it names %q, which Kestiro never changes", f.Path)
			}
			if !f.Existed {
				continue
			}
			if !backupNameRe.MatchString(f.Backup) {
				return fmt.Errorf("the backup name %q is not one Kestiro writes", f.Backup)
			}
			if err := checkPrivateFile(filepath.Join(dir, f.Backup)); err != nil {
				return err
			}
		}
		for _, s := range c.Settings {
			if _, _, err := s.kind(); err != nil {
				return err
			}
		}
		for _, u := range c.Running {
			if !unitName.MatchString(u) {
				return fmt.Errorf("%q is not the name of a service", u)
			}
		}
	}
	return nil
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]*$`)

func hasApplied(b Batch) bool {
	return slices.ContainsFunc(b.Changes, Change.made)
}

// lineDiff renders a small unified-style diff with two lines of context.
func lineDiff(path string, before, after []byte) string {
	a := splitLines(before)
	b := splitLines(after)
	n, m := len(a), len(b)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type op struct {
		kind byte
		text string
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[i] == b[j]:
			ops = append(ops, op{' ', a[i]})
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			ops = append(ops, op{'+', b[j]})
			j++
		default:
			ops = append(ops, op{'-', a[i]})
			i++
		}
	}
	const ctxLines = 2
	show := make([]bool, len(ops))
	for k, o := range ops {
		if o.kind != ' ' {
			for d := -ctxLines; d <= ctxLines; d++ {
				if k+d >= 0 && k+d < len(ops) {
					show[k+d] = true
				}
			}
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s (now)\n+++ %s (after)\n", path, path)
	gap := false
	for k, o := range ops {
		if !show[k] {
			gap = true
			continue
		}
		if gap && sb.Len() > 0 {
			sb.WriteString("  ...\n")
		}
		gap = false
		sb.WriteByte(o.kind)
		sb.WriteByte(' ')
		sb.WriteString(o.text)
		sb.WriteByte('\n')
	}
	return sb.String()
}

func splitLines(b []byte) []string {
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
