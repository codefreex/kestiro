// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/rewind/s3"
)

// What a backup holds.
const (
	HoldsPostgres = "postgres"
	HoldsMySQL    = "mysql"
	HoldsFiles    = "files"
	HoldsObjects  = "storage" // storage that keeps its own older versions
	HoldsCloud    = "cloud"   // backups a cloud provider makes
)

// Backup is where backups are and what is expected of them.
type Backup struct {
	Holds string `json:"holds"`
	// Protects names what is backed up: a recorded database or storage, or a
	// folder. It is compared with the backup after a restore.
	Protects string `json:"protects"`
	// The backups are in a folder, in recorded storage, or with a cloud
	// provider whose account is connected.
	Folder   string `json:"folder"`
	Storage  string `json:"storage"`
	Prefix   string `json:"prefix"`
	Account  string `json:"account"`
	Resource string `json:"resource"`
	// Pattern picks the files, for example *.dump.gz; empty is all.
	Pattern string `json:"pattern"`
	// MaxAgeHours is how old the newest backup may be.
	MaxAgeHours int `json:"max_age_hours"`
	// TestEveryDays is how often a backup is restored to see that it works;
	// 0 is only by hand.
	TestEveryDays int `json:"test_every_days"`
	// GoalMinutes is how long a recovery may take; 0 is no goal.
	GoalMinutes int `json:"goal_minutes"`
	// Image is the container image of the throwaway database, when the
	// normal one does not fit.
	Image string `json:"image"`
	// Rules are statements that must return no rows after a restore.
	Rules []Rule `json:"rules"`
}

// Rule is a statement that returns the rows that are wrong.
type Rule struct {
	Name string `json:"name"`
	SQL  string `json:"sql"`
}

// Copy is one backup.
type Copy struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	At      time.Time `json:"at"`
	Version string    `json:"version,omitempty"`
	Folder  bool      `json:"folder,omitempty"`
	// Unfinished backups do not count.
	Unfinished bool `json:"unfinished,omitempty"`
}

// CloudBackups is what a cloud provider keeps of one database or disk.
type CloudBackups struct {
	Copies []Copy
	// Elsewhere says that copies are kept in another region or account.
	Elsewhere bool
	// Locked says that nobody can delete the copies before their time.
	Locked bool
	// Automatic says that the provider makes them by itself.
	Automatic bool
	KeepDays  int
	// Known lists what the provider answered about.
	Known map[string]bool
}

// States of a test.
const (
	Good    = "good"
	Bad     = "bad"
	Unknown = "unknown"
)

// Test is one question about a backup and its answer.
type Test struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	State    string        `json:"state"`
	Detail   string        `json:"detail"`
	Fix      string        `json:"fix,omitempty"`
	Severity core.Severity `json:"severity,omitempty"`
}

// BackupResult is what a check of a backup saw.
type BackupResult struct {
	Newest *Copy  `json:"newest"`
	Oldest *Copy  `json:"oldest"`
	Copies int    `json:"copies"`
	Tests  []Test `json:"tests"`
	// ProvenMS is the measured recovery time of the last restore test that
	// passed; 0 when there is none.
	ProvenMS int64      `json:"proven_ms"`
	ProvenAt *time.Time `json:"proven_at"`
	Issues   []Issue    `json:"issues"`
}

func (b *Backup) check(ctx context.Context, e *Engine) error {
	switch b.Holds {
	case HoldsPostgres, HoldsMySQL, HoldsFiles, HoldsObjects, HoldsCloud:
	default:
		return core.Usage("say what the backup holds: postgres, mysql, files, storage or cloud")
	}
	places := 0
	for _, s := range []string{b.Folder, b.Storage, b.Account} {
		if s != "" {
			places++
		}
	}
	if places != 1 {
		return core.Usage("say where the backups are: one folder, one recorded storage or one connected cloud account")
	}
	if (b.Holds == HoldsCloud) != (b.Account != "") {
		return core.Usage("backups that a cloud provider makes need a connected cloud account, and only those")
	}
	if b.Holds == HoldsObjects && b.Storage == "" {
		return core.Usage("name the recorded storage whose older versions are the backup")
	}
	if b.Pattern != "" {
		if _, err := path.Match(b.Pattern, "x"); err != nil {
			return core.Usage("the file pattern %q is not valid", b.Pattern)
		}
	}
	if b.MaxAgeHours <= 0 {
		b.MaxAgeHours = 26
	}
	if b.TestEveryDays < 0 || b.TestEveryDays > 366 || b.GoalMinutes < 0 {
		return core.Usage("test the restore at least once a year; use 0 for never")
	}
	if len(b.Rules) > 20 {
		return core.Usage("a restore test takes at most 20 rules")
	}
	for i := range b.Rules {
		if err := readOnlySQL(b.Rules[i].SQL); err != nil {
			return core.Usage("rule %q: %v", b.Rules[i].Name, err)
		}
	}
	if strings.HasPrefix(b.Image, "-") || strings.ContainsAny(b.Image, " \t\n") {
		return core.Usage("%q is not the name of a container image", b.Image)
	}
	if b.Folder != "" {
		abs, err := filepath.Abs(b.Folder)
		if err != nil {
			return err
		}
		if st, err := os.Stat(abs); err != nil || !st.IsDir() {
			return core.Usage("%s is not a folder", b.Folder)
		}
		b.Folder = abs
	}
	if b.Holds == HoldsFiles && b.Protects != "" { // the test may run from another folder later
		if st, err := os.Stat(b.Protects); err == nil && st.IsDir() {
			if b.Protects, err = filepath.Abs(b.Protects); err != nil {
				return err
			}
		}
	}
	if b.Storage != "" {
		if _, err := e.bucket(ctx, b.Storage); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) bucket(ctx context.Context, name string) (*s3.Client, error) {
	l, err := e.local(ctx)
	if err != nil {
		return nil, err
	}
	s, err := l.Store(ctx, name)
	if err != nil || s.Kind != rewind.StoreBucket {
		return nil, core.Usage("no recorded storage is named %q; add it with kestiro recover store add", name)
	}
	conn, err := s.Connector(e.HTTP)
	if err != nil {
		return nil, err
	}
	b, ok := conn.(*rewind.Bucket)
	if !ok {
		return nil, core.Usage("%q is not storage", name)
	}
	return b.Client(), nil
}

const maxCopies = 20000

// copies lists the backups, newest first.
func (e *Engine) copies(ctx context.Context, b *Backup) ([]Copy, error) {
	var out []Copy
	fits := func(name string) bool {
		if b.Pattern == "" {
			return !strings.HasPrefix(path.Base(name), ".")
		}
		ok, _ := path.Match(b.Pattern, path.Base(name))
		if !ok {
			ok, _ = path.Match(b.Pattern, name)
		}
		return ok
	}
	switch {
	case b.Folder != "":
		err := filepath.WalkDir(b.Folder, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if p == b.Folder {
					return err
				}
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			rel, err := filepath.Rel(b.Folder, p)
			if err != nil || rel == "." {
				return nil
			}
			rel = filepath.ToSlash(rel)
			st, err := d.Info()
			if err != nil {
				return nil
			}
			if d.IsDir() {
				// With files, each folder can be one backup.
				if b.Holds == HoldsFiles && b.Pattern != "" && fits(rel) {
					c := Copy{Name: rel, At: st.ModTime().UTC(), Folder: true}
					c.Size = folderSize(p)
					out = append(out, c)
					return filepath.SkipDir
				}
				if strings.Count(rel, "/") > 6 {
					return filepath.SkipDir
				}
				return nil
			}
			if st.Mode().IsRegular() && fits(rel) && len(out) < maxCopies {
				out = append(out, Copy{Name: rel, Size: st.Size(), At: st.ModTime().UTC(), Unfinished: unfinished(rel)})
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("the backup folder cannot be read: %w", err)
		}
	case b.Storage != "":
		c, err := e.bucket(ctx, b.Storage)
		if err != nil {
			return nil, err
		}
		if err := c.List(ctx, b.Prefix, func(o s3.Object) error {
			if !o.Removed && fits(o.Key) && len(out) < maxCopies && !strings.HasSuffix(o.Key, "/") {
				out = append(out, Copy{Name: o.Key, Size: o.Size, At: o.Modified.UTC(), Version: o.Version, Unfinished: unfinished(o.Key)})
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, nil
}

func unfinished(name string) bool {
	n := strings.ToLower(name)
	for _, s := range []string{".tmp", ".part", ".partial", ".inprogress", ".crdownload"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

func folderSize(dir string) (n int64) {
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if st, err := d.Info(); err == nil {
				n += st.Size()
			}
		}
		return nil
	})
	return n
}

var backupTitles = map[string][3]string{ // title, finding title, fix
	"exists":     {"There is a backup", "There is no backup", "Set up a backup that runs every day, and point this check at the place where it is kept."},
	"recent":     {"The newest one is recent", "The newest backup is too old", "Look at the job that makes the backups: it stopped, or it writes to another place."},
	"size":       {"Its size is normal", "The newest backup is much smaller than before", "Look at the newest backup by hand. A dump that stopped halfway or a wrong login often gives a small file."},
	"history":    {"Older ones are kept", "Only one backup is kept", "Keep at least a week of backups, so that damage nobody noticed for days can still be undone."},
	"separate":   {"It is kept somewhere else", "The backup is next to what it protects", "Send a copy to another computer, another provider or another account. What destroys the original then does not reach the copy."},
	"protected":  {"Nobody can delete it early", "The backup can be deleted", "Turn on versions and a lock (object lock, write once) where the backups are kept, with a key that cannot take the lock away."},
	"restores":   {"It really restores", "The backup did not restore", "Open the last restore test to see what failed, repair the backup job, and test again."},
	"tested":     {"The restore was tested lately", "The restore of this backup is not tested", "Run a restore test now: Kestiro restores it into a throwaway database and measures how long that takes."},
	"goal":       {"Recovery is fast enough", "Recovery takes longer than your goal", "Make the backup smaller, keep it closer, or use a standby copy of the database."},
	"encryption": {"It can be read", "Files in the backup look encrypted by somebody else", "Compare with an older backup at once. Files that turned unreadable are the first sign of extortion software."},
}

func (e *Engine) checkBackup(ctx context.Context, it Item, b *Backup) (any, []Issue, string, error) {
	res := &BackupResult{Tests: []Test{}, Issues: []Issue{}}
	add := func(id, state, detail string, sev core.Severity) {
		t := Test{ID: id, Title: backupTitles[id][0], State: state, Detail: detail}
		if state != Good {
			t.Fix, t.Severity = backupTitles[id][2], sev
		}
		res.Tests = append(res.Tests, t)
	}
	var list []Copy
	var err error
	var cloud CloudBackups
	if b.Holds == HoldsCloud {
		if e.Cloud == nil {
			return nil, nil, "", errors.New("no cloud account is connected; connect one with kestiro accounts connect")
		}
		if cloud, err = e.Cloud(ctx, b.Account, b.Resource); err != nil {
			return nil, nil, "", err
		}
		list = cloud.Copies
		sort.SliceStable(list, func(i, j int) bool { return list[i].At.After(list[j].At) })
	} else if b.Holds != HoldsObjects {
		if list, err = e.copies(ctx, b); err != nil {
			return nil, nil, "", err
		}
	}
	whole := list[:0:0]
	for _, c := range list {
		if !c.Unfinished {
			whole = append(whole, c)
		}
	}
	list = whole
	now := e.now()
	res.Copies = len(list)
	if b.Holds == HoldsObjects {
		e.versionsTests(ctx, b, add, res)
	} else {
		switch {
		case len(list) == 0:
			add("exists", Bad, "Kestiro found no finished backup where you said it is kept.", core.SevCritical)
		case list[0].Size == 0 && b.Holds != HoldsCloud:
			add("exists", Bad, list[0].Name+" is empty.", core.SevCritical)
		default:
			add("exists", Good, fmt.Sprintf("%s, newest %s.", plural(len(list), "backup", "backups"), list[0].Name), "")
		}
		if len(list) > 0 {
			newest, oldest := list[0], list[len(list)-1]
			res.Newest, res.Oldest = &newest, &oldest
			age := now.Sub(newest.At)
			switch limit := time.Duration(b.MaxAgeHours) * time.Hour; {
			case age > limit:
				add("recent", Bad, fmt.Sprintf("It is %s old. You want one at least every %s.", long(age), long(limit)), core.SevHigh)
			default:
				add("recent", Good, fmt.Sprintf("Made %s ago.", long(max(age, 0))), "")
			}
			if b.Holds != HoldsCloud && len(list) >= 4 {
				var sizes []int64
				for _, c := range list[1:min(len(list), 11)] {
					sizes = append(sizes, c.Size)
				}
				sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
				if mid := sizes[len(sizes)/2]; mid > 0 && newest.Size < mid/2 {
					add("size", Bad, fmt.Sprintf("It is %s; the ones before are around %s.", size(newest.Size), size(mid)), core.SevHigh)
				} else {
					add("size", Good, size(newest.Size)+", as before.", "")
				}
			}
			switch {
			case b.Holds == HoldsCloud && cloud.KeepDays > 1:
				add("history", Good, fmt.Sprintf("Backups are kept for %d days.", cloud.KeepDays), "")
			case len(list) == 1:
				add("history", Bad, "There is only the newest one.", core.SevMedium)
			default:
				add("history", Good, fmt.Sprintf("The oldest is %s old.", long(now.Sub(oldest.At))), "")
			}
		}
		e.separate(ctx, b, cloud, list, add)
		e.protected(ctx, b, cloud, list, add)
	}
	// What the restore tests proved.
	last, err := e.Runs(ctx, it.ID, "restore", 20)
	if err != nil {
		return nil, nil, "", err
	}
	for _, r := range last {
		if r.Status == StatusOK {
			var t RestoreResult
			if json.Unmarshal(r.Result, &t) == nil {
				at := r.StartedAt
				res.ProvenMS, res.ProvenAt = t.TotalMS, &at
			}
			break
		}
	}
	switch {
	case len(last) > 0 && last[0].Status == StatusAttention:
		add("restores", Bad, last[0].Summary, core.SevCritical)
	case res.ProvenAt != nil:
		add("restores", Good, fmt.Sprintf("Restored in %s on %s.", Took(res.ProvenMS), res.ProvenAt.Format("2 January 2006")), "")
	default:
		detail := "Nobody has restored this backup yet, so it is not known whether it works."
		if len(last) > 0 {
			detail = "The last test could not be done: " + last[0].Summary
		}
		add("restores", Unknown, detail, core.SevMedium)
	}
	if res.ProvenAt != nil {
		limit := time.Duration(max(b.TestEveryDays, 30)) * 24 * time.Hour
		if d := now.Sub(*res.ProvenAt); d > limit+24*time.Hour {
			add("tested", Bad, fmt.Sprintf("The last test that passed was %s ago.", long(d)), core.SevMedium)
		}
		if goal := int64(b.GoalMinutes) * 60000; goal > 0 {
			if res.ProvenMS > goal {
				add("goal", Bad, fmt.Sprintf("The last restore took %s; your goal is %d minutes.", Took(res.ProvenMS), b.GoalMinutes), core.SevMedium)
			} else {
				add("goal", Good, fmt.Sprintf("%s of your goal of %d minutes.", Took(res.ProvenMS), b.GoalMinutes), "")
			}
		}
	}
	good := 0
	for _, t := range res.Tests {
		if t.State == Good {
			good++
		}
		if t.State == Bad || t.ID == "restores" && t.State == Unknown {
			title, id := backupTitles[t.ID][1], t.ID
			if t.State == Unknown {
				title, id = backupTitles["tested"][1], "tested"
				t.Fix = backupTitles["tested"][2]
			}
			res.Issues = append(res.Issues, Issue{Rule: "backup-" + id, Title: title, On: "backup", Why: t.Detail, Fix: t.Fix, Severity: t.Severity})
		}
	}
	sum := fmt.Sprintf("%d of %d questions answered well", good, len(res.Tests))
	if res.ProvenAt != nil {
		sum += "; proven recovery time " + Took(res.ProvenMS)
	}
	return res, res.Issues, sum + ".", nil
}

// separate asks whether what destroys the original also reaches the backup.
func (e *Engine) separate(ctx context.Context, b *Backup, cloud CloudBackups, list []Copy, add func(string, string, string, core.Severity)) {
	if b.Holds == HoldsCloud {
		switch {
		case cloud.Elsewhere:
			add("separate", Good, "Copies are kept in another region or account.", "")
		case cloud.Known["elsewhere"] || len(list) > 0:
			add("separate", Bad, "The backups are in the same account and region as the database. Whoever takes over the account can delete both.", core.SevHigh)
		}
		return
	}
	host := ""
	protects := b.Protects
	if b.Holds == HoldsFiles && protects != "" {
		if b.Folder == "" {
			add("separate", Good, "The backups are in storage outside this computer.", "")
			return
		}
		same, known := sameDisk(protects, b.Folder)
		switch {
		case same:
			add("separate", Bad, "The backups are on the same disk as the files. A broken disk or extortion software takes both.", core.SevHigh)
		case known:
			add("separate", Unknown, "The backups are on another disk of this computer. A thief, a fire or extortion software can still reach both: keep one copy elsewhere too.", core.SevMedium)
		default:
			add("separate", Unknown, "Kestiro cannot tell on which disk they are.", core.SevLow)
		}
		return
	}
	if l, err := e.local(ctx); err == nil && protects != "" {
		if s, err := l.Source(ctx, protects); err == nil {
			if u, err := url.Parse(s.DSN); err == nil {
				host = u.Hostname()
			}
			if s.Engine == rewind.SQLite {
				host = "localhost"
			}
		}
	}
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	switch {
	case b.Folder != "" && local:
		add("separate", Bad, "The database and its backups are on this computer. What takes one takes the other.", core.SevHigh)
	case b.Folder != "" && host != "":
		add("separate", Good, "The database runs on another computer than its backups.", "")
	case b.Storage != "":
		c, err := e.bucket(ctx, b.Storage)
		if err != nil {
			return
		}
		sh := c.Host()
		if i := strings.LastIndexByte(sh, ':'); i > 0 {
			sh = sh[:i]
		}
		if host != "" && sh == host || (sh == "localhost" || sh == "127.0.0.1") && local {
			add("separate", Bad, "The storage runs on the same computer as the database.", core.SevHigh)
		} else {
			add("separate", Good, "The backups are in storage at "+sh+".", "")
		}
	default:
		add("separate", Unknown, "Say which database this is a backup of, and Kestiro can tell whether both are in one place.", core.SevLow)
	}
}

// protected asks whether somebody who got in can delete the backups.
func (e *Engine) protected(ctx context.Context, b *Backup, cloud CloudBackups, list []Copy, add func(string, string, string, core.Severity)) {
	switch {
	case b.Holds == HoldsCloud:
		switch {
		case cloud.Locked:
			add("protected", Good, "The provider keeps them until their time is over; nobody can delete them earlier.", "")
		case len(list) > 0:
			add("protected", Bad, "An administrator of the account can delete them.", core.SevHigh)
		}
	case b.Storage != "":
		c, err := e.bucket(ctx, b.Storage)
		if err != nil {
			return
		}
		p, err := c.Protection(ctx)
		if err != nil {
			add("protected", Unknown, "The storage did not say: "+plain(err), core.SevMedium)
			return
		}
		if len(list) > 0 && p.Lock == "" && p.CanLock {
			if until, err := c.LockedUntil(ctx, list[0].Name, list[0].Version); err == nil && until.After(e.now().Add(24*time.Hour)) {
				add("protected", Good, "The newest one is locked until "+until.Format("2 January 2006")+".", "")
				return
			}
		}
		switch {
		case p.Lock == "compliance" && p.LockDays > 0:
			add("protected", Good, fmt.Sprintf("Nobody can delete a backup in its first %d days.", p.LockDays), "")
		case p.Lock != "" && p.LockDays > 0:
			add("protected", Good, fmt.Sprintf("Backups are locked for %d days. A few administrators can lift the lock.", p.LockDays), "")
		case p.Versions == "on":
			add("protected", Bad, "Older versions are kept, but a key with enough access can delete those too. There is no lock.", core.SevMedium)
		case p.Versions == "unknown":
			add("protected", Unknown, "The key may not read the settings of the storage. Allow it to read versioning and object lock.", core.SevMedium)
		default:
			add("protected", Bad, "Neither versions nor a lock are on: whoever has a key can delete every backup.", core.SevHigh)
		}
	case b.Folder != "" && len(list) > 0:
		p := filepath.Join(b.Folder, filepath.FromSlash(list[0].Name))
		if list[0].Folder {
			add("protected", Unknown, "Kestiro cannot tell for a backup that is a folder.", core.SevMedium)
			return
		}
		// Opening for writing changes nothing; it only shows that a program
		// that runs as you could.
		f, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err == nil {
			f.Close()
			add("protected", Bad, "Every program that runs as you can change or delete the backups.", core.SevHigh)
		} else {
			add("protected", Good, "Programs that run as you cannot change them.", "")
		}
	}
}

// versionsTests are the questions for storage that is its own backup.
func (e *Engine) versionsTests(ctx context.Context, b *Backup, add func(string, string, string, core.Severity), res *BackupResult) {
	c, err := e.bucket(ctx, b.Storage)
	if err != nil {
		add("exists", Unknown, plain(err), core.SevMedium)
		return
	}
	p, err := c.Protection(ctx)
	if err != nil {
		add("exists", Unknown, "The storage did not say: "+plain(err), core.SevMedium)
		return
	}
	switch p.Versions {
	case "on":
		detail := "The storage keeps older versions of every object."
		if p.OldVersionDays > 0 {
			detail = fmt.Sprintf("The storage keeps older versions for %d days.", p.OldVersionDays)
		}
		add("exists", Good, detail, "")
		if p.OldVersionDays > 0 && p.OldVersionDays < 7 {
			add("history", Bad, fmt.Sprintf("Older versions are removed after %d days.", p.OldVersionDays), core.SevMedium)
		}
	case "unknown":
		add("exists", Unknown, "The key may not read whether versions are kept.", core.SevMedium)
	default:
		add("exists", Bad, "The storage does not keep older versions, so a deleted or overwritten object is gone.", core.SevCritical)
	}
	switch {
	case p.Lock != "" && p.LockDays > 0:
		add("protected", Good, fmt.Sprintf("New objects are locked for %d days.", p.LockDays), "")
	case p.Versions == "on":
		add("protected", Bad, "A key with enough access can delete older versions too. There is no lock.", core.SevMedium)
	}
	add("separate", Bad, "Versions are kept in the same storage. Copy it to another account or provider as well.", core.SevMedium)
}

// long is a duration in words.
func long(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return plural(int(d.Seconds()), "second", "seconds")
	case d < 2*time.Hour:
		return plural(int(d.Minutes()), "minute", "minutes")
	case d < 49*time.Hour:
		return plural(int(d.Hours()), "hour", "hours")
	}
	return plural(int(d.Hours()/24), "day", "days")
}

// Took says how long something took.
func Took(ms int64) string {
	switch {
	case ms < 1000:
		return "under a second"
	case ms < 90_000:
		return fmt.Sprintf("%d seconds", (ms+500)/1000)
	case ms < 90*60_000:
		return fmt.Sprintf("%.1f minutes", float64(ms)/60_000)
	}
	return fmt.Sprintf("%.1f hours", float64(ms)/3_600_000)
}

func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return plural(int(n), "byte", "bytes")
}

func mkdir(dir string) error { return os.MkdirAll(dir, 0o700) }

// open reads one backup.
func (e *Engine) open(ctx context.Context, b *Backup, c Copy) (io.ReadCloser, error) {
	if b.Folder != "" {
		return os.Open(filepath.Join(b.Folder, filepath.FromSlash(c.Name)))
	}
	cl, err := e.bucket(ctx, b.Storage)
	if err != nil {
		return nil, err
	}
	r, _, _, err := cl.Get(ctx, c.Name, "")
	return r, err
}
