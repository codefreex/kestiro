// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/approvals"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/incident"
	"github.com/codefreex/kestiro/pkg/rewind"
	"github.com/codefreex/kestiro/pkg/rewind/s3"
)

// Watch looks at a folder or at storage for the first signs of mass
// encryption or deletion.
type Watch struct {
	Folder  string `json:"folder"`
	Storage string `json:"storage"`
	Prefix  string `json:"prefix"`
	// Action is what happens at the first signs: alert tells people and asks
	// whether to cut the computer off; hold also stops every agent at once.
	Action string `json:"action"`
	// MinFiles is how many files must turn unreadable within ten minutes;
	// five times as many must disappear.
	MinFiles int `json:"min_files"`
	// Playbook is a response plan, approved beforehand, that runs instead of
	// asking.
	Playbook string `json:"playbook"`
	// Device is this computer's device ID in CrowdStrike, to cut it off
	// after a person agreed.
	Device string `json:"device"`
}

const (
	folderEvery = 10 * time.Second
	bucketEvery = 30 * time.Second
	burstWindow = 10 * time.Minute
	burstQuiet  = 30 * time.Minute
	maxWatched  = 200000
)

// Kinds of burst.
const (
	BurstEncryption = "encryption"
	BurstDeletion   = "deletion"
)

// Event types for response plans.
const (
	EventEncryption = "files.encryption_burst"
	EventDeletion   = "files.deletion_burst"
)

// Burst is many files turning unreadable, or disappearing, in a short time.
type Burst struct {
	Kind string `json:"kind"`
	// Session is the name that holds the changes, to undo them together.
	Session  string    `json:"session"`
	FirstAt  time.Time `json:"first_at"`
	FoundAt  time.Time `json:"found_at"`
	LastAt   time.Time `json:"last_at"`
	Files    int       `json:"files"`
	Of       int       `json:"of"`
	Suffix   string    `json:"suffix,omitempty"`
	Note     string    `json:"note,omitempty"`
	Examples []string  `json:"examples"`
	Place    string    `json:"place"`
	Host     string    `json:"host"`
	Device   string    `json:"device,omitempty"`
	Incident string    `json:"incident_id,omitempty"`
	Approval string    `json:"approval_id,omitempty"`
	// Answered is set when the question was answered, or nobody did in time.
	Answered bool `json:"answered,omitempty"`
	// Recorded is how many of the changes can be undone.
	Recorded int `json:"recorded"`
	// SafeMS and AskedMS are the time from finding it to the copy being safe
	// and to the question whether to cut the computer off.
	SafeMS    int64  `json:"safe_ms"`
	AskedMS   int64  `json:"asked_ms"`
	Steps     []Step `json:"steps"`
	HandledBy string `json:"handled_by,omitempty"`
}

// Step is one thing that was done.
type Step struct {
	What   string    `json:"what"`
	State  string    `json:"state"` // done, asked, failed
	Detail string    `json:"detail"`
	At     time.Time `json:"at"`
}

func (w *Watch) check(ctx context.Context, e *Engine) error {
	if (w.Folder == "") == (w.Storage == "") {
		return core.Usage("say what to watch: one folder or one recorded storage")
	}
	switch w.Action {
	case "":
		w.Action = "alert"
	case "alert", "hold":
	default:
		return core.Usage("the action is alert or hold")
	}
	if w.MinFiles == 0 {
		w.MinFiles = 10
	}
	if w.MinFiles < 3 || w.MinFiles > 10000 {
		return core.Usage("the number of files is 3 to 10000")
	}
	if w.Storage != "" {
		_, err := e.bucket(ctx, w.Storage)
		return err
	}
	abs, err := filepath.Abs(w.Folder)
	if err != nil {
		return err
	}
	w.Folder = abs
	l, err := e.local(ctx)
	if err != nil {
		return err
	}
	// Without earlier copies a warning would come too late to help.
	if _, _, ok, err := l.RecordedFolder(ctx, abs); err != nil {
		return err
	} else if !ok {
		if _, err := l.AddFolder(ctx, abs, 0); err != nil {
			return core.Usage("%v", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- content

// readable are file types whose content is never random without a known start.
var readable = map[string]bool{}

func init() {
	for _, x := range strings.Fields("txt md csv tsv json xml html htm css js ts jsx tsx go py rb php java c h cpp cs rs sh sql yml yaml toml ini conf log svg rtf tex doc docx xls xlsx ppt pptx odt ods odp pdf jpg jpeg png gif webp bmp tif tiff ico mp3 wav flac ogg mp4 mov avi mkv zip gz tgz bz2 7z rar xz sqlite db psd ai eps woff woff2 ttf otf eml msg vcf ics pst dwg dxf") {
		readable["."+x] = true
	}
}

var starts = [][]byte{
	{'7', 'z', 0xbc, 0xaf}, {0xfd, '7', 'z', 'X'}, []byte("BZh"), {0x28, 0xb5, 0x2f, 0xfd}, []byte("SQLite format 3"), {0xff, 0xfb}, {0xff, 0xf3}, {0xff, 0xf2}, {0xff, 0xf1}, {0xff, 0xf9},
	{0xd0, 0xcf, 0x11, 0xe0}, {0x7f, 'E', 'L', 'F'}, []byte("MZ"), {0xca, 0xfe, 0xba, 0xbe}, []byte("PACK"), []byte("DIRC"), {0x78, 0x01}, {0x78, 0x9c}, {0x78, 0xda}, []byte("fLaC"), []byte("8BPS"),
	{0x1a, 0x45, 0xdf, 0xa3}, []byte("II*\x00"), []byte("MM\x00*"), []byte("wOF2"), []byte("PAR1"), []byte("AC10"), {0x04, 0x22, 0x4d, 0x18}, []byte("!BDN"), []byte("age-encryption"), []byte("-----BEGIN"),
}

// scrambled reports whether content looks like noise, as encryption leaves it.
func scrambled(b []byte) bool {
	least := 0.0
	switch n := len(b); {
	case n >= 2048:
		least = 7.85
	case n >= 1024:
		least = 7.7
	case n >= 512:
		least = 7.45
	case n >= 256:
		least = 7.0
	default:
		return false
	}
	for _, s := range starts {
		if bytes.HasPrefix(b, s) {
			return false
		}
	}
	if http.DetectContentType(b) != "application/octet-stream" {
		return false
	}
	var count [256]int
	for _, x := range b {
		count[x]++
	}
	h := 0.0
	for _, c := range count {
		if c > 0 {
			p := float64(c) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return h >= least
}

func headOf(p string) []byte {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, 4096)
	n, _ := io.ReadFull(f, b)
	return b[:n]
}

// looksEncrypted counts files in a folder that should be readable and are not.
func looksEncrypted(ctx context.Context, dir string, most int) (strange, looked int) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if looked >= most || ctx.Err() != nil {
			return filepath.SkipAll
		}
		looked++
		// In a backup a renamed file counts too: photo.jpg.locked.
		if (readable[strings.ToLower(filepath.Ext(p))] || readable[strings.ToLower(filepath.Ext(strings.TrimSuffix(p, filepath.Ext(p))))]) && scrambled(headOf(p)) {
			strange++
		}
		return nil
	})
	return strange, looked
}

var (
	noteName = regexp.MustCompile(`(?i)(read.?me|how.?to|restore|recover|decrypt|unlock|your.?files|ransom|help).*\.(txt|html?|hta|md)$`)
	noteText = regexp.MustCompile(`(?i)(\.onion|bitcoin|monero|tor browser|decryption (key|tool)|(files|data) (are|have been|were) (all )?(encrypted|locked|stolen)|pay .{0,40}(ransom|decrypt))`)
)

// ------------------------------------------------------------------- state

type fileMark struct {
	Size  int64  `json:"s"`
	Time  int64  `json:"t"`
	Noise bool   `json:"n,omitempty"`
	Tag   string `json:"e,omitempty"`
}

type sign struct {
	Name string    `json:"name"`
	Was  string    `json:"was,omitempty"`
	At   time.Time `json:"at"`
	mark fileMark
}

type watchState struct {
	Files  map[string]fileMark `json:"files"`
	Seen   time.Time           `json:"seen"`
	noisy  []sign              // files that turned into noise
	loose  []sign              // new noise without an original yet
	gone   []sign
	note   string
	next   time.Time
	run    *Run
	burst  *Burst
	broken string
}

func (e *Engine) statePath(it Item) string {
	return filepath.Join(e.Home, "readiness", "watch-"+it.ID+".json.gz")
}

func (e *Engine) stateOf(it Item) *watchState {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.watched[it.ID]; s != nil {
		return s
	}
	s := &watchState{}
	if f, err := os.Open(e.statePath(it)); err == nil {
		if z, err := gzip.NewReader(f); err == nil {
			_ = json.NewDecoder(z).Decode(s)
		}
		f.Close()
	}
	if e.watched == nil {
		e.watched = map[string]*watchState{}
	}
	e.watched[it.ID] = s
	return s
}

func (e *Engine) keepState(it Item, s *watchState) {
	if mkdir(filepath.Join(e.Home, "readiness")) != nil {
		return
	}
	p := e.statePath(it)
	f, err := os.OpenFile(p+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	z, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
	err = json.NewEncoder(z).Encode(s)
	if err == nil {
		err = z.Close()
	}
	if cerr := f.Close(); err == nil && cerr == nil {
		_ = os.Rename(p+".new", p)
	}
}

// LookAll looks at everything that is watched and due. done is told about
// each burst that was found, and about places that cannot be read.
func (e *Engine) LookAll(ctx context.Context, done func(Item, *Burst, error)) error {
	rows, err := e.DB.QueryContext(ctx, itemColumns+` WHERE kind = ? ORDER BY name`, string(KindWatch))
	if err != nil {
		return err
	}
	var items []Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			rows.Close()
			return err
		}
		items = append(items, it)
	}
	rows.Close()
	for _, it := range items {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err := e.fill(ctx, &it); err != nil {
			return err
		}
		if err := e.follow(ctx, it); err != nil && done != nil {
			done(it, nil, err)
		}
		s := e.stateOf(it)
		if e.now().Before(s.next) || e.Offline && elsewhere(it) {
			continue
		}
		b, err := e.Look(ctx, it)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		e.saw(it, s, err)
		if done != nil && (b != nil || err != nil && err.Error() != s.broken) {
			done(it, b, err)
		}
		s.broken = ""
		if err != nil {
			s.broken = err.Error()
		}
	}
	return nil
}

// Looked is the newest look at a watched place.
type Looked struct {
	At    time.Time
	Files int
	// Problem says why the place cannot be read.
	Problem string
}

func (e *Engine) saw(it Item, s *watchState, err error) {
	l := Looked{At: e.now(), Files: len(s.Files)}
	if err != nil {
		l.Problem = sentence(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.looked == nil {
		e.looked = map[string]Looked{}
	}
	e.looked[it.ID] = l
}

// Looked tells when this program last looked at a watched place; ok is false
// when it did not yet.
func (e *Engine) Looked(id string) (Looked, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, ok := e.looked[id]
	return l, ok
}

// Look looks at a watched place once. It returns a burst when this look
// found a new one.
func (e *Engine) Look(ctx context.Context, it Item) (*Burst, error) {
	if !e.lock(it.ID) {
		return nil, nil
	}
	defer e.unlock(it.ID)
	c, err := parseConfig(it.Kind, it.Config)
	if err != nil {
		return nil, err
	}
	w, ok := c.(*Watch)
	if !ok {
		return nil, core.Usage("%s is not an early warning", it.Name)
	}
	s := e.stateOf(it)
	wait := folderEvery
	if w.Storage != "" {
		wait = bucketEvery
	}
	begin := e.now()
	defer func() {
		// A place that takes long to look at is not looked at all the time.
		s.next = begin.Add(max(wait, 3*e.now().Sub(begin)))
	}()
	var now map[string]fileMark
	var head func(string) []byte
	if w.Folder != "" {
		now, err = walkMarks(ctx, w.Folder)
		head = func(n string) []byte { return headOf(filepath.Join(w.Folder, filepath.FromSlash(n))) }
	} else {
		var cl *s3.Client
		if cl, err = e.bucket(ctx, w.Storage); err == nil {
			now, err = listMarks(ctx, cl, w.Prefix)
			head = func(n string) []byte { return objectHead(ctx, cl, n) }
		}
	}
	if err != nil {
		return nil, err
	}
	first := s.Files == nil
	last := s.Seen
	if last.IsZero() {
		last = begin
	}
	changed := false
	var fresh []string
	for n, m := range now {
		old, was := s.Files[n]
		if was && old.Size == m.Size && old.Time == m.Time && old.Tag == m.Tag {
			m.Noise = old.Noise
			now[n] = m
			continue
		}
		changed = true
		if first {
			// The start: files with a readable name are only opened when
			// they change.
			m.Noise = !readable[strings.ToLower(path.Ext(n))]
			now[n] = m
			continue
		}
		fresh = append(fresh, n)
	}
	sort.Strings(fresh)
	limit := len(fresh)
	if w.Storage != "" {
		limit = min(limit, 300) // each one is read over the network
	}
	for _, n := range fresh[:limit] {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		m := now[n]
		b := head(n)
		m.Noise = scrambled(b)
		now[n] = m
		at := time.Unix(0, m.Time).UTC()
		if at.Before(last.Add(-time.Minute)) || at.After(begin) {
			at = begin
		}
		if s.note == "" && len(b) < 32<<10 && noteName.MatchString(path.Base(n)) && noteText.Match(b) {
			s.note = n
		}
		if !m.Noise {
			continue
		}
		old, was := s.Files[n]
		switch {
		case was && (!old.Noise || readable[strings.ToLower(path.Ext(n))]):
			s.noisy = append(s.noisy, sign{Name: n, At: at})
		case !was:
			s.loose = append(s.loose, sign{Name: n, At: at, mark: m})
		}
	}
	// What is gone, without what was only moved inside.
	moved := map[fileMark]int{}
	for _, n := range fresh {
		if _, was := s.Files[n]; !was {
			moved[fileMark{Size: now[n].Size, Time: now[n].Time}]++
		}
	}
	for n, m := range s.Files {
		if _, is := now[n]; is {
			continue
		}
		changed = true
		k := fileMark{Size: m.Size, Time: m.Time}
		if m.Size > 0 && moved[k] > 0 && w.Folder != "" {
			moved[k]--
			continue
		}
		s.gone = append(s.gone, sign{Name: n, At: last, mark: m})
	}
	s.pair()
	old := begin.Add(-burstWindow)
	s.noisy, s.loose, s.gone = recent(s.noisy, old), recent(s.loose, old), recent(s.gone, old)
	known := max(len(s.Files), len(now))
	s.Files, s.Seen = now, begin
	if changed || first {
		e.keepState(it, s)
	}
	if first {
		return nil, nil
	}
	need := w.MinFiles
	if s.note != "" {
		need = max(3, need/2)
	}
	var b *Burst
	if len(s.noisy) >= need {
		b = &Burst{Kind: BurstEncryption, Files: len(s.noisy), Of: known, Suffix: commonSuffix(s.noisy), Note: s.note}
		b.fill(s.noisy)
	} else if n := len(s.gone); n >= max(5*w.MinFiles, known/5) {
		b = &Burst{Kind: BurstDeletion, Files: n, Of: known}
		b.fill(s.gone)
	}
	if b == nil {
		// Normal work: keep a copy of it now, so that what comes next can be
		// put back to this very state.
		if changed && w.Folder != "" {
			if l, err := e.local(ctx); err == nil {
				if src, _, ok, err := l.RecordedFolder(ctx, w.Folder); err == nil && ok {
					_, _ = l.LookAtFolder(ctx, src.Name)
				}
			}
		}
		return nil, nil
	}
	b.FoundAt, b.LastAt, b.Place = begin, begin, orElse(w.Folder, w.Storage)
	b.Host, _ = os.Hostname()
	if s.burst != nil && s.burst.Kind == b.Kind && begin.Sub(s.burst.LastAt) < burstQuiet {
		if b.Files > s.burst.Files {
			s.burst.Files, s.burst.LastAt = b.Files, begin
			e.keepBurst(ctx, it, w, s, append(append([]sign{}, s.noisy...), s.gone...))
			_ = e.saveBurst(ctx, it, s)
		}
		return nil, nil
	}
	s.burst = b
	e.respond(ctx, it, w, s)
	return b, nil
}

func recent(l []sign, after time.Time) []sign {
	out := l[:0]
	for _, x := range l {
		if x.At.After(after) {
			out = append(out, x)
		}
	}
	return out
}

// pair finds the original of files that appeared as noise.
func (s *watchState) pair() {
	if len(s.loose) == 0 || len(s.gone) == 0 {
		return
	}
	by := map[string][]int{}
	for i, g := range s.gone {
		by[path.Dir(g.Name)] = append(by[path.Dir(g.Name)], i)
	}
	used := map[int]bool{}
	var rest []sign
	for _, n := range s.loose {
		dir, base := path.Dir(n.Name), path.Base(n.Name)
		hit := -1
		for _, i := range by[dir] {
			was := path.Base(s.gone[i].Name)
			if !used[i] && (strings.HasPrefix(base, was+".") || strings.HasPrefix(base, was+"_") || strings.TrimSuffix(base, path.Ext(base)) == strings.TrimSuffix(was, path.Ext(was))) {
				hit = i
				break
			}
		}
		if hit < 0 {
			for _, i := range by[dir] { // renamed to something new altogether
				if d := n.mark.Size - s.gone[i].mark.Size; !used[i] && !s.gone[i].mark.Noise && d >= 0 && d <= 4096 {
					hit = i
					break
				}
			}
		}
		if hit < 0 {
			rest = append(rest, n)
			continue
		}
		used[hit] = true
		n.Was = s.gone[hit].Name
		s.noisy = append(s.noisy, n)
	}
	s.loose = rest
	left := s.gone[:0:0]
	for i, g := range s.gone {
		if !used[i] {
			left = append(left, g)
		}
	}
	s.gone = left
}

func commonSuffix(l []sign) string {
	n := map[string]int{}
	for _, x := range l {
		if x.Was != "" {
			if rest, ok := strings.CutPrefix(x.Name, x.Was); ok && len(rest) < 40 {
				n[rest]++
			}
		}
	}
	for s, c := range n {
		if c*2 > len(l) {
			return s
		}
	}
	return ""
}

func (b *Burst) fill(l []sign) {
	b.Examples = []string{}
	b.Steps = []Step{}
	for i, x := range l {
		if i < 5 {
			b.Examples = append(b.Examples, orElse(x.Was, x.Name))
		}
		if b.FirstAt.IsZero() || x.At.Before(b.FirstAt) {
			b.FirstAt = x.At
		}
	}
}

func walkMarks(ctx context.Context, root string) (map[string]fileMark, error) {
	out := map[string]fileMark{}
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		if _, perr := os.Stat(filepath.Dir(root)); perr == nil {
			return out, nil // the folder itself was removed
		}
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root {
				return err
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if p != root && rewind.LeftOut(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return nil
		}
		if len(out) >= maxWatched {
			return fmt.Errorf("the folder has more than %d files; watch the folders in it that matter most", maxWatched)
		}
		rel, err := filepath.Rel(root, p)
		if err == nil {
			out[filepath.ToSlash(rel)] = fileMark{Size: st.Size(), Time: st.ModTime().UnixNano()}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("the folder cannot be read: %w", err)
	}
	return out, nil
}

func listMarks(ctx context.Context, c *s3.Client, prefix string) (map[string]fileMark, error) {
	out := map[string]fileMark{}
	err := c.List(ctx, prefix, func(o s3.Object) error {
		if o.Removed || strings.HasSuffix(o.Key, "/") {
			return nil
		}
		if len(out) >= maxWatched {
			return fmt.Errorf("the storage has more than %d objects; choose a part of it", maxWatched)
		}
		out[o.Key] = fileMark{Size: o.Size, Time: o.Modified.UnixNano(), Tag: strings.Trim(o.ETag, `"`)}
		return nil
	})
	return out, err
}

func objectHead(ctx context.Context, c *s3.Client, key string) []byte {
	r, _, _, err := c.Get(ctx, key, "")
	if err != nil {
		return nil
	}
	defer r.Close()
	b := make([]byte, 4096)
	n, _ := io.ReadFull(r, b)
	return b[:n]
}

// ---------------------------------------------------------------- response

func (e *Engine) saveBurst(ctx context.Context, it Item, s *watchState) error {
	b := s.burst
	if s.run == nil || s.run.StartedAt != b.FoundAt {
		s.run = &Run{ItemID: it.ID, What: "burst", StartedAt: b.FoundAt, By: "Kestiro", Status: StatusAttention}
	}
	s.run.FinishedAt = time.Time{}
	s.run.Summary = b.Title()
	return e.saveRun(ctx, s.run, b)
}

// Title says what happened in one line.
func (b *Burst) Title() string {
	if b.Kind == BurstDeletion {
		return fmt.Sprintf("%s disappeared from %s", plural(b.Files, "file", "files"), b.Place)
	}
	return fmt.Sprintf("%s turned unreadable in %s", plural(b.Files, "file", "files"), b.Place)
}

func (b *Burst) step(at time.Time, what, state, detail string) {
	b.Steps = append(b.Steps, Step{What: what, State: state, Detail: detail, At: at})
}

// keepBurst records the changes and puts them under the name of the burst.
func (e *Engine) keepBurst(ctx context.Context, it Item, w *Watch, s *watchState, signs []sign) {
	b := s.burst
	l, err := e.local(ctx)
	if err != nil {
		return
	}
	mine := map[string]bool{}
	for _, x := range signs {
		mine[x.Name] = true
		if x.Was != "" {
			mine[x.Was] = true
		}
	}
	source, inside := w.Storage, ""
	if w.Folder != "" {
		src, rel, ok, err := l.RecordedFolder(ctx, w.Folder)
		if err != nil || !ok {
			b.step(e.now(), "Keep the good copies", "failed", "The folder is not recorded, so there are no earlier copies.")
			return
		}
		source, inside = src.Name, rel
		if _, err := l.LookAtFolder(ctx, source); err != nil {
			b.step(e.now(), "Keep the good copies", "failed", plain(err))
			return
		}
	} else {
		sc, err := l.StoreCapture(ctx, source)
		if err != nil {
			b.step(e.now(), "Keep the good copies", "failed", plain(err))
			return
		}
		conn, err := sc.Src.Connector(e.HTTP)
		if err == nil {
			_, err = sc.Snapshot(ctx, conn, nil)
		}
		if err != nil {
			b.step(e.now(), "Keep the good copies", "failed", plain(err))
			return
		}
	}
	n, err := l.ClaimChanges(ctx, source, b.FirstAt.Add(-time.Minute), b.Session, func(_, id string) bool {
		if inside != "" && inside != "." {
			rel, ok := strings.CutPrefix(id, inside+"/")
			return ok && mine[rel]
		}
		return mine[id]
	})
	if err != nil {
		b.step(e.now(), "Keep the good copies", "failed", plain(err))
		return
	}
	b.Recorded += n
}

func (e *Engine) respond(ctx context.Context, it Item, w *Watch, s *watchState) {
	b := s.burst
	b.Session, b.Device = core.NewID("burst"), w.Device
	since := func() int64 { return e.now().Sub(b.FoundAt).Milliseconds() }
	// Stopping comes first: it takes no time and limits the damage.
	if w.Action == "hold" {
		if e.Stop == nil {
			b.step(e.now(), "Stop all agents", "failed", "Kestiro cannot stop agents from here.")
		} else if err := e.Stop(ctx, b.Title()); err != nil {
			b.step(e.now(), "Stop all agents", "failed", plain(err))
		} else {
			b.step(e.now(), "Stop all agents", "done", "No agent can act until a person lets them go on.")
		}
	}
	before := len(b.Steps)
	e.keepBurst(ctx, it, w, s, append(append([]sign{}, s.noisy...), s.gone...))
	b.SafeMS = since()
	if len(b.Steps) == before {
		b.step(e.now(), "Keep the good copies", "done", fmt.Sprintf("The state from before is kept. %s can be undone together.", plural(b.Recorded, "change", "changes")))
	}
	if e.DB != nil {
		sev, note := core.SevHigh, "Early warning "+it.Name+". For example: "+strings.Join(b.Examples, ", ")+"."
		if b.Kind == BurstEncryption {
			sev = core.SevCritical
			if b.Suffix != "" {
				note += " The files got the ending " + b.Suffix + "."
			}
			if b.Note != "" {
				note += " A message that asks for money was left in " + b.Note + "."
			}
		}
		in, err := incident.New(e.DB).Open(ctx, incident.OpenRequest{Title: b.Title(), Severity: sev, Actor: "Kestiro", Source: "recovery", Note: note})
		if err != nil {
			b.step(e.now(), "Open an incident", "failed", plain(err))
		} else {
			b.Incident = in.ID
			b.step(e.now(), "Open an incident", "done", "Everybody who gets alerts is told.")
		}
	}
	e.cutOff(ctx, it, w, b)
	b.AskedMS = since()
	if err := e.saveBurst(ctx, it, s); err != nil {
		e.say("The early warning could not be saved: %v", err)
	}
}

// Event is the type that response plans can wait for.
func (b *Burst) Event() string {
	if b.Kind == BurstDeletion {
		return EventDeletion
	}
	return EventEncryption
}

// cutOff runs the response plan that was approved beforehand, or asks a
// person whether to take the computer off the network.
func (e *Engine) cutOff(ctx context.Context, it Item, w *Watch, b *Burst) {
	if w.Playbook != "" {
		switch {
		case e.Playbook == nil:
			b.step(e.now(), "Run the plan "+w.Playbook, "failed", "Response plans cannot run from here. Kestiro asks a person instead.")
		default:
			said, err := e.Playbook(ctx, w.Playbook, b)
			if err == nil {
				b.step(e.now(), "Run the plan "+w.Playbook, "done", said)
				return
			}
			b.step(e.now(), "Run the plan "+w.Playbook, "failed", sentence(err)+" Kestiro asks a person instead.")
		}
	}
	if w.Storage != "" {
		b.step(e.now(), "Close the access", "asked", "Take back the key that wrote to the storage: kestiro rotate. The storage itself cannot be cut off.")
		return
	}
	if e.Approvals == nil {
		b.step(e.now(), cutOffStep, "failed", "Kestiro cannot ask for approval from here. Take the computer off the network by hand.")
		return
	}
	rec, err := e.Approvals.Request(ctx, approvals.Request{Source: approvals.SourceRecovery, Kind: "isolate_host", What: "Take " + b.Host + " off the network: " + b.Title(), Target: b.Host, Who: "Kestiro",
		Undo: "Put the computer back on the network", Gate: true, Timeout: time.Hour, Digest: approvals.ActionDigest("isolate_host", b.Host, b.Session),
		Data: map[string]any{"event": b.Event(), "watch": it.Name, "files": b.Files, "session": b.Session, "incident": b.Incident, "examples": b.Examples}})
	if err != nil {
		b.step(e.now(), cutOffStep, "failed", plain(err))
		return
	}
	b.Approval = rec.ID
	b.step(e.now(), cutOffStep, "asked", "Waiting for a person to agree. Without an answer within an hour nothing is done.")
}

// Handled closes a burst: somebody looked at it.
func (e *Engine) Handled(ctx context.Context, ref, by string) (*Run, error) {
	it, err := e.Item(ctx, KindWatch, ref)
	if err != nil {
		return nil, err
	}
	if it.Last == nil || it.Last.Status != StatusAttention {
		return nil, core.Usage("%s has nothing to close", it.Name)
	}
	var b Burst
	if err := json.Unmarshal(it.Last.Result, &b); err != nil {
		return nil, err
	}
	b.HandledBy = by
	b.step(e.now(), "Close the warning", "done", "Looked at by "+by+".")
	r := *it.Last
	r.Status, r.FinishedAt = StatusOK, time.Time{}
	if err := e.saveRun(ctx, &r, &b); err != nil {
		return nil, err
	}
	s := e.stateOf(it)
	s.burst, s.run, s.noisy, s.gone, s.loose, s.note = nil, nil, nil, nil, nil, ""
	return &r, nil
}
