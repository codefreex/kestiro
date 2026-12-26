// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package validate

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Control is another security tool of the customer, for example an endpoint
// agent or a web application firewall. Kestiro does not talk to it: it reads
// the log the tool writes anyway and looks for the marker of a test. That
// works with every tool that writes a log file.
type Control struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// LogPath is a text or JSON-lines file on this computer.
	LogPath string `json:"log_path"`
	// StoppedWords in the same line mean that the tool stopped the test;
	// without one of them it only noticed it.
	StoppedWords []string  `json:"stopped_words"`
	Tests        []string  `json:"tests"`
	CreatedAt    time.Time `json:"created_at"`
	CreatedBy    string    `json:"created_by,omitempty"`
}

// covers lists the tests the tool should notice.
func (c Control) covers() []string {
	if len(c.Tests) > 0 {
		return c.Tests
	}
	return []string{"server-key-search", "server-miner"}
}

// controlTest reports whether the traces of a test can reach another tool.
func controlTest(t Test) bool {
	return t.Needs == NeedsWeb || t.Needs == NeedsLinux || t.Needs == NeedsControl
}

// AddControl stores another security tool.
func (e *Engine) AddControl(ctx context.Context, c Control) (*Control, error) {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len(c.Name) > 80 || strings.ContainsAny(c.Name, "\r\n") {
		return nil, core.Usage("give the tool a name of at most 80 characters")
	}
	if !filepath.IsAbs(c.LogPath) {
		return nil, core.Usage("give the full path of the log file")
	}
	c.LogPath = filepath.Clean(c.LogPath)
	if _, err := c.place(); err != nil {
		return nil, core.Usage("the log file cannot be read: %v", err)
	}
	for i, w := range c.StoppedWords {
		if c.StoppedWords[i] = strings.TrimSpace(w); c.StoppedWords[i] == "" {
			return nil, core.Usage("a word that means stopped cannot be empty")
		}
	}
	for _, id := range c.Tests {
		if t, ok := Find(id); !ok || !controlTest(t) {
			return nil, core.Usage("%q is not a test that another tool can notice", id)
		}
	}
	have, err := e.Controls(ctx)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(have, func(o Control) bool { return strings.EqualFold(o.Name, c.Name) }) {
		return nil, core.Usage("there is already a tool called %q", c.Name)
	}
	c.ID, c.CreatedAt, c.CreatedBy = core.NewID("tool"), e.now().UTC(), e.Actor
	if c.StoppedWords == nil {
		c.StoppedWords = []string{}
	}
	if c.Tests == nil {
		c.Tests = []string{}
	}
	w, _ := json.Marshal(c.StoppedWords)
	t, _ := json.Marshal(c.Tests)
	if _, err := e.DB.ExecContext(ctx, `INSERT INTO validate_controls(id, name, log_path, stopped_words, tests, created_at, created_by) VALUES(?,?,?,?,?,?,?)`,
		c.ID, c.Name, c.LogPath, string(w), string(t), stamp(c.CreatedAt), c.CreatedBy); err != nil {
		return nil, fmt.Errorf("save the tool: %w", err)
	}
	return &c, nil
}

const controlCols = `id, name, log_path, stopped_words, tests, created_at, created_by`

func scanControl(scan func(...any) error) (Control, error) {
	var c Control
	var w, t, at string
	if err := scan(&c.ID, &c.Name, &c.LogPath, &w, &t, &at, &c.CreatedBy); err != nil {
		return c, err
	}
	c.CreatedAt = readTime(at)
	return c, errors.Join(json.Unmarshal([]byte(w), &c.StoppedWords), json.Unmarshal([]byte(t), &c.Tests))
}

// Controls lists the customer's other security tools.
func (e *Engine) Controls(ctx context.Context) ([]Control, error) {
	rows, err := e.DB.QueryContext(ctx, `SELECT `+controlCols+` FROM validate_controls ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("read the security tools: %w", err)
	}
	defer rows.Close()
	out := []Control{}
	for rows.Next() {
		c, err := scanControl(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("read a security tool: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Control returns one tool.
func (e *Engine) Control(ctx context.Context, id string) (*Control, error) {
	c, err := scanControl(e.DB.QueryRowContext(ctx, `SELECT `+controlCols+` FROM validate_controls WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("security tool %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read a security tool: %w", err)
	}
	return &c, nil
}

// RemoveControl forgets a tool. Its log is not touched.
func (e *Engine) RemoveControl(ctx context.Context, id string) error {
	r, err := e.DB.ExecContext(ctx, `DELETE FROM validate_controls WHERE id = ? OR name = ? COLLATE NOCASE`, id, id)
	if err != nil {
		return fmt.Errorf("remove the tool: %w", err)
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return fmt.Errorf("security tool %s: %w", id, ErrNotFound)
	}
	return nil
}

// logPlace is the end of a log when a test starts.
type logPlace struct{ size int64 }

func (c Control) place() (logPlace, error) {
	st, err := os.Stat(c.LogPath)
	if err != nil {
		return logPlace{}, err
	}
	if !st.Mode().IsRegular() {
		return logPlace{}, fmt.Errorf("%s is not a file", c.LogPath)
	}
	f, err := os.Open(c.LogPath)
	if err != nil {
		return logPlace{}, err
	}
	return logPlace{st.Size()}, f.Close()
}

// maxLogRead bounds what one look reads of a busy log.
const maxLogRead = 64 << 20

// find looks for the marker in what was written after from. The text of the
// log is only searched, never shown or followed.
func (c Control) find(from logPlace, marker string) (line string, stopped bool, err error) {
	f, err := os.Open(c.LogPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil // moved away; the tool makes a new one
	}
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if st.Size() < from.size {
		from.size = 0 // a new file took its place
	}
	if _, err := f.Seek(from.size, io.SeekStart); err != nil {
		return "", false, err
	}
	sc := bufio.NewScanner(io.LimitReader(f, maxLogRead))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		if !strings.Contains(sc.Text(), marker) || strings.Contains(sc.Text(), marker+firstRequest) {
			continue
		}
		line = sc.Text()
		low := strings.ToLower(strings.ReplaceAll(line, marker, ""))
		if slices.ContainsFunc(c.StoppedWords, func(w string) bool { return strings.Contains(low, strings.ToLower(w)) }) {
			return line, true, nil
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return line, false, err
	}
	return line, false, nil
}
