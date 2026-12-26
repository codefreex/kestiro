// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package usage sends anonymous usage data, and only when a person turned it
// on (CLI-004). It is off after a fresh install, and while it is off nothing
// is recorded and no request is made. `kestiro usage-data show` prints
// exactly the bytes that would be sent.
//
// What is sent: the command name ("scan", never its arguments), its exit
// code, how long it took in five coarse steps, the day, the Kestiro version,
// the operating system and processor, and a random id made when a person
// turned it on (deleted when they turn it off). Never sent: arguments, file
// or project names, findings, code, addresses, account or machine names.
package usage

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	// DefaultURL receives usage data.
	DefaultURL = "https://api.kestiro.io/api/v1/usage-data"
	// EnvURL sends usage data somewhere else (your own server, tests).
	EnvURL = "KESTIRO_USAGE_DATA_URL"
	// EnvDoNotTrack turns usage data off for every program that honours it
	// (https://consoledonottrack.com).
	EnvDoNotTrack = "DO_NOT_TRACK"

	fileName  = "usage-data.json"
	maxEvents = 200
	sendEvery = 24 * time.Hour
	timeout   = 1500 * time.Millisecond
)

// Event is one command that ran.
type Event struct {
	Command  string `json:"command"`
	ExitCode int    `json:"exit_code"`
	Duration string `json:"duration"`
	Day      string `json:"day"`
}

// Report is exactly what is sent.
type Report struct {
	Format    int     `json:"format"`
	InstallID string  `json:"install_id"`
	Version   string  `json:"version"`
	OS        string  `json:"os"`
	Arch      string  `json:"arch"`
	Events    []Event `json:"events"`
}

// state is the local file. It exists only while usage data is on.
type state struct {
	InstallID string    `json:"install_id"`
	Events    []Event   `json:"events"`
	LastTry   time.Time `json:"last_try"`
	LastSent  time.Time `json:"last_sent"`
}

// Client records and sends usage data.
type Client struct {
	// Home is the Kestiro folder.
	Home string
	// On is the person's setting ("telemetry: on").
	On bool
	// Offline is the --offline flag.
	Offline bool
	Getenv  func(string) string
	Now     func() time.Time
	HTTP    *http.Client
}

func (c *Client) getenv(k string) string {
	if c.Getenv != nil {
		return c.Getenv(k)
	}
	return os.Getenv(k)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) path() string { return filepath.Join(c.Home, fileName) }

// Active reports whether data is recorded and sent, and why not.
func (c *Client) Active() (bool, string) {
	if !c.On {
		return false, "usage data is off"
	}
	switch strings.ToLower(strings.TrimSpace(c.getenv(EnvDoNotTrack))) {
	case "", "0", "false", "no":
	default:
		return false, "usage data is off because " + EnvDoNotTrack + " is set"
	}
	if c.Offline {
		return false, "usage data is not sent in offline mode"
	}
	return true, ""
}

// URL is where data goes.
func (c *Client) URL() string {
	if v := strings.TrimSpace(c.getenv(EnvURL)); v != "" {
		return v
	}
	return DefaultURL
}

func (c *Client) load() (state, error) {
	var s state
	b, err := os.ReadFile(c.path())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return state{}, nil // a damaged file only loses counts
	}
	return s, nil
}

func (c *Client) save(s state) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path() + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path())
}

// Start is called when a person turns usage data on. It makes the random id.
func (c *Client) Start() error {
	s, err := c.load()
	if err != nil {
		return err
	}
	if s.InstallID == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		s.InstallID = hex.EncodeToString(b)
		// The first report leaves a day later, so there is time to look at
		// it with `kestiro usage-data show`, and to change your mind.
		s.LastTry = c.now()
	}
	return c.save(s)
}

// Stop is called when a person turns usage data off. The id and everything
// not sent yet are deleted.
func (c *Client) Stop() error {
	err := os.Remove(c.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

var commandRE = regexp.MustCompile(`^[a-z0-9]+(?:[ -][a-z0-9]+)*$`)

// Pending is the report that would be sent now.
func (c *Client) Pending() (Report, error) {
	s, err := c.load()
	if err != nil {
		return Report{}, err
	}
	return report(s), nil
}

func report(s state) Report {
	r := Report{Format: 1, InstallID: s.InstallID, Version: core.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Events: s.Events}
	if r.Events == nil {
		r.Events = []Event{}
	}
	return r
}

// Example is the report for one made-up command, for people deciding.
func Example() Report {
	return Report{Format: 1, InstallID: "(random, made when you turn it on)", Version: core.Version, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Events: []Event{{Command: "scan", ExitCode: 0, Duration: "1-10s", Day: "2026-12-23"}}}
}

// Record notes that a command ran and, at most once a day, sends what was
// noted. Problems are never shown to the person and never change the exit
// code; the wait is at most 1.5 seconds.
func (c *Client) Record(ctx context.Context, command string, exitCode int, took time.Duration) {
	if on, _ := c.Active(); !on {
		return
	}
	command = strings.TrimPrefix(command, "kestiro ")
	if !commandRE.MatchString(command) || len(command) > 80 {
		return
	}
	s, err := c.load()
	if err != nil || s.InstallID == "" {
		return // turned on by editing the file: `usage-data on` makes the id
	}
	s.Events = append(s.Events, Event{Command: command, ExitCode: exitCode, Duration: Bucket(took), Day: c.now().UTC().Format("2006-01-02")})
	if len(s.Events) > maxEvents {
		s.Events = s.Events[len(s.Events)-maxEvents:]
	}
	due := c.now().Sub(s.LastTry) >= sendEvery
	if due {
		s.LastTry = c.now()
	}
	if err := c.save(s); err != nil || !due {
		return
	}
	_ = c.Send(ctx)
}

// Send sends the pending report now and clears it.
func (c *Client) Send(ctx context.Context) error {
	if on, why := c.Active(); !on {
		return core.Refused("%s. Nothing was sent", why)
	}
	s, err := c.load()
	if err != nil {
		return err
	}
	if len(s.Events) == 0 {
		return nil
	}
	if err := checkURL(c.URL()); err != nil {
		return core.Usage("%v", err)
	}
	body, err := json.Marshal(report(s))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kestiro/"+core.Version)
	client := http.Client{}
	if c.HTTP != nil {
		client = *c.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("send usage data: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("send usage data: the server answered HTTP %d", resp.StatusCode)
	}
	// Keep what another kestiro process noted meanwhile.
	now, err := c.load()
	if err != nil {
		return err
	}
	if len(now.Events) >= len(s.Events) {
		now.Events = now.Events[len(s.Events):]
	}
	now.LastSent = c.now()
	return c.save(now)
}

// LastSent is when data was last sent (zero: never).
func (c *Client) LastSent() time.Time {
	s, _ := c.load()
	return s.LastSent
}

// Bucket makes a duration coarse.
func Bucket(d time.Duration) string {
	switch {
	case d < time.Second:
		return "under 1s"
	case d < 10*time.Second:
		return "1-10s"
	case d < time.Minute:
		return "10-60s"
	case d < 10*time.Minute:
		return "1-10m"
	}
	return "over 10m"
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s is not a valid address", EnvURL)
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())) {
		return nil
	}
	return errors.New("usage data is only sent over https")
}
