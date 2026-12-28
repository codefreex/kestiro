// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package protection connects the protection layers (IRD-005) to the
// programs that apply them. The command line and the console both use it, so
// a layer has one setting wherever it is changed.
package protection

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/guard/killswitch"
	"github.com/codefreex/kestiro/pkg/guard/policy"
	"github.com/codefreex/kestiro/pkg/hooks"
	"github.com/codefreex/kestiro/pkg/pkgfw"
	"github.com/codefreex/kestiro/pkg/shield"
)

// ReceiverAddr is where libraries inside apps, and log senders, find
// Kestiro on the same computer.
const ReceiverAddr = "127.0.0.1:7415"

// Store reads and changes the layers.
type Store struct {
	DB *sql.DB
	// Home is the Kestiro folder.
	Home  string
	Actor string
}

func (s Store) hooksDir() hooks.Dir {
	return hooks.Dir{Root: filepath.Join(s.Home, "guard", "hooks")}
}

// Choice is one thing a person can select.
type Choice struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Layer is one protection layer with what is set and what is running.
type Layer struct {
	ID        shield.Layer `json:"id"`
	Name      string       `json:"name"`
	About     string       `json:"about"`
	Mode      shield.Mode  `json:"mode"`
	ModeLabel string       `json:"mode_label"`
	Modes     []Choice     `json:"modes"`
	WhenAway  string       `json:"when_away"`
	Away      string       `json:"when_away_label"`
	AwayList  []Choice     `json:"when_away_choices"`
	Start     string       `json:"start"`
	// Note is something a person must know before they change this layer.
	Note    string           `json:"note,omitempty"`
	Running []shield.Running `json:"running"`
}

// Layers returns every layer in the order an attack meets them.
func (s Store) Layers(ctx context.Context) ([]Layer, error) {
	p, err := (&shield.PolicyStore{DB: s.DB}).Load(ctx)
	if err != nil {
		return nil, err
	}
	live, err := (&shield.RunningStore{DB: s.DB}).List(ctx)
	if err != nil {
		return nil, err
	}
	var out []Layer
	for _, id := range shield.Layers {
		info, _ := id.Info()
		set := p.LayerSetting(id)
		l := Layer{ID: id, Name: info.Name, About: info.About, Start: info.Start, Mode: set.Mode, WhenAway: set.WhenAway, Running: []shield.Running{}}
		for _, m := range info.Modes {
			l.Modes = append(l.Modes, Choice{string(m), m.Label()})
		}
		for _, a := range info.Away {
			l.AwayList = append(l.AwayList, Choice{a, shield.AwayLabel(a)})
		}
		if id == shield.LayerAgents {
			// The hooks keep their own mode, because they must work without
			// the database.
			st, err := hooks.LoadState(s.hooksDir())
			if err != nil {
				return nil, fmt.Errorf("read the agent hooks: %w", err)
			}
			l.Mode, l.WhenAway = shield.ModeMonitor, shield.AwayBlockChanges
			if st.Mode == policy.Enforce {
				l.Mode = shield.ModeBlock
			}
			if st.AwayBlockAll {
				l.WhenAway = shield.AwayBlock
			}
			for _, in := range st.Installs {
				l.Running = append(l.Running, shield.Running{Layer: id, Instance: in.Agent, About: in.Agent, StartedAt: in.InstalledAt, SeenAt: time.Now().UTC()})
			}
		}
		for _, r := range live {
			if r.Layer == id {
				l.Running = append(l.Running, r)
			}
		}
		if id == shield.LayerHost {
			l.Note = s.sensorNote()
		}
		l.ModeLabel, l.Away = l.Mode.Label(), shield.AwayLabel(l.WhenAway)
		out = append(out, l)
	}
	return out, nil
}

// sensorUnitDir is a variable for the tests.
var sensorUnitDir = shield.SensorUnitDir

// sensorNote says that the sensor service on this computer uses another
// Kestiro folder than this one. It runs as root, so by default its settings
// and alerts are root's.
func (s Store) sensorNote() string {
	home := shield.SensorServiceHome(sensorUnitDir)
	if home == "" || filepath.Clean(home) == filepath.Clean(s.Home) {
		return ""
	}
	return "The sensor service on this computer keeps its own settings and alerts in " + home + ", so a change made here does not reach it. Change it there with: sudo KESTIRO_HOME=" + home +
		" kestiro runtime layers set host block. To control it from here, run sudo kestiro runtime sensor install --yes --data " + s.Home
}

// SetLayer changes one layer. Empty arguments keep what is set. Programs
// that run pick the change up without a restart.
func (s Store) SetLayer(ctx context.Context, id shield.Layer, mode shield.Mode, whenAway string) error {
	if _, err := (&shield.PolicyStore{DB: s.DB}).Update(ctx, s.Actor, func(p *shield.Policy) error {
		return shield.SetLayer(p, id, mode, whenAway)
	}); err != nil {
		return err
	}
	if id != shield.LayerAgents {
		return nil
	}
	m := &hooks.Manager{Dir: s.hooksDir(), Actor: s.Actor}
	if whenAway != "" {
		if _, err := m.SetAway(whenAway == shield.AwayBlock); err != nil {
			return fmt.Errorf("change the agent hooks: %w", err)
		}
	}
	if mode != "" {
		to := policy.Monitor
		if mode == shield.ModeBlock {
			to = policy.Enforce
		}
		if _, err := m.SetMode(to); err != nil {
			return fmt.Errorf("change the agent hooks: %w", err)
		}
	}
	return nil
}

// App is a connected app, or a source of logs, with what it reported last.
type App struct {
	shield.App
	SeenAt  *time.Time     `json:"seen_at,omitempty"`
	Running bool           `json:"running"`
	Library string         `json:"library,omitempty"`
	Program string         `json:"program,omitempty"`
	Stats   map[string]any `json:"stats,omitempty"`
}

// Apps returns the connected apps and log sources.
func (s Store) Apps(ctx context.Context) ([]App, error) {
	list, err := (&shield.AppStore{DB: s.DB}).List(ctx, false)
	if err != nil {
		return nil, err
	}
	seen, err := (&shield.RunningStore{DB: s.DB}).Since(ctx, 7*24*time.Hour)
	if err != nil {
		return nil, err
	}
	out := make([]App, 0, len(list))
	for _, a := range list {
		v := App{App: a}
		for _, r := range seen {
			if id, _, _ := strings.Cut(r.Instance, "/"); id != a.ID || v.SeenAt != nil && !r.SeenAt.After(*v.SeenAt) {
				continue
			}
			at := r.SeenAt
			v.SeenAt, v.Stats = &at, r.Stats
			v.Running = time.Since(at) < 90*time.Second
			v.Library, _ = r.Stats["library"].(string)
			v.Program, _ = r.Stats["program"].(string)
		}
		out = append(out, v)
	}
	return out, nil
}

// Packages applies the layer's setting to a package policy. failClosed is
// the choice made on the command line, if there was one.
func (s Store) Packages(ctx context.Context, base pkgfw.Policy, failClosed *bool) (pkgfw.Policy, error) {
	p, err := (&shield.PolicyStore{DB: s.DB}).Load(ctx)
	if err != nil {
		return base, err
	}
	set := p.LayerSetting(shield.LayerPackages)
	base.RecordOnly = set.Mode == shield.ModeMonitor
	base.FailOpen = set.WhenAway != shield.AwayBlock
	if failClosed != nil {
		base.FailOpen = !*failClosed
	}
	return base, nil
}

// Instance names this process of a layer.
func Instance() string {
	host, _ := os.Hostname()
	return host + ":" + strconv.Itoa(os.Getpid())
}

// SettingsKey is the key that signs the settings for libraries inside apps.
// It is not the evidence key: every app token names it, so it must stay the
// same when the evidence key is changed.
func (s Store) SettingsKey() (ed25519.PrivateKey, error) {
	sg, err := evidence.LoadOrCreateSigner(filepath.Join(s.Home, "runtime", "keys"))
	if err != nil {
		return nil, fmt.Errorf("open the key for app settings: %w", err)
	}
	return sg.Priv, nil
}

// Receiver connects libraries inside apps and log senders to this
// installation.
type Receiver struct {
	*shield.AppReceiver
	kill *killswitch.Switch
}

// NewReceiver returns a receiver that records into sink.
func (s Store) NewReceiver(ctx context.Context, kill *killswitch.Switch, sink shield.Sink, onError func(error)) (*Receiver, error) {
	key, err := s.SettingsKey()
	if err != nil {
		return nil, err
	}
	r := &Receiver{kill: kill, AppReceiver: &shield.AppReceiver{Policies: &shield.PolicyStore{DB: s.DB}, Rules: &shield.RuleStore{DB: s.DB},
		Apps: &shield.AppStore{DB: s.DB}, Running: &shield.RunningStore{DB: s.DB}, Sink: sink, Key: key, ErrorLog: onError}}
	r.Stops = func() shield.StopState {
		var st shield.StopState
		for _, e := range kill.Active() {
			switch {
			case kill.Everyone(e):
				st.All = true
			case e.Scope == killswitch.ScopeAgent:
				st.Agents = append(st.Agents, e.Target)
			}
		}
		return st
	}
	return r, r.Refresh(ctx)
}

// Serve answers on ln until ctx ends. Stop agents reaches the libraries at
// once.
func (r *Receiver) Serve(ctx context.Context, ln net.Listener, certFile, keyFile string) error {
	events, cancel := r.kill.Subscribe()
	defer cancel()
	wake := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-events:
				if !ok {
					return
				}
				select {
				case wake <- struct{}{}:
				default:
				}
			}
		}
	}()
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); r.Run(run, wake) }()
	defer func() { stop(); <-done }()
	srv := shield.ReceiverServer(ln.Addr().String(), r.Handler())
	go func() { <-ctx.Done(); _ = srv.Close() }()
	var err error
	if certFile != "" {
		err = srv.ServeTLS(ln, certFile, keyFile)
	} else {
		err = srv.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Setup is how to add the library to an app in one language.
type Setup struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Works []string `json:"works_with"`
	// Install is one command per line, run in the folder of the app.
	Install string   `json:"install"`
	Code    string   `json:"code"`
	Watches []string `json:"watches"`
}

// getLibraries fetches the libraries. Only the Go one can be installed by its
// name; the others are in no package registry, and an installed Kestiro does
// not carry them, so they come from the source, put beside the app.
const getLibraries = "git clone --depth 1 https://github.com/codefreex/kestiro ../kestiro\n"

// Setups are the languages with a library.
var Setups = []Setup{
	{ID: "node", Name: "Node.js", Works: []string{"Express", "Fastify", "NestJS", "Next.js", "node:http"},
		Install: getLibraries + "npm install ../kestiro/sdks/node", Code: "node --require @kestiro/protect/register server.js\n# Next.js needs this line in next.config.js as well:\n# module.exports = require('@kestiro/protect/next')({ /* your settings */ })",
		Watches: []string{"sql", "shell", "file", "web", "template", "deserialize"}},
	{ID: "python", Name: "Python", Works: []string{"Django", "Flask", "FastAPI", "any WSGI or ASGI app"},
		Install: getLibraries + "pip install ../kestiro/sdks/python", Code: "import kestiro_protect\nkestiro_protect.protect()  # before your app is imported",
		Watches: []string{"sql", "shell", "file", "web", "template", "deserialize"}},
	{ID: "php", Name: "PHP", Works: []string{"plain PHP", "Laravel", "WordPress"},
		Install: getLibraries + "cp -R ../kestiro/sdks/php /opt/kestiro-php", Code: "; in php.ini, or in .user.ini next to index.php\nauto_prepend_file = /opt/kestiro-php/register.php",
		Watches: []string{"sql", "shell", "file", "web", "template", "deserialize"}},
	{ID: "go", Name: "Go", Works: []string{"net/http and every router built on it", "database/sql"},
		Install: "go get github.com/codefreex/kestiro/sdks/go", Code: "p, err := protect.New(protect.Options{})\ndb, err := p.Open(\"postgres\", dsn, \"postgres\")\nhttp.ListenAndServe(addr, p.Middleware(mux))\n// p.Command, p.ReadFile, p.Transport and p.ParseHTML check the other calls.",
		Watches: []string{"sql", "shell", "file", "web", "template"}},
	{ID: "java", Name: "Java and Kotlin", Works: []string{"Spring Boot", "Servlet apps on Tomcat", "Java 17 or newer"},
		Install: getLibraries + "mvn -f ../kestiro/sdks/java package", Code: "java -javaagent:../kestiro/sdks/java/target/kestiro-protect.jar -jar app.jar",
		Watches: []string{"sql", "shell", "file", "web", "template", "deserialize"}},
	{ID: "dotnet", Name: ".NET", Works: []string{"ASP.NET Core", ".NET 8 or newer"},
		Install: getLibraries + "dotnet add reference ../kestiro/sdks/dotnet/src/Kestiro.Protect", Code: "export ASPNETCORE_HOSTINGSTARTUPASSEMBLIES=Kestiro.Protect\ndotnet run",
		Watches: []string{"sql", "shell", "file", "web", "template", "deserialize"}},
	{ID: "ruby", Name: "Ruby", Works: []string{"Rails", "Sinatra", "any Rack app"},
		Install: getLibraries + "bundle add kestiro-protect --path ../kestiro/sdks/ruby", Code: "# Rails starts it by itself. In any other config.ru:\nrequire \"kestiro/protect\"\nuse Kestiro::Protect::Middleware",
		Watches: []string{"sql", "shell", "file", "web", "template", "deserialize"}},
}

// SetupFor returns the setup of one language.
func SetupFor(id string) (Setup, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	switch id {
	case "nodejs", "node.js", "javascript", "typescript", "js", "ts":
		id = "node"
	case "py", "django", "flask", "fastapi":
		id = "python"
	case "laravel", "wordpress":
		id = "php"
	case "golang":
		id = "go"
	case "kotlin", "spring", "servlet":
		id = "java"
	case ".net", "csharp", "c#", "asp.net", "aspnet":
		id = "dotnet"
	case "rb", "rails", "sinatra", "rack":
		id = "ruby"
	}
	for _, s := range Setups {
		if s.ID == id {
			return s, true
		}
	}
	return Setup{}, false
}
