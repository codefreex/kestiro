// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"text/template"
	"text/template/parse"
	"time"

	"github.com/codefreex/kestiro/pkg/safeyaml"
	"go.yaml.in/yaml/v3"
)

// A Helm chart is a set of templates, so its files say little by themselves.
// Kestiro fills them in with the chart's own default values, as helm template
// does, and checks the result. Nothing is run and nothing is fetched. A
// template that needs values without a default is checked for what it does say.

type helmChart struct {
	dir     string // "" for the project folder
	meta    map[string]any
	values  map[string]any
	partial []string // helpers and the templates of charts inside this one
	files   []string // templates that give Kubernetes objects
	valuesF string
	parent  *helmChart
	name    string
}

type helmCharts struct {
	list []*helmChart
	dirs map[string]bool // template folders
}

func (h *helmCharts) owns(rel string) bool {
	for d := range h.dirs {
		if strings.HasPrefix(rel, d) {
			return true
		}
	}
	return false
}

func under(dir, rel string) (string, bool) {
	if dir == "" {
		return rel, true
	}
	return strings.CutPrefix(rel, dir+"/")
}

func findCharts(rc *runCtx) *helmCharts {
	h := &helmCharts{dirs: map[string]bool{}}
	byDir := map[string]*helmChart{}
	for _, f := range rc.files {
		if f.Name() != "Chart.yaml" || f.Test {
			continue
		}
		b, err := rc.src.text(f.Rel)
		if err != nil {
			continue
		}
		c := &helmChart{dir: strings.TrimSuffix(path.Dir(f.Rel), "."), meta: map[string]any{}, values: map[string]any{}}
		if safeyaml.Unmarshal(b, &c.meta) != nil {
			continue
		}
		c.name, _ = c.meta["name"].(string)
		if c.name == "" {
			c.name = path.Base(c.dir)
		}
		h.list, byDir[c.dir] = append(h.list, c), c
		h.dirs[strings.TrimPrefix(c.dir+"/templates/", "/")] = true
	}
	if len(h.list) == 0 {
		return h
	}
	for _, c := range h.list {
		if up := path.Dir(c.dir); path.Base(up) == "charts" {
			c.parent = byDir[strings.TrimSuffix(path.Dir(up), ".")]
		}
		c.valuesF = path.Join(c.dir, "values.yaml")
		if b, err := rc.src.text(c.valuesF); err == nil {
			_ = safeyaml.Unmarshal(b, &c.values)
		}
		if c.values == nil {
			c.values = map[string]any{}
		}
		for _, f := range rc.files {
			in, ok := under(c.dir, f.Rel)
			if !ok {
				continue
			}
			base := f.Name()
			own := strings.HasPrefix(in, "templates/") && !strings.HasPrefix(in, "templates/tests/")
			switch {
			case strings.HasSuffix(base, ".tpl") && (own || strings.HasPrefix(in, "charts/")), strings.HasPrefix(base, "_") && strings.HasPrefix(in, "charts/"):
				c.partial = append(c.partial, f.Rel)
			case own && (strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".json")):
				if strings.HasPrefix(base, "_") {
					c.partial = append(c.partial, f.Rel)
				} else {
					c.files = append(c.files, f.Rel)
				}
			}
		}
	}
	return h
}

func (h *helmCharts) hits(rc *runCtx) []Hit {
	var out []Hit
	unfilled := 0
	for _, c := range h.list {
		vals := c.values
		if c.parent != nil {
			if over, ok := c.parent.values[c.name].(map[string]any); ok {
				vals = mergeValues(over, vals)
			}
			if g, ok := c.parent.values["global"].(map[string]any); ok {
				vals = mergeValues(map[string]any{"global": g}, vals)
			}
		}
		ctx, cancel := context.WithTimeout(rc.ctx, 20*time.Second)
		r := newHelmRender(ctx, rc, c, vals)
		valuesText := ""
		if b, err := rc.src.text(c.valuesF); err == nil {
			valuesText = string(b)
		}
		for _, f := range c.files {
			b, err := rc.src.text(f)
			if err != nil {
				continue
			}
			src := string(b)
			text, err := r.file(f)
			mode := k8sRendered
			if err != nil {
				text, mode = withoutActions(src), k8sPatch
				unfilled++
			}
			if !strings.Contains(text, "kind:") && !strings.Contains(text, `"kind"`) {
				continue
			}
			out = append(out, k8sDocs(yamlDocs(text), renderedPlace(f, src, text, c.valuesF, valuesText), mode)...)
		}
		cancel()
	}
	if unfilled > 0 {
		rc.note("%d Helm templates need values that have no default, so only their fixed parts were checked. Scan the output of helm template to check them fully.", unfilled)
	}
	return out
}

// renderedPlace finds the line of the template, or of values.yaml, that a
// line of the filled-in text comes from.
func renderedPlace(rel, src, rendered, valuesRel, valuesText string) place {
	ren, from, vals := strings.Split(rendered, "\n"), strings.Split(src, "\n"), strings.Split(valuesText, "\n")
	bare := func(l string) string { return strings.TrimPrefix(strings.TrimSpace(l), "- ") }
	find := func(lines []string, ok func(string) bool) int {
		for i, l := range lines {
			if ok(bare(l)) {
				return i + 1
			}
		}
		return 0
	}
	return func(n *yaml.Node) (string, int, string) {
		t := bare(lineAt(ren, n.Line))
		if t == "" {
			return rel, 1, lineAt(from, 1)
		}
		same := func(l string) bool { return l == t }
		if i := find(from, same); i > 0 {
			return rel, i, from[i-1]
		}
		if i := find(vals, same); i > 0 {
			return valuesRel, i, vals[i-1]
		}
		if key, _, ok := strings.Cut(t, ":"); ok && key != "" {
			has := func(l string) bool { return strings.HasPrefix(l, key+":") }
			if i := find(from, has); i > 0 {
				return rel, i, from[i-1]
			}
			if i := find(vals, has); i > 0 {
				return valuesRel, i, vals[i-1]
			}
		}
		return rel, 1, lineAt(from, 1)
	}
}

var helmActionRe = regexp.MustCompile(`(?s)\{\{.*?\}\}`)

// withoutActions drops the parts of a template that depend on values. Lines
// keep their numbers.
func withoutActions(src string) string {
	src = helmActionRe.ReplaceAllStringFunc(src, func(a string) string { return "\x00" + strings.Repeat("\n", strings.Count(a, "\n")) })
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if strings.Trim(l, " \t\r\x00-") == "" && strings.Contains(l, "\x00") {
			lines[i] = ""
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok && strings.Contains(v, "\x00") && !strings.Contains(k, "\x00") {
			lines[i] = k + ": \"${value}\"" // unknown value
			continue
		}
		lines[i] = strings.ReplaceAll(l, "\x00", "x")
	}
	return strings.Join(lines, "\n")
}

// mergeValues lays over on top of base.
func mergeValues(over, base map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(over))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if a, ok := v.(map[string]any); ok {
			if b, ok := out[k].(map[string]any); ok {
				out[k] = mergeValues(a, b)
				continue
			}
		}
		out[k] = v
	}
	return out
}

// helmRender fills in the templates of one chart.
type helmRender struct {
	ctx   context.Context
	set   *template.Template
	root  map[string]any
	depth int
	calls int
	bad   map[string]error
}

const (
	helmMaxOutput = 4 << 20
	helmMaxCalls  = 400000
	helmMaxDepth  = 60
	helmMaxLoop   = 1000
)

var errHelmLimit = errors.New("the template does too much work")

func newHelmRender(ctx context.Context, rc *runCtx, c *helmChart, vals map[string]any) *helmRender {
	r := &helmRender{ctx: ctx, bad: map[string]error{}}
	r.set = template.New("helm").Option("missingkey=zero")
	funcs := helmFuncs(r)
	for name, f := range funcs { // count the work of every call
		funcs[name] = counted(r, f)
	}
	r.set.Funcs(funcs)
	chart := map[string]any{}
	for k, v := range c.meta {
		chart[strings.ToUpper(k[:min(1, len(k))])+k[min(1, len(k)):]] = v
	}
	chart["Name"] = c.name
	r.root = map[string]any{
		"Values":       vals,
		"Chart":        chart,
		"Release":      map[string]any{"Name": "release-name", "Namespace": "default", "Service": "Helm", "IsInstall": true, "IsUpgrade": false, "Revision": 1},
		"Capabilities": helmCapabilities{KubeVersion: helmKube{Version: "v1.33.0", Major: "1", Minor: "33", GitVersion: "v1.33.0"}, HelmVersion: helmKube{Version: "v3.18.0"}},
		"Files":        helmFiles{rc: rc, dir: c.dir},
		"Subcharts":    map[string]any{},
	}
	for _, f := range append(append([]string{}, c.partial...), c.files...) {
		b, err := rc.src.text(f)
		if err != nil {
			r.bad[f] = err
			continue
		}
		// Each file is tried apart first, so one that cannot be read does
		// not stop the others.
		text := string(b)
		if _, err := parse.Parse(f, text, "", "", map[string]any(funcs), helmBuiltins); err != nil {
			r.bad[f] = err
			continue
		}
		if _, err := r.set.New(f).Parse(text); err != nil {
			r.bad[f] = err
		}
	}
	return r
}

var helmBuiltins = map[string]any{"and": 1, "or": 1, "not": 1, "call": 1, "html": 1, "index": 1, "slice": 1, "js": 1, "len": 1, "print": 1, "printf": 1, "println": 1, "urlquery": 1, "eq": 1, "ne": 1, "lt": 1, "le": 1, "gt": 1, "ge": 1}

type limitWriter struct {
	b   *bytes.Buffer
	ctx context.Context
}

func (w limitWriter) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > helmMaxOutput || w.ctx.Err() != nil {
		return 0, errHelmLimit
	}
	return w.b.Write(p)
}

func (r *helmRender) file(rel string) (string, error) {
	if err := r.bad[rel]; err != nil {
		return "", err
	}
	data := map[string]any{"Template": map[string]any{"Name": rel, "BasePath": path.Dir(rel)}}
	for k, v := range r.root {
		data[k] = v
	}
	return r.exec(r.set, rel, data)
}

// exec runs one template. A loop over long lists that calls nothing cannot
// be stopped from outside, so it is left behind when the time is up.
func (r *helmRender) exec(set *template.Template, name string, data any) (string, error) {
	type answer struct {
		text string
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		var b bytes.Buffer
		defer func() {
			if p := recover(); p != nil {
				done <- answer{err: fmt.Errorf("template failed: %v", p)}
			}
		}()
		err := set.ExecuteTemplate(limitWriter{&b, r.ctx}, name, data)
		done <- answer{strings.ReplaceAll(b.String(), "<no value>", ""), err}
	}()
	select {
	case a := <-done:
		return a.text, a.err
	case <-r.ctx.Done():
		return "", errHelmLimit
	}
}

func (r *helmRender) include(name string, data any) (string, error) {
	if r.depth++; r.depth > helmMaxDepth {
		r.depth--
		return "", errHelmLimit
	}
	defer func() { r.depth-- }()
	var b bytes.Buffer
	err := r.set.ExecuteTemplate(limitWriter{&b, r.ctx}, name, data)
	return strings.ReplaceAll(b.String(), "<no value>", ""), err
}

func (r *helmRender) tpl(text string, data any) (string, error) {
	if r.depth++; r.depth > helmMaxDepth {
		r.depth--
		return "", errHelmLimit
	}
	defer func() { r.depth-- }()
	set, err := r.set.Clone()
	if err != nil {
		return "", err
	}
	t, err := set.New("tpl").Parse(text)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	err = t.Execute(limitWriter{&b, r.ctx}, data)
	return strings.ReplaceAll(b.String(), "<no value>", ""), err
}

type helmKube struct{ Version, Major, Minor, GitVersion string }

// String lets a template print .Capabilities.KubeVersion.
func (k helmKube) String() string { return k.Version }

type helmCapabilities struct {
	KubeVersion, HelmVersion helmKube
	APIVersions              helmAPIs
}

type helmAPIs struct{}

var helmKnownAPIs = regexp.MustCompile(`^(?:v1|apps/v1|batch/v1|networking\.k8s\.io/v1|policy/v1|autoscaling/v[12]|rbac\.authorization\.k8s\.io/v1|storage\.k8s\.io/v1|apiextensions\.k8s\.io/v1|admissionregistration\.k8s\.io/v1)(?:/\w+)?$`)

// Has says whether a current cluster knows an API.
func (helmAPIs) Has(v string) bool { return helmKnownAPIs.MatchString(v) }

type helmFiles struct {
	rc  *runCtx
	dir string
}

// Get reads a file of the chart.
func (f helmFiles) Get(name string) string {
	rel := path.Join(f.dir, path.Clean("/" + name)[1:])
	b, err := f.rc.src.text(rel)
	if err != nil {
		return ""
	}
	return string(b)
}

// GetBytes is Get as bytes.
func (f helmFiles) GetBytes(name string) []byte { return []byte(f.Get(name)) }

// Lines splits a file of the chart.
func (f helmFiles) Lines(name string) []string { return strings.Split(f.Get(name), "\n") }

// Glob lists files of the chart that match a pattern.
func (f helmFiles) Glob(pattern string) helmGlob {
	out := helmGlob{}
	pattern = strings.ReplaceAll(pattern, "**", "*")
	for _, x := range f.rc.files {
		if in, ok := under(f.dir, x.Rel); ok && !strings.HasPrefix(in, "templates/") && len(out) < 200 {
			if m, _ := path.Match(pattern, in); m {
				out[in] = []byte(f.Get(in))
			}
		}
	}
	return out
}

type helmGlob map[string][]byte

// Get reads one of the files.
func (g helmGlob) Get(name string) string { return string(g[name]) }

func (g helmGlob) yaml(enc func([]byte) string) string {
	var names []string
	for n := range g {
		names = append(names, n)
	}
	sort.Strings(names)
	m := yaml.Node{Kind: yaml.MappingNode}
	for _, n := range names {
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: path.Base(n)}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: enc(g[n])})
	}
	b, err := yaml.Marshal(&m)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(string(b), "\n")
}

// AsConfig gives the files as the data of a ConfigMap.
func (g helmGlob) AsConfig() string { return g.yaml(func(b []byte) string { return string(b) }) }

// AsSecrets gives the files as the data of a Secret.
func (g helmGlob) AsSecrets() string { return g.yaml(b64) }
