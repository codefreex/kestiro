// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Request is what Kubernetes asks (AdmissionReview v1).
type Request struct {
	UID  string `json:"uid"`
	Kind struct {
		Kind string `json:"kind"`
	} `json:"kind"`
	SubResource string          `json:"subResource"`
	Name        string          `json:"name"`
	Namespace   string          `json:"namespace"`
	Operation   string          `json:"operation"`
	User        User            `json:"userInfo"`
	Object      json.RawMessage `json:"object"`
	Old         json.RawMessage `json:"oldObject"`
	DryRun      bool            `json:"dryRun"`
}

// User is who sent the request.
type User struct {
	Name   string   `json:"username"`
	Groups []string `json:"groups"`
}

// Results of a request.
const (
	Allowed    = "allowed"
	Warned     = "warned"
	WouldBlock = "would_block"
	Blocked    = "blocked"
)

// ImageSeen is one image of a workload and what is known about it.
type ImageSeen struct {
	Image    string   `json:"image"`
	Digest   string   `json:"digest,omitempty"`
	SignedBy []string `json:"signed_by,omitempty"`
}

// Decision is the answer to one request, and one line of the log.
type Decision struct {
	Time      time.Time   `json:"time"`
	Result    string      `json:"result"`
	Mode      string      `json:"mode"`
	Namespace string      `json:"namespace"`
	Kind      string      `json:"kind"`
	Name      string      `json:"name"`
	User      string      `json:"user"`
	Operation string      `json:"operation"`
	Problems  []Problem   `json:"problems,omitempty"`
	Images    []ImageSeen `json:"images,omitempty"`
	TookMS    int64       `json:"took_ms"`
}

// Controller decides about requests.
type Controller struct {
	Registry  *Registry
	Trust     *TrustRoot
	Exploited *Exploited // nil leaves this check out
	Now       func() time.Time

	policy atomic.Pointer[Policy]
	mu     sync.Mutex
	signed map[string]signedResult
}

type signedResult struct {
	by    []string
	err   error
	until time.Time
	p     *Policy
}

// SetPolicy puts a policy in force.
func (c *Controller) SetPolicy(p *Policy) { c.policy.Store(p) }

func (c *Controller) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

type meta struct {
	Metadata struct {
		Name         string            `json:"name"`
		GenerateName string            `json:"generateName"`
		Namespace    string            `json:"namespace"`
		Labels       map[string]string `json:"labels"`
		Owners       []struct {
			Kind       string `json:"kind"`
			Name       string `json:"name"`
			Controller bool   `json:"controller"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
}

var jobNumber = regexp.MustCompile(`-\d+$`)

// app is the name of the workload as its owner knows it: the pods of the
// Deployment web are named web-7d4b9c-x2x5k.
func (m *meta) app() (name string, owned bool) {
	for _, o := range m.Metadata.Owners {
		if !o.Controller {
			continue
		}
		n := o.Name
		switch o.Kind {
		case "ReplicaSet":
			n = strings.TrimSuffix(n, "-"+m.Metadata.Labels["pod-template-hash"])
		case "Job":
			n = jobNumber.ReplaceAllString(n, "")
		}
		return n, true
	}
	if m.Metadata.Name != "" {
		return m.Metadata.Name, false
	}
	return strings.TrimSuffix(m.Metadata.GenerateName, "-"), false
}

// builtIn are the parts of Kubernetes that make pods out of workloads.
var builtIn = []string{"replicaset-controller", "deployment-controller", "statefulset-controller", "daemon-set-controller", "job-controller", "cronjob-controller", "replication-controller"}

func (u User) builtIn() bool {
	n, ok := strings.CutPrefix(u.Name, "system:serviceaccount:kube-system:")
	return ok && slices.Contains(builtIn, n) || u.Name == "system:kube-controller-manager"
}

// Review decides about a request. closed says that the namespace wants
// workloads blocked when they cannot be checked.
func (c *Controller) Review(ctx context.Context, q *Request, closed bool) Decision {
	start := c.now()
	p := c.policy.Load()
	var m, was meta
	_ = json.Unmarshal(q.Object, &m)
	_ = json.Unmarshal(q.Old, &was)
	name, owned := m.app()
	d := Decision{Time: start.UTC(), Result: Allowed, Namespace: q.Namespace, Kind: q.Kind.Kind, Name: name, User: q.User.Name, Operation: q.Operation}
	if name == "" {
		d.Name = q.Name
	}
	s := p.scope(q.Namespace)
	d.Mode = s.mode
	// A machine reports the pods that it runs from its own folder. Blocking
	// the report would not stop them.
	if s.mode == ModeOff || q.Kind.Kind == "Pod" && slices.Contains(q.User.Groups, "system:nodes") {
		return d
	}
	spec, raw, err := workload(q.Kind.Kind, q.Object)
	if err != nil {
		d.Problems = []Problem{{Rule: "unreadable", Action: unsure(closed), Text: "Kestiro cannot read this workload: " + err.Error(), Unsure: true}}
		return c.finish(d, start)
	}
	var old *podSpec
	if q.Operation == "UPDATE" && len(q.Old) > 0 {
		var before json.RawMessage
		if old, before, err = workload(q.Kind.Kind, q.Old); err == nil && sameJSON(raw, before) {
			return d // only labels, the number of copies or other things changed
		}
	}
	found := c.inspect(ctx, p, spec, old, &d, closed)
	if !(owned && q.User.builtIn()) && !p.mayDeploy(q.Namespace, q.User) {
		found = append(found, Problem{Rule: RuleWho, Text: clip(q.User.Name, 200) + " may not deploy into " + q.Namespace})
	}
	d.Problems = p.judge(s, q.Namespace, name, found, c.now())
	return c.finish(d, start)
}

func unsure(closed bool) string {
	if closed {
		return Block
	}
	return Warn
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// inspect finds everything that breaks a rule. With old, it leaves out what
// was already there before the change.
func (c *Controller) inspect(ctx context.Context, p *Policy, spec, old *podSpec, d *Decision, closed bool) []Problem {
	found := settings(spec)
	var before []string
	if old != nil {
		was := settings(old)
		found = slices.DeleteFunc(found, func(x Problem) bool {
			return slices.ContainsFunc(was, func(w Problem) bool { return w.Rule == x.Rule && w.Text == x.Text })
		})
		before = old.images()
	}
	images := spec.images()
	seen := make([]ImageSeen, len(images))
	parts := make([][]Problem, len(images))
	s := p.scope(d.Namespace)
	var wg sync.WaitGroup
	for i, im := range images {
		seen[i].Image = im
		if slices.Contains(before, im) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			parts[i] = c.image(ctx, p, s, im, &seen[i], closed)
		}()
	}
	wg.Wait()
	d.Images = seen
	return append(found, slices.Concat(parts...)...)
}

// image checks one image.
func (c *Controller) image(ctx context.Context, p *Policy, s scope, image string, seen *ImageSeen, closed bool) []Problem {
	var out []Problem
	on := func(rule string) bool { return s.rules[rule] != Off }
	add := func(x Problem) { x.Image = image; out = append(out, x) }
	r, err := ParseRef(image)
	if err != nil {
		add(Problem{Rule: RuleRegistry, Text: err.Error()})
		return out
	}
	if r.Digest == "" && r.Tag == "latest" && on(RuleLatestTag) {
		add(Problem{Rule: RuleLatestTag, Text: "the image " + image + " has no fixed version"})
	}
	if len(p.Images.Registries) > 0 && !r.fits(p.Images.Registries) {
		add(Problem{Rule: RuleRegistry, Text: "the image " + image + " comes from a place that is not on the list"})
		return out // do not even ask that registry
	}
	var rules []Signed
	if on(RuleSignature) {
		for _, x := range p.Images.Signatures {
			if r.fits(x.Images) {
				rules = append(rules, x)
			}
		}
	}
	byDigest := on(RuleBlockedImage) && slices.ContainsFunc(p.Images.Blocked, func(b BlockedImage) bool { return strings.Contains(b.Image, "sha256:") })
	flaws := on(RuleExploited) && c.Exploited != nil
	if c.Registry != nil && (len(rules) > 0 || byDigest || flaws) {
		digest, err := c.Registry.Resolve(ctx, r)
		seen.Digest = digest
		switch {
		case errors.Is(err, errNotThere) && len(rules) > 0:
			add(Problem{Rule: RuleSignature, Text: "the image " + image + " does not exist in its registry"})
		case err != nil:
			if len(rules) > 0 {
				add(Problem{Rule: RuleSignature, Action: unsure(closed), Text: "the signature of " + image + " could not be checked: " + err.Error(), Unsure: true})
			} else if flaws {
				add(Problem{Rule: RuleExploited, Action: p.Images.NotCheckedYet, Text: "the image " + image + " could not be checked for known exploited flaws: " + err.Error(), Unsure: true})
			}
		default:
			r.Digest = digest
			if len(rules) > 0 {
				by, err := c.checkSignatures(ctx, p, r, digest, rules)
				seen.SignedBy = by
				switch {
				case errors.Is(err, errUnsigned):
					add(Problem{Rule: RuleSignature, Text: "the image " + image + " is not signed by anyone on the list"})
				case err != nil:
					add(Problem{Rule: RuleSignature, Action: unsure(closed), Text: "the signature of " + image + " could not be checked: " + err.Error(), Unsure: true})
				}
			}
			if flaws {
				out = append(out, c.flaws(p, r, image, digest)...)
			}
		}
	}
	if on(RuleBlockedImage) {
		for _, b := range p.Images.Blocked {
			if r.fits([]string{b.Image}) {
				t := "the image " + image + " is blocked"
				if b.Reason != "" {
					t += ": " + b.Reason
				}
				add(Problem{Rule: RuleBlockedImage, Text: t})
				break
			}
		}
	}
	return out
}

func (c *Controller) flaws(p *Policy, r Ref, image, digest string) []Problem {
	res := c.Exploited.Look(r, digest, p.machines())
	switch {
	case res == nil:
		return []Problem{{Rule: RuleExploited, Action: p.Images.NotCheckedYet, Image: image, Unsure: true,
			Text: "the image " + image + " is being checked for known exploited flaws for the first time; try again in a few minutes"}}
	case res.Failed != "":
		return []Problem{{Rule: RuleExploited, Action: p.Images.NotCheckedYet, Image: image, Unsure: true,
			Text: "the image " + image + " could not be checked for known exploited flaws: " + res.Failed}}
	}
	say := func(fs []Flaw, action string) []Problem {
		if len(fs) == 0 {
			return nil
		}
		var l []string
		for _, f := range fs[:min(len(fs), 5)] {
			l = append(l, f.String())
		}
		t := "the image " + image + " has a flaw that attackers use right now: "
		if len(fs) > 1 {
			t = fmt.Sprintf("the image %s has %d flaws that attackers use right now: ", image, len(fs))
		}
		if len(fs) > 5 {
			l = append(l, fmt.Sprintf("and %d more", len(fs)-5))
		}
		return []Problem{{Rule: RuleExploited, Action: action, Image: image, Text: t + strings.Join(l, ", ")}}
	}
	var fixed, open []Flaw
	for _, f := range res.Flaws {
		if f.Fixed != "" {
			fixed = append(fixed, f)
		} else {
			open = append(open, f)
		}
	}
	out := append(say(fixed, ""), say(open, p.Images.WithoutFix)...)
	if len(res.Unread) > 0 {
		out = append(out, Problem{Rule: RuleExploited, Action: p.Images.NotCheckedYet, Image: image, Unsure: true,
			Text: "the image " + image + " could not be checked completely for known exploited flaws: " + strings.Join(res.Unread, "; ")})
	}
	return out
}

// checkSignatures says who signed the image. Every rule needs a signature.
func (c *Controller) checkSignatures(ctx context.Context, p *Policy, r Ref, digest string, rules []Signed) ([]string, error) {
	key := r.Name() + "@" + digest
	c.mu.Lock()
	got, ok := c.signed[key]
	c.mu.Unlock()
	if ok && got.p == p && c.now().Before(got.until) {
		return got.by, got.err
	}
	sigs, serr := c.Registry.signatures(ctx, r, digest)
	var by []string
	var err error
	for i := range rules {
		who := ""
		for j := range sigs {
			if who = sigs[j].signedBy(&rules[i], c.Trust); who != "" {
				break
			}
		}
		if who == "" {
			by, err = nil, errUnsigned
			if serr != nil {
				err = serr
			}
			break
		}
		by = append(by, who)
	}
	keep := 10 * time.Minute
	if err != nil {
		keep = 20 * time.Second
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.signed == nil || len(c.signed) > 10000 {
		c.signed = map[string]signedResult{}
	}
	c.signed[key] = signedResult{by, err, c.now().Add(keep), p}
	return by, err
}

func (p *Policy) mayDeploy(ns string, u User) bool {
	limited := false
	for _, d := range p.Deployers {
		if !match(d.Namespaces, ns) {
			continue
		}
		limited = true
		if match(d.Users, u.Name) || slices.ContainsFunc(u.Groups, func(g string) bool { return match(d.Groups, g) }) {
			return true
		}
		if n, ok := strings.CutPrefix(u.Name, "system:serviceaccount:"); ok && match(d.ServiceAccounts, strings.Replace(n, ":", "/", 1)) {
			return true
		}
	}
	return !limited
}

// judge gives each problem its action and leaves out what is allowed.
func (p *Policy) judge(s scope, ns, name string, found []Problem, now time.Time) []Problem {
	var out []Problem
	for _, x := range found {
		rule := s.rules[x.Rule]
		switch {
		case rule == Off:
			continue
		case x.Action == "" || x.Action == Block && rule == Warn:
			x.Action = rule // a rule that only warns stays that way
		}
		if x.Action == Off || p.allowed(x.Rule, ns, name, x.Image, now) != nil {
			continue
		}
		out = append(out, x)
	}
	return out
}

func (c *Controller) finish(d Decision, start time.Time) Decision {
	for _, p := range d.Problems {
		switch {
		case p.Action == Block && d.Mode == ModeEnforce:
			d.Result = Blocked
		case p.Action == Block && d.Result != Blocked:
			d.Result = WouldBlock
		case d.Result == Allowed:
			d.Result = Warned
		}
	}
	d.TookMS = c.now().Sub(start).Milliseconds()
	return d
}

// CheckNow looks at a workload outside a cluster. The answer is the same as in
// a namespace that blocks. It waits until images are checked.
func (c *Controller) CheckNow(ctx context.Context, kind, namespace string, object json.RawMessage) (Decision, error) {
	p := c.policy.Load()
	var m meta
	if err := json.Unmarshal(object, &m); err != nil {
		return Decision{}, err
	}
	if m.Metadata.Namespace != "" {
		namespace = m.Metadata.Namespace
	}
	name, _ := m.app()
	d := Decision{Time: c.now().UTC(), Result: Allowed, Mode: ModeEnforce, Namespace: namespace, Kind: kind, Name: name}
	spec, _, err := workload(kind, object)
	if err != nil {
		return d, err
	}
	s := p.scope(namespace)
	if c.Registry != nil && c.Exploited != nil && s.rules[RuleExploited] != Off {
		for _, im := range spec.images() {
			if r, err := ParseRef(im); err == nil && (len(p.Images.Registries) == 0 || r.fits(p.Images.Registries)) {
				if d, err := c.Registry.Resolve(ctx, r); err == nil {
					c.Exploited.checkOnce(ctx, r, d, p.machines())
				}
			}
		}
	}
	d.Problems = p.judge(s, namespace, name, c.inspect(ctx, p, spec, nil, &d, false), c.now())
	return c.finish(d, d.Time), nil
}

// Message explains a decision to the person who deploys.
func (d Decision) Message() string {
	var l []string
	for _, p := range d.Problems {
		if p.Action == Block {
			l = append(l, p.Text)
		}
	}
	return "Kestiro blocked this: " + strings.Join(l, "; ")
}

// Warnings are shown to the person who deploys.
func (d Decision) Warnings() []string {
	var out []string
	for _, p := range d.Problems {
		head := "Kestiro: "
		switch {
		case p.Action == Block && d.Mode == ModeEnforce:
			continue // these stand in the message
		case p.Action == Block:
			head = "Kestiro only watches here, but would block this: "
		}
		if len(out) < 10 {
			out = append(out, clip(head+p.Text, 400))
		}
	}
	return out
}

// Pin gives the changes that replace the tags of images with the exact image,
// so that what runs is what was checked.
func (c *Controller) Pin(ctx context.Context, q *Request) []Patch {
	p := c.policy.Load()
	s := p.scope(q.Namespace)
	if s.mode != ModeEnforce || !p.pins() || s.rules[RuleSignature] == Off || q.Kind.Kind != "Pod" || q.Operation != "CREATE" || c.Registry == nil {
		return nil
	}
	spec, _, err := workload(q.Kind.Kind, q.Object)
	if err != nil {
		return nil
	}
	var out []Patch
	for list, cs := range map[string][]container{"initContainers": spec.Init, "containers": spec.Containers} {
		for i, x := range cs {
			r, err := ParseRef(x.Image)
			if err != nil || r.Digest != "" || !slices.ContainsFunc(p.Images.Signatures, func(s Signed) bool { return r.fits(s.Images) }) {
				continue
			}
			if d, err := c.Registry.Resolve(ctx, r); err == nil {
				r.Digest = d
				name := r.String()
				if first, _, ok := strings.Cut(x.Image, "/"); ok && isHost(first) {
					// The cluster looks its sign-in up under the name that was written.
					name = x.Image + "@" + d
				}
				out = append(out, Patch{Op: "replace", Path: fmt.Sprintf("/spec/%s/%d/image", list, i), Value: name})
			}
		}
	}
	return out
}

// Patch is one change to an object (JSON Patch).
type Patch struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value string `json:"value"`
}
