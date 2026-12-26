// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Kubernetes puts a new image of a Deployment live. For the partial shares it
// runs a small copy of the Deployment with the new image next to it. The copy
// has the same labels, so Services send it its share of the traffic by the
// number of pods. The Deployment itself changes only in the last step.
type Kubernetes struct {
	Context, Namespace, Deployment string
	Container, Image               string
	Port                           string // of the container, for requests; default: from its readiness check
	// Kubectl is the program; default "kubectl".
	Kubectl string
	// PathFromProbe is filled with the path of the readiness check.
	PathFromProbe string

	was    string // the image before
	wasNum int    // replicas before
	port   string
	alone  bool // the copy is gone and the deployment runs the new image
}

const (
	copySuffix   = "-kestiro-new"
	copyLabel    = "kestiro.io/rollout"
	oldImageNote = "kestiro.io/image-before"
)

var kubeName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// Name implements Target.
func (k *Kubernetes) Name() string {
	return fmt.Sprintf("Kubernetes deployment %s in %s", k.Deployment, k.Namespace)
}

func (k *Kubernetes) command(ctx context.Context, args ...string) *exec.Cmd {
	bin := k.Kubectl
	if bin == "" {
		bin = "kubectl"
	}
	var base []string
	if k.Context != "" {
		base = append(base, "--context="+k.Context)
	}
	return exec.CommandContext(ctx, bin, append(append(base, "--namespace="+k.Namespace), args...)...)
}

func (k *Kubernetes) run(ctx context.Context, in []byte, args ...string) ([]byte, error) {
	cmd := k.command(ctx, args...)
	if in != nil {
		cmd.Stdin = bytes.NewReader(in)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("the program kubectl is not installed")
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New(lastLine(errOut.String(), err))
	}
	return out.Bytes(), nil
}

func lastLine(s string, err error) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	return err.Error()
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Ports []struct {
		Name string `json:"name"`
		Port int    `json:"containerPort"`
	} `json:"ports"`
	Ready struct {
		HTTP *struct {
			Path string          `json:"path"`
			Port json.RawMessage `json:"port"`
		} `json:"httpGet"`
	} `json:"readinessProbe"`
}

type deployment struct {
	Metadata struct {
		Annotations map[string]string `json:"annotations"`
		Generation  int64             `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int `json:"replicas"`
		Selector struct {
			Labels map[string]string `json:"matchLabels"`
		} `json:"selector"`
		Template struct {
			Spec struct {
				Containers []container `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		Observed    int64 `json:"observedGeneration"`
		Replicas    int   `json:"replicas"`
		Updated     int   `json:"updatedReplicas"`
		Available   int   `json:"availableReplicas"`
		Unavailable int   `json:"unavailableReplicas"`
	} `json:"status"`
}

func (k *Kubernetes) get(ctx context.Context, name string) (deployment, []byte, error) {
	var d deployment
	b, err := k.run(ctx, nil, "get", "deployment", name, "-o", "json")
	if err != nil {
		return d, nil, err
	}
	return d, b, json.Unmarshal(b, &d)
}

// Versions implements Target. It also reads what the later steps need.
func (k *Kubernetes) Versions(ctx context.Context) (string, string, error) {
	for _, n := range []string{k.Namespace, k.Deployment} {
		if !kubeName.MatchString(n) {
			return "", "", fmt.Errorf("%q is not a Kubernetes name", n)
		}
	}
	if len(k.Deployment+copySuffix) > 253 || k.Image == "" || strings.HasPrefix(k.Image, "-") || strings.ContainsAny(k.Image, " \t\n=") {
		return "", "", errors.New("name the new image, for example registry.example.com/shop:1.5")
	}
	d, _, err := k.get(ctx, k.Deployment)
	if err != nil {
		return "", "", err
	}
	cs := d.Spec.Template.Spec.Containers
	i := slices.IndexFunc(cs, func(c container) bool { return c.Name == k.Container })
	if k.Container == "" {
		if len(cs) != 1 {
			var names []string
			for _, c := range cs {
				names = append(names, c.Name)
			}
			return "", "", fmt.Errorf("the deployment has %d containers, name one with --container: %s", len(cs), strings.Join(names, ", "))
		}
		i = 0
	}
	if i < 0 {
		return "", "", fmt.Errorf("the deployment has no container %q", k.Container)
	}
	if _, _, err := k.get(ctx, k.copy()); err == nil {
		return "", "", fmt.Errorf("another rollout of this deployment has not ended: %s still exists. End it with kestiro rollout undo", k.copy())
	}
	c := cs[i]
	k.Container, k.was, k.wasNum = c.Name, c.Image, 1
	if d.Spec.Replicas != nil {
		k.wasNum = *d.Spec.Replicas
	}
	if k.wasNum == 0 {
		return "", "", errors.New("the deployment runs no pods, so there is nothing to compare with")
	}
	if len(d.Spec.Selector.Labels) == 0 {
		return "", "", errors.New("the deployment has no matchLabels")
	}
	k.port = k.Port
	if h := c.Ready.HTTP; h != nil {
		k.PathFromProbe = h.Path
		if k.port == "" {
			k.port = strings.Trim(string(h.Port), `"`)
			for _, p := range c.Ports {
				if p.Name != "" && p.Name == k.port {
					k.port = strconv.Itoa(p.Port)
				}
			}
		}
	}
	return c.Image, k.Image, nil
}

// Shares implements Target: with few pods, only some shares are possible.
func (k *Kubernetes) Shares(want []int) []int {
	var out []int
	for _, p := range want {
		if p < 100 {
			p = k.share(k.copies(p))
		}
		if len(out) == 0 || p > out[len(out)-1] {
			out = append(out, p)
		}
	}
	return out
}

// copies is how many pods of the new version give at least this share. The
// pods of the old version all keep running, so there is never less capacity.
func (k *Kubernetes) copies(percent int) int {
	return min(k.wasNum, int(math.Ceil(float64(k.wasNum*percent)/float64(100-percent))))
}

func (k *Kubernetes) share(copies int) int {
	return int(math.Round(100 * float64(copies) / float64(copies+k.wasNum)))
}

// Start implements Target: one pod with the new version. It gets a share of
// the traffic as soon as it says that it is ready.
func (k *Kubernetes) Start(context.Context) error { return nil }

func (k *Kubernetes) copy() string { return k.Deployment + copySuffix }

// Shift implements Target.
func (k *Kubernetes) Shift(ctx context.Context, percent int) error {
	if percent < 100 {
		n := 1
		for n < k.wasNum && k.share(n) < percent {
			n++
		}
		if _, _, err := k.get(ctx, k.copy()); err == nil {
			_, err = k.run(ctx, nil, "scale", "deployment", k.copy(), "--replicas="+strconv.Itoa(n))
			return err
		}
		_, raw, err := k.get(ctx, k.Deployment)
		if err != nil {
			return err
		}
		m, err := k.copyOf(raw, n)
		if err != nil {
			return err
		}
		_, err = k.run(ctx, m, "create", "-f", "-")
		return err
	}
	return k.setImage(ctx, k.Image, k.was)
}

// setImage changes the image and leaves a note with the one before, so that
// the way back is known from the cluster too.
func (k *Kubernetes) setImage(ctx context.Context, image, note string) error {
	var noteValue any
	if note != "" {
		noteValue = note
	}
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"annotations": map[string]any{oldImageNote: noteValue}},
		"spec":     map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]string{"name": k.Container, "image": image}}}}},
	})
	if err != nil {
		return err
	}
	_, err = k.run(ctx, nil, "patch", "deployment", k.Deployment, "--type=strategic", "-p", string(patch))
	return err
}

// copyOf makes the small deployment from the real one.
func (k *Kubernetes) copyOf(raw []byte, replicas int) ([]byte, error) {
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	at := func(m map[string]any, path ...string) map[string]any {
		for _, p := range path {
			n, ok := m[p].(map[string]any)
			if !ok {
				n = map[string]any{}
				m[p] = n
			}
			m = n
		}
		return m
	}
	labels := map[string]any{}
	for l, v := range at(d, "metadata", "labels") {
		labels[l] = v
	}
	labels[copyLabel] = "new"
	delete(d, "status")
	d["metadata"] = map[string]any{"name": k.copy(), "namespace": k.Namespace, "labels": labels,
		"annotations": map[string]any{"kestiro.io/copy-of": k.Deployment}}
	spec := at(d, "spec")
	spec["replicas"] = replicas
	at(spec, "selector", "matchLabels")[copyLabel] = "new"
	at(spec, "template", "metadata", "labels")[copyLabel] = "new"
	cs, _ := at(spec, "template", "spec")["containers"].([]any)
	for _, c := range cs {
		if m, ok := c.(map[string]any); ok && m["name"] == k.Container {
			m["image"] = k.Image
			return json.Marshal(d)
		}
	}
	return nil, fmt.Errorf("the deployment has no container %q", k.Container)
}

type pod struct {
	Metadata struct {
		Name     string            `json:"name"`
		Deleting string            `json:"deletionTimestamp"`
		Labels   map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Containers []container `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type    string `json:"type"`
			Status  string `json:"status"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"conditions"`
		Containers []containerStatus `json:"containerStatuses"`
		Init       []containerStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

type containerStatus struct {
	Name     string `json:"name"`
	Restarts int    `json:"restartCount"`
	State    struct {
		Waiting *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"waiting"`
	} `json:"state"`
	Last struct {
		Ended *struct {
			Reason string `json:"reason"`
			Code   int    `json:"exitCode"`
		} `json:"terminated"`
	} `json:"lastState"`
}

func (p pod) ready() bool {
	for _, c := range p.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

func runs(cs []container, name, image string) bool {
	return slices.ContainsFunc(cs, func(c container) bool { return c.Name == name && c.Image == image })
}

// problem says why a pod will not start or does not keep running.
func (p pod) problem() string {
	for _, c := range append(p.Status.Init, p.Status.Containers...) {
		if e := c.Last.Ended; c.Restarts > 0 && e != nil {
			return fmt.Sprintf("the new version crashed (%s, exit code %d) and was started again", e.Reason, e.Code)
		}
		if w := c.State.Waiting; w != nil {
			switch w.Reason {
			case "", "ContainerCreating", "PodInitializing":
			case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull":
				return "the new image could not be loaded (" + w.Reason + ")"
			default:
				return "the new version does not start (" + w.Reason + ")"
			}
		}
	}
	for _, c := range p.Status.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" && c.Reason == "SchedulingGated" {
			return "the pod is held back by the cluster: " + c.Message
		}
	}
	return ""
}

// pods lists the pods that match the deployment, the copy included.
func (k *Kubernetes) pods(ctx context.Context) ([]pod, error) {
	d, _, err := k.get(ctx, k.Deployment)
	if err != nil {
		return nil, err
	}
	var sel []string
	for l, v := range d.Spec.Selector.Labels {
		sel = append(sel, l+"="+v)
	}
	slices.Sort(sel)
	b, err := k.run(ctx, nil, "get", "pods", "-l", strings.Join(sel, ","), "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []pod `json:"items"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list.Items, func(p pod) bool { return p.Metadata.Deleting != "" }), nil
}

// Healthy implements Target.
func (k *Kubernetes) Healthy(ctx context.Context) error {
	d, _, err := k.get(ctx, k.copy())
	if err != nil && !strings.Contains(err.Error(), "NotFound") {
		return ErrNotReady // the cluster did not answer; the requests tell more
	}
	main, _, err := k.get(ctx, k.Deployment)
	if err != nil {
		return ErrNotReady
	}
	last := runs(main.Spec.Template.Spec.Containers, k.Container, k.Image)
	if last {
		d = main
	}
	pods, err := k.pods(ctx)
	if err != nil {
		return ErrNotReady
	}
	for _, p := range pods {
		if runs(p.Spec.Containers, k.Container, k.Image) {
			if why := p.problem(); why != "" {
				return errors.New(why)
			}
		}
	}
	want := 1
	if d.Spec.Replicas != nil {
		want = *d.Spec.Replicas
	}
	switch s := d.Status; {
	case s.Observed < d.Metadata.Generation, s.Updated < want, s.Available < want, last && s.Replicas > want:
		return fmt.Errorf("%w: %d of %d pods run the new version", ErrNotReady, min(s.Updated, s.Available), want)
	}
	if last && !k.alone {
		// All of it runs the new version: the copy is no longer needed.
		if err := k.removeCopy(ctx); err != nil {
			return ErrNotReady
		}
		k.alone = true
	}
	return nil
}

func (k *Kubernetes) removeCopy(ctx context.Context) error {
	_, err := k.run(ctx, nil, "delete", "deployment", k.copy(), "--ignore-not-found", "--wait=false")
	return err
}

// Reach implements Target with a connection to one pod of each version.
func (k *Kubernetes) Reach(ctx context.Context) (old, new *Address, err error) {
	if k.port == "" {
		return nil, nil, nil // nothing says where the app answers
	}
	pods, err := k.pods(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range pods {
		if !p.ready() || k.alone && p.Metadata.Labels[copyLabel] != "" {
			continue
		}
		to := &old
		if runs(p.Spec.Containers, k.Container, k.Image) {
			to = &new
		}
		if *to == nil {
			if *to, err = k.forward(ctx, p.Metadata.Name); err != nil {
				old.close()
				new.close()
				return nil, nil, err
			}
		}
	}
	return old, new, nil
}

func (k *Kubernetes) forward(ctx context.Context, pod string) (*Address, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := k.command(ctx, "port-forward", "--address=127.0.0.1", "pod/"+pod, ":"+k.port)
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	stop := func() { cancel(); _ = cmd.Wait() }
	line := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(out)
		if sc.Scan() {
			line <- sc.Text()
		} else {
			close(line)
		}
		for sc.Scan() {
		}
	}()
	select {
	case l, ok := <-line:
		f := strings.Fields(l) // Forwarding from 127.0.0.1:41233 -> 8080
		if ok && len(f) > 2 && strings.HasPrefix(f[2], "127.0.0.1:") {
			return &Address{URL: "http://" + f[2], Close: stop}, nil
		}
	case <-time.After(20 * time.Second):
	case <-ctx.Done():
	}
	stop()
	return nil, fmt.Errorf("no connection to the pod %s: %s", pod, lastLine(errOut.String(), errors.New("no answer")))
}

// Back implements Target.
func (k *Kubernetes) Back(ctx context.Context) error {
	d, _, err := k.get(ctx, k.Deployment)
	if err != nil {
		return err
	}
	before := k.was
	if before == "" {
		before = d.Metadata.Annotations[oldImageNote]
	}
	now := ""
	for _, c := range d.Spec.Template.Spec.Containers {
		if c.Name == k.Container {
			now = c.Image
		}
	}
	if now != before && now != k.Image && before != "" {
		return fmt.Errorf("%s runs in the meantime, which this rollout did not put there. Nothing was changed", now)
	}
	if now != before {
		if before == "" {
			return errors.New("the image before is not known")
		}
		if err := k.setImage(ctx, before, ""); err != nil {
			return err
		}
		if err := k.settled(ctx, before); err != nil {
			return err
		}
	}
	return k.removeCopy(ctx)
}

// Remember implements Target.
func (k *Kubernetes) Remember() map[string]string {
	return map[string]string{"container": k.Container, "old": k.was}
}

// Recall implements Target.
func (k *Kubernetes) Recall(m map[string]string) { k.Container, k.was = m["container"], m["old"] }

// settled waits until the deployment runs the image everywhere.
func (k *Kubernetes) settled(ctx context.Context, image string) error {
	for {
		d, _, err := k.get(ctx, k.Deployment)
		if err == nil {
			want := 1
			if d.Spec.Replicas != nil {
				want = *d.Spec.Replicas
			}
			if s := d.Status; s.Observed >= d.Metadata.Generation && s.Updated >= want && s.Available >= want && s.Replicas <= want {
				return nil
			}
		}
		if serr := sleep(ctx, time.Second); serr != nil {
			return fmt.Errorf("the pods with %s are not all back yet", image)
		}
	}
}
