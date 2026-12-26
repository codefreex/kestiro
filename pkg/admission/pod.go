// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// These types hold only the parts of a pod that the rules look at.

type podSpec struct {
	HostNetwork bool        `json:"hostNetwork"`
	HostPID     bool        `json:"hostPID"`
	HostIPC     bool        `json:"hostIPC"`
	Security    podSecurity `json:"securityContext"`
	Init        []container `json:"initContainers"`
	Containers  []container `json:"containers"`
	Ephemeral   []container `json:"ephemeralContainers"`
	Volumes     []struct {
		Name     string `json:"name"`
		HostPath *struct {
			Path string `json:"path"`
		} `json:"hostPath"`
		Image *struct {
			Reference string `json:"reference"`
		} `json:"image"`
	} `json:"volumes"`
}

type profile struct {
	Type string `json:"type"`
}

type windowsOptions struct {
	HostProcess *bool `json:"hostProcess"`
}

type selinuxOptions struct {
	Type string `json:"type"`
	User string `json:"user"`
	Role string `json:"role"`
}

type podSecurity struct {
	RunAsUser    *int64          `json:"runAsUser"`
	RunAsNonRoot *bool           `json:"runAsNonRoot"`
	Seccomp      *profile        `json:"seccompProfile"`
	AppArmor     *profile        `json:"appArmorProfile"`
	Windows      *windowsOptions `json:"windowsOptions"`
	SELinux      *selinuxOptions `json:"seLinuxOptions"`
	Sysctls      []struct {
		Name string `json:"name"`
	} `json:"sysctls"`
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Ports []struct {
		HostPort int `json:"hostPort"`
	} `json:"ports"`
	Resources struct {
		Limits map[string]any `json:"limits"`
	} `json:"resources"`
	Security struct {
		Privileged   *bool           `json:"privileged"`
		Escalation   *bool           `json:"allowPrivilegeEscalation"`
		RunAsUser    *int64          `json:"runAsUser"`
		RunAsNonRoot *bool           `json:"runAsNonRoot"`
		ProcMount    string          `json:"procMount"`
		Seccomp      *profile        `json:"seccompProfile"`
		AppArmor     *profile        `json:"appArmorProfile"`
		Windows      *windowsOptions `json:"windowsOptions"`
		SELinux      *selinuxOptions `json:"seLinuxOptions"`
		Capabilities struct {
			Add []string `json:"add"`
		} `json:"capabilities"`
	} `json:"securityContext"`
}

// all lists every container with a word for its kind.
func (s *podSpec) all() []container { return slices.Concat(s.Init, s.Containers, s.Ephemeral) }

// images lists every image once.
func (s *podSpec) images() []string {
	var out []string
	add := func(i string) {
		if i != "" && !slices.Contains(out, i) {
			out = append(out, i)
		}
	}
	for _, c := range s.all() {
		add(c.Image)
	}
	for _, v := range s.Volumes {
		if v.Image != nil {
			add(v.Image.Reference)
		}
	}
	return out
}

var errNoPod = errors.New("there is no pod in it")

// workload finds the pod in an object, also as it was written. kind is the
// kind of the object.
func workload(kind string, object []byte) (*podSpec, json.RawMessage, error) {
	type template struct {
		Template struct {
			Spec json.RawMessage `json:"spec"`
		} `json:"template"`
	}
	var o struct {
		template // PodTemplate
		Spec     struct {
			template
			Job struct {
				Spec template `json:"spec"`
			} `json:"jobTemplate"`
		} `json:"spec"`
	}
	var pod struct {
		Spec json.RawMessage `json:"spec"`
	}
	var err error
	if kind == "Pod" {
		err = json.Unmarshal(object, &pod)
	} else {
		err = json.Unmarshal(object, &o)
	}
	if err != nil {
		return nil, nil, err
	}
	var raw json.RawMessage
	switch kind {
	case "Pod":
		raw = pod.Spec
	case "Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "ReplicationController":
		raw = o.Spec.Template.Spec
	case "PodTemplate":
		raw = o.Template.Spec
	case "CronJob":
		raw = o.Spec.Job.Spec.Template.Spec
	default:
		return nil, nil, fmt.Errorf("objects of the kind %s hold no pod that Kestiro knows", kind)
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil, errNoPod
	}
	spec := &podSpec{}
	if err := json.Unmarshal(raw, spec); err != nil {
		return nil, nil, err
	}
	return spec, raw, nil
}

// Problem is one broken rule.
type Problem struct {
	Rule   string `json:"rule"`
	Action string `json:"action"` // block or warn
	Text   string `json:"text"`
	Image  string `json:"image,omitempty"`
	// Unsure means that Kestiro could not check, for example because the
	// registry did not answer.
	Unsure bool `json:"unsure,omitempty"`
}

// usual are the rights that containers have anyway or that do no harm.
var usual = []string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}

// safeSysctls are the kernel settings that stay inside the pod.
var safeSysctls = []string{"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start", "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range",
	"net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes"}

func yes(b *bool) bool { return b != nil && *b }

// settings checks everything that needs no look outside.
func settings(s *podSpec) []Problem {
	var out []Problem
	add := func(rule, f string, a ...any) { out = append(out, Problem{Rule: rule, Text: fmt.Sprintf(f, a...)}) }
	if s.HostNetwork {
		add(RuleHostAccess, "it uses the network of the machine (hostNetwork)")
	}
	if s.HostPID {
		add(RuleHostAccess, "it sees all programs on the machine (hostPID)")
	}
	if s.HostIPC {
		add(RuleHostAccess, "it shares memory with programs on the machine (hostIPC)")
	}
	for _, v := range s.Volumes {
		if v.HostPath != nil {
			add(RuleHostFiles, "the volume %s is a folder of the machine itself: %s (hostPath)", v.Name, v.HostPath.Path)
		}
	}
	for _, c := range s.Security.Sysctls {
		if !slices.Contains(safeSysctls, c.Name) {
			add(RuleUnconfined, "it changes the kernel setting %s", c.Name)
		}
	}
	if yesHost(s.Security.Windows) {
		add(RulePrivileged, "it runs directly on the Windows machine (hostProcess)")
	}
	unconfined(s.Security.Seccomp, s.Security.AppArmor, s.Security.SELinux, func(what string) { add(RuleUnconfined, "%s", what) })
	for _, c := range s.all() {
		sec := &c.Security
		say := func(rule, f string, a ...any) {
			add(rule, "container %s: %s", c.Name, fmt.Sprintf(f, a...))
			out[len(out)-1].Image = c.Image
		}
		if yes(sec.Privileged) {
			say(RulePrivileged, "it has full control over the machine (privileged)")
		}
		if yesHost(sec.Windows) {
			say(RulePrivileged, "it runs directly on the Windows machine (hostProcess)")
		}
		for _, k := range sec.Capabilities.Add {
			if n := strings.TrimPrefix(strings.ToUpper(k), "CAP_"); !slices.Contains(usual, n) {
				say(RuleAddedRights, "it asks for the right %s", n)
			}
		}
		if sec.ProcMount != "" && sec.ProcMount != "Default" {
			say(RuleUnconfined, "it sees hidden parts of the kernel (procMount %s)", sec.ProcMount)
		}
		unconfined(sec.Seccomp, sec.AppArmor, sec.SELinux, func(what string) { say(RuleUnconfined, "%s", what) })
		for _, p := range c.Ports {
			if p.HostPort != 0 {
				say(RuleHostPorts, "it takes port %d of the machine (hostPort)", p.HostPort)
			}
		}
		user, not := sec.RunAsUser, sec.RunAsNonRoot
		if user == nil {
			user = s.Security.RunAsUser
		}
		if not == nil {
			not = s.Security.RunAsNonRoot
		}
		switch {
		case user != nil && *user == 0:
			say(RuleRootUser, "it runs as root (runAsUser 0)")
		case user == nil && !yes(not):
			say(RuleRootUser, "nothing stops it from running as root (set runAsNonRoot)")
		}
		if sec.Escalation == nil || *sec.Escalation {
			say(RuleGainRights, "its programs may gain more rights (set allowPrivilegeEscalation to false)")
		}
		if _, ok := c.Resources.Limits["memory"]; !ok {
			say(RuleNoLimits, "it has no memory limit")
		}
	}
	return out
}

func yesHost(w *windowsOptions) bool { return w != nil && yes(w.HostProcess) }

func unconfined(seccomp, apparmor *profile, se *selinuxOptions, add func(string)) {
	if seccomp != nil && seccomp.Type == "Unconfined" {
		add("it may use every function of the kernel (seccomp Unconfined)")
	}
	if apparmor != nil && apparmor.Type == "Unconfined" {
		add("the limits for its programs are turned off (AppArmor Unconfined)")
	}
	if se != nil && (se.User != "" || se.Role != "" || !slices.Contains([]string{"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"}, se.Type)) {
		add("it changes the limits for its programs (seLinuxOptions)")
	}
}
