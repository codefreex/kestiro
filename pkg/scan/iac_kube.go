// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"encoding/base64"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

// Kubernetes objects other than workloads, and Kustomize overlays.

type k8sMode int

const (
	k8sWhole    k8sMode = iota // a complete object
	k8sPatch                   // a part of an object: what is missing may be set elsewhere
	k8sRendered                // a complete object from a Helm chart with default values
)

var (
	rK8sWildcardRole = cfgRule("config.k8s-wildcard-role", "CWE-269", core.SevHigh, true,
		"Kubernetes role allows everything",
		"The role grants every verb on every resource. A pod or user with it controls the cluster or namespace, including its secrets.",
		"List only the verbs and resources that are needed.",
		cvssNetHigh, "k8s/role.yaml",
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: app\nrules:\n  - apiGroups: ['*']\n    resources: ['*']\n    verbs: ['*']\n",
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: app\nrules:\n  - apiGroups: ['']\n    resources: ['configmaps']\n    verbs: ['get', 'list']\n")
	rK8sAdminBinding = cfgRule("config.k8s-cluster-admin-binding", "CWE-250", core.SevHigh, true,
		"Cluster administrator rights are given out",
		"The cluster-admin role is bound to a service account or a broad group. A flaw in any pod that uses that account then gives control of the whole cluster.",
		"Bind a role with only the rights that are needed, in one namespace if possible.",
		cvssNetHigh, "k8s/binding.yaml",
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: app\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: ServiceAccount\n    name: default\n    namespace: app\n",
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: app\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: view\nsubjects:\n  - kind: ServiceAccount\n    name: default\n    namespace: app\n")
	rK8sSecretFile = cfgRule("config.k8s-secret-committed", "CWE-798", core.SevHigh, true,
		"Kubernetes Secret with its value is in the project",
		"A Secret object holds its value in the repository. Base64 is not encryption, so everyone who can read the repository has the secret.",
		"Keep the value out of git: use an external secret store or an encrypted form such as Sealed Secrets or SOPS, and change the value that was exposed.",
		cvssSecret, "k8s/secret.yaml",
		"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  password: Tr0ub4dor-and-3\n",
		"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  password: ${DB_PASSWORD}\n")
	rK8sIngressTLS = cfgRule("config.k8s-ingress-without-tls", "CWE-319", core.SevLow, false,
		"Ingress serves plain HTTP",
		"The Ingress has no tls section. Unless a proxy in front of the cluster adds HTTPS, passwords and data travel unencrypted.",
		"Add a tls section with a certificate, for example from cert-manager.",
		cvssNetMedium, "k8s/ingress.yaml",
		"apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  rules:\n    - host: shop.acme.io\n",
		"apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  tls:\n    - hosts: [shop.acme.io]\n      secretName: shop-tls\n  rules:\n    - host: shop.acme.io\n")
	rK8sDBService = cfgRule("config.k8s-database-exposed", "CWE-668", core.SevHigh, true,
		"Kubernetes Service opens a database to the outside",
		"A Service of type LoadBalancer or NodePort publishes a database port outside the cluster.",
		"Use a ClusterIP Service, and reach the database through the application, a port-forward or a VPN.",
		cvssNetHigh, "k8s/service.yaml",
		"apiVersion: v1\nkind: Service\nmetadata:\n  name: db\nspec:\n  type: LoadBalancer\n  ports:\n    - port: 5432\n",
		"apiVersion: v1\nkind: Service\nmetadata:\n  name: db\nspec:\n  type: ClusterIP\n  ports:\n    - port: 5432\n")
	rKustomizeRemote = cfgRule("config.kustomize-remote-unpinned", "CWE-829", core.SevMedium, true,
		"Kustomization takes files from a moving branch",
		"The kustomization pulls objects from another repository without a fixed version. Whoever can push there controls what is applied to your cluster.",
		"Add ?ref= with a tag or commit, or copy the files into this repository.",
		cvssSupplyChain, "deploy/kustomization.yaml",
		"resources:\n  - github.com/acme/base//deploy?ref=main\n",
		"resources:\n  - github.com/acme/base//deploy?ref=v1.4.2\n")
	rKustomizeSecret = cfgRule("config.kustomize-secret-literal", "CWE-798", core.SevHigh, true,
		"Secret written into a kustomization",
		"A secretGenerator holds the secret's value as a literal in the repository.",
		"Generate the secret from a file that is not in git, or use an external secret store, and change the value that was exposed.",
		cvssSecret, "deploy/kustomization.yaml",
		"secretGenerator:\n  - name: db\n    literals:\n      - password=Tr0ub4dor-and-3\n",
		"secretGenerator:\n  - name: db\n    envs:\n      - .env.secret\n")
)

func init() {
	register(rK8sWildcardRole, rK8sAdminBinding, rK8sSecretFile, rK8sIngressTLS, rK8sDBService, rKustomizeRemote, rKustomizeSecret)
}

// k8sOtherObjects checks roles, secrets, services and ingresses.
func k8sOtherObjects(kind string, doc *yaml.Node, mode k8sMode, add func(*Rule, *yaml.Node, string, core.Severity), mask func(*Rule, *yaml.Node, string)) {
	name := yvalue(ypath(doc, "metadata", "name"))
	switch kind {
	case "ClusterRole", "Role":
		rules := yget(doc, "rules")
		if rules == nil {
			return
		}
		for _, r := range rules.Content {
			if slices.Contains(values(yget(r, "verbs")), "*") && slices.Contains(values(yget(r, "resources")), "*") {
				sev := core.SevHigh
				if kind == "Role" {
					sev = core.SevMedium
				}
				add(rK8sWildcardRole, ykey(r, "verbs"), clipTitle(fmt.Sprintf("%s %s allows everything", kind, name)), sev)
			}
		}
	case "ClusterRoleBinding":
		if yvalue(ypath(doc, "roleRef", "name")) != "cluster-admin" {
			return
		}
		subjects := yget(doc, "subjects")
		if subjects == nil {
			return
		}
		for _, s := range subjects.Content {
			who, n := yvalue(yget(s, "name")), yget(s, "name")
			switch {
			case n == nil:
			case who == "system:unauthenticated" || who == "system:anonymous":
				add(rK8sAdminBinding, n, "Everyone, without signing in, is a cluster administrator", core.SevCritical)
			case who == "system:authenticated" || who == "system:serviceaccounts":
				add(rK8sAdminBinding, n, "Every account in the cluster is an administrator", "")
			case yvalue(yget(s, "kind")) == "ServiceAccount":
				sev := core.SevMedium
				if who == "default" {
					sev = core.SevHigh
				}
				add(rK8sAdminBinding, n, clipTitle(fmt.Sprintf("Service account %s is a cluster administrator", who)), sev)
			}
		}
	case "Secret":
		if mode == k8sRendered || yget(doc, "sops") != nil {
			return // default values of a chart are for the user to change
		}
		if t := yvalue(yget(doc, "type")); strings.HasPrefix(t, "kubernetes.io/service-account-token") || t == "helm.sh/release.v1" {
			return
		}
		for _, sec := range []string{"stringData", "data"} {
			eachPair(yget(doc, sec), func(k, v *yaml.Node) {
				plain := strings.TrimSpace(v.Value)
				if sec == "data" {
					b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(plain), ""))
					if err != nil {
						return
					}
					plain = strings.TrimSpace(string(b))
				}
				key := strings.HasSuffix(k.Value, ".key") || strings.Contains(plain, "PRIVATE KEY")
				if key && !isPlaceholder(plain) && len(plain) > 100 || literalSecret(k.Value, plain) && !weakExample(plain) {
					mask(rK8sSecretFile, v, v.Value)
				}
			})
		}
	case "Ingress":
		if mode != k8sPatch && ypath(doc, "spec", "tls") == nil && ypath(doc, "spec", "rules") != nil {
			add(rK8sIngressTLS, ykey(doc, "spec"), clipTitle("Ingress "+name+" serves plain HTTP"), "")
		}
	case "Service":
		t := ypath(doc, "spec", "type")
		if t == nil || t.Value != "LoadBalancer" && t.Value != "NodePort" || internalService(doc) {
			return
		}
		ports := ypath(doc, "spec", "ports")
		if ports == nil {
			return
		}
		for _, p := range ports.Content {
			for _, k := range []string{"port", "targetPort"} {
				if n := yget(p, k); n != nil && dbPorts[n.Value] != "" {
					add(rK8sDBService, n, clipTitle(fmt.Sprintf("Service %s opens %s to the outside", name, dbPorts[n.Value])), "")
					break
				}
			}
		}
	}
}

func internalService(doc *yaml.Node) bool {
	internal := ypath(doc, "spec", "loadBalancerSourceRanges") != nil
	eachPair(ypath(doc, "metadata", "annotations"), func(k, v *yaml.Node) {
		if strings.Contains(strings.ToLower(k.Value), "internal") || strings.EqualFold(v.Value, "internal") {
			internal = true
		}
	})
	return internal
}

// weakExample is a value from a tutorial.
func weakExample(v string) bool {
	switch strings.ToLower(v) {
	case "password", "secret", "admin", "postgres", "mysql", "root", "test", "guest", "user", "username", "changeit", "minioadmin", "minio123":
		return true
	}
	return false
}

// ---- Kustomize ----

// overlays holds the kustomizations of a project. The objects they put
// together are checked as a whole, so a setting that an overlay adds or
// takes away counts.
type overlays struct {
	patch map[string]bool // files that hold patches
	used  map[string]bool // files whose objects are in the result
	hit   []Hit
}

func (o *overlays) hits(*runCtx) []Hit { return o.hit }

func isKustomization(rel string) bool {
	b := path.Base(rel)
	return b == "kustomization.yaml" || b == "kustomization.yml" || b == "Kustomization"
}

func findOverlays(rc *runCtx) *overlays {
	o := &overlays{patch: map[string]bool{}, used: map[string]bool{}}
	k := &kustomizer{rc: rc, o: o, files: map[string]string{}}
	var dirs []string
	for _, f := range rc.files {
		if isKustomization(f.Rel) && !f.Test {
			if b, err := rc.src.text(f.Rel); err == nil {
				k.files[path.Dir(f.Rel)] = f.Rel
				dirs = append(dirs, path.Dir(f.Rel))
				if docs := yamlDocs(string(b)); len(docs) > 0 {
					k.own(f.Rel, string(b), docs[0])
				}
			}
		}
	}
	if len(dirs) == 0 {
		return o
	}
	inner := map[string]bool{} // used by another one
	for _, d := range dirs {
		for _, r := range k.entries(d) {
			inner[path.Join(d, r)] = true
		}
	}
	for _, d := range dirs {
		if !inner[d] {
			o.hit = append(o.hit, k8sDocs(k.build(d, 0), k.where, k8sWhole)...)
		}
	}
	return o
}

type kustomizer struct {
	rc    *runCtx
	o     *overlays
	files map[string]string // folder -> kustomization file
}

var (
	remoteRe     = regexp.MustCompile(`^(?:https?://|git@|ssh://|git::|(?:github|gitlab|bitbucket)\.(?:com|org)[/:])`)
	remoteRefRe  = regexp.MustCompile(`[?&](?:ref|version)=([^&]+)`)
	pinnedPathRe = regexp.MustCompile(`/(?:v?\d+\.\d+[\w.\-]*|[0-9a-f]{40}|[0-9a-f]{64})/`)
)

// own checks the kustomization file itself.
func (k *kustomizer) own(rel, text string, doc *yaml.Node) {
	where := inFile(rel, text)
	add := func(r *Rule, n *yaml.Node, hide string) {
		file, line, t := where(n)
		if hide != "" {
			t = maskValue(t, hide)
		}
		k.o.hit = append(k.o.hit, Hit{Rule: r, File: file, Line: line, Snippet: t})
	}
	for _, sec := range []string{"resources", "bases", "components"} {
		for _, e := range scalars(yget(doc, sec)) {
			if !remoteRe.MatchString(e.Value) {
				continue
			}
			ref := ""
			if m := remoteRefRe.FindStringSubmatch(e.Value); m != nil {
				ref = m[1]
			}
			if !shaRe.MatchString(ref) && !regexp.MustCompile(`\d+\.\d+`).MatchString(ref) && !pinnedPathRe.MatchString(e.Value) {
				add(rKustomizeRemote, e, "")
			}
		}
	}
	if gen := yget(doc, "secretGenerator"); gen != nil {
		for _, g := range gen.Content {
			for _, l := range scalars(yget(g, "literals")) {
				name, v, _ := strings.Cut(l.Value, "=")
				if v = strings.Trim(v, `"'`); literalSecret(name, v) && !weakExample(v) {
					add(rKustomizeSecret, l, v)
				}
			}
		}
	}
	dir := path.Dir(rel)
	patchFile := func(v string) {
		if v != "" && !strings.Contains(v, "\n") {
			k.o.patch[path.Join(dir, v)] = true
		}
	}
	for _, e := range scalars(yget(doc, "patchesStrategicMerge")) {
		patchFile(e.Value)
	}
	for _, sec := range []string{"patches", "patchesJson6902"} {
		if l := yget(doc, sec); l != nil {
			for _, p := range l.Content {
				patchFile(yvalue(yget(p, "path")))
			}
		}
	}
}

func (k *kustomizer) doc(dir string) *yaml.Node {
	rel := k.files[dir]
	if rel == "" {
		return nil
	}
	b, err := k.rc.src.text(rel)
	if err != nil {
		return nil
	}
	if docs := yamlDocs(string(b)); len(docs) > 0 {
		return docs[0]
	}
	return nil
}

func (k *kustomizer) entries(dir string) []string {
	var out []string
	doc := k.doc(dir)
	for _, sec := range []string{"resources", "bases", "components"} {
		for _, v := range values(yget(doc, sec)) {
			if !remoteRe.MatchString(v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// load reads the objects of a file and notes the file on each part.
func (k *kustomizer) load(rel string) []*yaml.Node {
	b, err := k.rc.src.text(rel)
	if err != nil {
		return nil
	}
	docs := yamlDocs(string(b))
	for _, d := range docs {
		markFile(d, rel, 0)
	}
	return docs
}

// markFile keeps the file name in a field that nothing else here reads.
func markFile(n *yaml.Node, rel string, depth int) {
	n.FootComment = rel
	if depth < 200 {
		for _, c := range n.Content {
			markFile(c, rel, depth+1)
		}
	}
}

func (k *kustomizer) where(n *yaml.Node) (string, int, string) {
	b, err := k.rc.src.text(n.FootComment)
	if err != nil {
		return n.FootComment, n.Line, ""
	}
	return n.FootComment, n.Line, lineAt(strings.Split(string(b), "\n"), n.Line)
}

func (k *kustomizer) build(dir string, depth int) []*yaml.Node {
	doc := k.doc(dir)
	if doc == nil || depth > 12 {
		return nil
	}
	var out []*yaml.Node
	for _, e := range k.entries(dir) {
		p := path.Join(dir, e)
		if k.files[p] != "" {
			out = append(out, k.build(p, depth+1)...)
		} else if docs := k.load(p); len(docs) > 0 {
			k.o.used[p] = true
			out = append(out, docs...)
		}
	}
	rel := k.files[dir]
	apply := func(patch []*yaml.Node, target *yaml.Node) {
		for _, p := range patch {
			for _, o := range out {
				if !patchFits(p, target, o) {
					continue
				}
				if p.Kind == yaml.SequenceNode {
					jsonPatch(o, p)
				} else {
					mergePatch(o, p, 0)
				}
			}
		}
	}
	parse := func(text *yaml.Node, file string) []*yaml.Node {
		if text != nil && text.Value != "" && strings.Contains(text.Value, "\n") {
			docs := yamlDocs(text.Value)
			for _, d := range docs {
				moveLines(d, text.Line, 0)
				markFile(d, rel, 0)
			}
			return docs
		}
		return k.load(path.Join(dir, file))
	}
	for _, e := range scalars(yget(doc, "patchesStrategicMerge")) {
		apply(parse(e, e.Value), nil)
	}
	for _, sec := range []string{"patches", "patchesJson6902"} {
		if l := yget(doc, sec); l != nil {
			for _, p := range l.Content {
				apply(parse(yget(p, "patch"), yvalue(yget(p, "path"))), yget(p, "target"))
			}
		}
	}
	if imgs := yget(doc, "images"); imgs != nil {
		for _, im := range imgs.Content {
			markFile(im, rel, 0)
			setImage(out, yvalue(yget(im, "name")), yget(im, "newName"), yget(im, "newTag"), yget(im, "digest"))
		}
	}
	return out
}

func fits(pattern, v string) bool {
	if pattern == "" || pattern == v {
		return true
	}
	re, err := regexp.Compile("^(?:" + pattern + ")$")
	return err == nil && re.MatchString(v)
}

func patchFits(p, target, o *yaml.Node) bool {
	kind, name := yvalue(yget(o, "kind")), yvalue(ypath(o, "metadata", "name"))
	if target != nil {
		return fits(yvalue(yget(target, "kind")), kind) && fits(yvalue(yget(target, "name")), name)
	}
	return p.Kind == yaml.MappingNode && yvalue(yget(p, "kind")) == kind && yvalue(ypath(p, "metadata", "name")) == name
}

// listKeys name the entry of a list that a patch means.
var listKeys = map[string]string{"containers": "name", "initContainers": "name", "ephemeralContainers": "name", "volumes": "name", "env": "name", "imagePullSecrets": "name", "ports": "containerPort", "volumeMounts": "mountPath"}

// mergePatch lays a patch over an object, as kubectl does.
func mergePatch(dst, src *yaml.Node, depth int) {
	if depth > 60 || dst.Kind != yaml.MappingNode {
		return
	}
	eachPair(src, func(k, v *yaml.Node) {
		at := -1
		for i := 0; i+1 < len(dst.Content); i += 2 {
			if dst.Content[i].Value == k.Value {
				at = i
			}
		}
		switch {
		case strings.HasPrefix(k.Value, "$"):
		case v.Tag == "!!null":
			if at >= 0 {
				dst.Content = append(dst.Content[:at:at], dst.Content[at+2:]...)
			}
		case at < 0:
			dst.Content = append(dst.Content, k, v)
		case v.Kind == yaml.MappingNode && dst.Content[at+1].Kind == yaml.MappingNode:
			mergePatch(dst.Content[at+1], v, depth+1)
		case v.Kind == yaml.SequenceNode && listKeys[k.Value] != "" && dst.Content[at+1].Kind == yaml.SequenceNode:
			mergeList(dst.Content[at+1], v, listKeys[k.Value], depth+1)
		default:
			dst.Content[at], dst.Content[at+1] = k, v
		}
	})
}

func mergeList(dst, src *yaml.Node, key string, depth int) {
	for _, s := range src.Content {
		id, done := yvalue(yget(s, key)), false
		for i, d := range dst.Content {
			if id == "" || yvalue(yget(d, key)) != id {
				continue
			}
			if done = true; yvalue(yget(s, "$patch")) == "delete" {
				dst.Content = append(dst.Content[:i:i], dst.Content[i+1:]...)
			} else {
				mergePatch(d, s, depth)
			}
			break
		}
		if !done {
			dst.Content = append(dst.Content, s)
		}
	}
}

// jsonPatch applies the add, replace and remove steps of a JSON patch.
func jsonPatch(o, ops *yaml.Node) {
	for _, op := range ops.Content {
		parts := strings.Split(strings.TrimPrefix(yvalue(yget(op, "path")), "/"), "/")
		n := o
		for _, p := range parts[:len(parts)-1] {
			if n = step(n, p); n == nil {
				break
			}
		}
		if n == nil {
			continue
		}
		last := strings.NewReplacer("~1", "/", "~0", "~").Replace(parts[len(parts)-1])
		what, v := yvalue(yget(op, "op")), yget(op, "value")
		switch n.Kind {
		case yaml.MappingNode:
			patch := &yaml.Node{Kind: yaml.MappingNode}
			key := &yaml.Node{Kind: yaml.ScalarNode, Value: last, Line: op.Line, FootComment: op.FootComment}
			if what == "remove" {
				v = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}
			}
			if v == nil {
				continue
			}
			for i := 0; i+1 < len(n.Content); i += 2 { // the value takes the place of the old one
				if n.Content[i].Value == last {
					n.Content = append(n.Content[:i:i], n.Content[i+2:]...)
					break
				}
			}
			patch.Content = []*yaml.Node{key, v}
			mergePatch(n, patch, 0)
		case yaml.SequenceNode:
			i, err := strconv.Atoi(last)
			switch {
			case last == "-" && v != nil:
				n.Content = append(n.Content, v)
			case err != nil || i < 0 || i >= len(n.Content):
			case what == "remove":
				n.Content = append(n.Content[:i:i], n.Content[i+1:]...)
			case v != nil:
				n.Content[i] = v
			}
		}
	}
}

func step(n *yaml.Node, p string) *yaml.Node {
	p = strings.NewReplacer("~1", "/", "~0", "~").Replace(p)
	if n.Kind == yaml.SequenceNode {
		if i, err := strconv.Atoi(p); err == nil && i >= 0 && i < len(n.Content) {
			return n.Content[i]
		}
		return nil
	}
	return yget(n, p)
}

func setImage(docs []*yaml.Node, name string, newName, newTag, digest *yaml.Node) {
	if name == "" {
		return
	}
	for _, d := range docs {
		ywalk(d, func(key string, val, _ *yaml.Node) {
			if key != "image" || val.Kind != yaml.ScalarNode {
				return
			}
			repo, rest, from := val.Value, "", (*yaml.Node)(nil)
			if i := strings.IndexByte(repo, '@'); i >= 0 {
				repo, rest = repo[:i], repo[i:]
			} else if i := strings.LastIndexByte(repo, ':'); i > strings.LastIndexByte(repo, '/') {
				repo, rest = repo[:i], repo[i:]
			}
			if repo != name {
				return
			}
			if newName != nil {
				repo, from = newName.Value, newName
			}
			if newTag != nil {
				rest, from = ":"+newTag.Value, newTag
			}
			if digest != nil {
				rest, from = "@"+digest.Value, digest
			}
			val.Value = repo + rest
			if from != nil {
				val.Line, val.FootComment = from.Line, from.FootComment
			}
		})
	}
}
