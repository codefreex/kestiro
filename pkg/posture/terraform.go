// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/evidence"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/fix"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/verify"
)

const (
	maxTerraformFiles = 2000
	maxTerraformFile  = 2 << 20
)

// CodeChange is the repair of an issue in the Terraform code that manages the
// account.
type CodeChange struct {
	// Place is the block that manages the resource: file, line and address.
	File    string `json:"file"`
	Line    int    `json:"line"`
	Address string `json:"address"`
	Summary string `json:"summary"`
	// Notes are for the person who reviews the change.
	Notes []string `json:"notes"`
	// Files are the changed files with their new content.
	Files []CodeFile `json:"files"`
}

// CodeFile is one changed file.
type CodeFile struct {
	Path   string `json:"path"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// tfDir is one Terraform module: the files of one folder.
type tfDir struct {
	rel   string
	files map[string]*hclwrite.File
	raw   map[string][]byte
	vars  *hcl.EvalContext
}

type tfBlock struct {
	dir   *tfDir
	file  string
	block *hclwrite.Block
}

func (b tfBlock) address() string { return strings.Join(b.block.Labels(), ".") }

// refers reports whether an attribute of another block points at this one.
func (b tfBlock) refers(x tfBlock, attr string) bool {
	a := x.block.Body().GetAttribute(attr)
	if a == nil || x.dir != b.dir {
		return false
	}
	t := strings.TrimSpace(string(a.Expr().BuildTokens(nil).Bytes()))
	return strings.HasPrefix(t, b.address()+".") || strings.HasPrefix(t, b.address()+"[")
}

// value works out an attribute from the values that are written in the code.
func (d *tfDir) value(b *hclwrite.Body, attr string) cty.Value {
	a := b.GetAttribute(attr)
	if a == nil {
		return cty.NilVal
	}
	return d.eval(a.Expr().BuildTokens(nil).Bytes())
}

func (d *tfDir) eval(src []byte) cty.Value {
	e, diags := hclsyntax.ParseExpression(src, "x", hcl.InitialPos)
	if diags.HasErrors() {
		return cty.NilVal
	}
	v, diags := e.Value(d.vars)
	if diags.HasErrors() || v == cty.NilVal || !v.IsKnown() || v.IsNull() {
		return cty.NilVal
	}
	return v
}

func (d *tfDir) text(b *hclwrite.Body, attr string) string {
	v := d.value(b, attr)
	if v == cty.NilVal {
		return ""
	}
	switch v.Type() {
	case cty.String:
		return v.AsString()
	case cty.Bool:
		return fmt.Sprint(v.True())
	case cty.Number:
		return v.AsBigFloat().Text('f', -1)
	}
	return ""
}

func (d *tfDir) list(b *hclwrite.Body, attr string) (out []string, ok bool) {
	v := d.value(b, attr)
	if v == cty.NilVal || !v.CanIterateElements() || !v.IsWhollyKnown() {
		return nil, false
	}
	for it := v.ElementIterator(); it.Next(); {
		_, e := it.Element()
		if e.IsNull() || e.Type() != cty.String {
			return nil, false
		}
		out = append(out, e.AsString())
	}
	return out, true
}

// tag reads one entry of a map attribute such as tags.
func (d *tfDir) tag(b *hclwrite.Body, attr, key string) string {
	a := b.GetAttribute(attr)
	if a == nil {
		return ""
	}
	e, diags := hclsyntax.ParseExpression(a.Expr().BuildTokens(nil).Bytes(), "x", hcl.InitialPos)
	if diags.HasErrors() {
		return ""
	}
	pairs, diags := hcl.ExprMap(e) // one unknown value must not hide the others
	if diags.HasErrors() {
		return ""
	}
	for _, p := range pairs {
		k, d1 := p.Key.Value(d.vars)
		v, d2 := p.Value.Value(d.vars)
		if d1.HasErrors() || d2.HasErrors() || !k.IsKnown() || !v.IsKnown() || v.IsNull() || k.Type() != cty.String || v.Type() != cty.String {
			continue
		}
		if k.AsString() == key {
			return v.AsString()
		}
	}
	return ""
}

// readTerraform reads all modules under a folder.
func readTerraform(root string) ([]*tfDir, error) {
	dirs := map[string]*tfDir{}
	n := 0
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // a folder that cannot be read holds nothing to change
		}
		if e.IsDir() {
			if p != root && (strings.HasPrefix(e.Name(), ".") || e.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(e.Name())
		if !e.Type().IsRegular() || !(strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tofu") || name == "terraform.tfvars" || strings.HasSuffix(name, ".auto.tfvars")) {
			return nil
		}
		if n++; n > maxTerraformFiles {
			return fs.SkipAll
		}
		if st, err := e.Info(); err != nil || st.Size() > maxTerraformFile {
			return nil //nolint:nilerr // too large to be written by a person
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil //nolint:nilerr // as above
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		f, diags := hclwrite.ParseConfig(raw, rel, hcl.InitialPos)
		if diags.HasErrors() {
			return nil
		}
		d := dirs[path.Dir(rel)]
		if d == nil {
			d = &tfDir{rel: path.Dir(rel), files: map[string]*hclwrite.File{}, raw: map[string][]byte{}}
			dirs[path.Dir(rel)] = d
		}
		d.files[rel], d.raw[rel] = f, raw
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]*tfDir, 0, len(dirs))
	for _, d := range dirs {
		d.known()
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out, nil
}

func (d *tfDir) names() []string {
	var out []string
	for f := range d.files {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// known collects the values of variables and locals that the code itself
// gives. Values from elsewhere stay unknown, and nothing is guessed.
func (d *tfDir) known() {
	vars, locals := map[string]cty.Value{}, map[string]cty.Value{}
	d.vars = &hcl.EvalContext{Variables: map[string]cty.Value{}}
	set := func() {
		d.vars.Variables["var"] = cty.ObjectVal(vars)
		d.vars.Variables["local"] = cty.ObjectVal(locals)
	}
	set()
	tfvars := func(f string) bool { return strings.HasSuffix(strings.ToLower(f), ".tfvars") }
	for _, f := range d.names() {
		if tfvars(f) {
			continue
		}
		for _, b := range d.files[f].Body().Blocks() {
			if b.Type() == "variable" && len(b.Labels()) == 1 {
				if v := d.value(b.Body(), "default"); v != cty.NilVal {
					vars[b.Labels()[0]] = v
				}
			}
		}
	}
	for _, f := range d.names() {
		if tfvars(f) {
			for n := range d.files[f].Body().Attributes() {
				if v := d.value(d.files[f].Body(), n); v != cty.NilVal {
					vars[n] = v
				}
			}
		}
	}
	set()
	for range 4 { // locals may use other locals
		for _, f := range d.names() {
			for _, b := range d.files[f].Body().Blocks() {
				if b.Type() != "locals" {
					continue
				}
				for n := range b.Body().Attributes() {
					if v := d.value(b.Body(), n); v != cty.NilVal {
						locals[n] = v
					}
				}
			}
		}
		set()
	}
}

func resources(dirs []*tfDir, kinds ...string) (out []tfBlock) {
	for _, d := range dirs {
		for _, f := range d.names() {
			for _, b := range d.files[f].Body().Blocks() {
				if b.Type() == "resource" && len(b.Labels()) == 2 && slices.Contains(kinds, b.Labels()[0]) {
					out = append(out, tfBlock{d, f, b})
				}
			}
		}
	}
	return out
}

// named finds the one block whose attribute has the name of the resource.
func named(dirs []*tfDir, kind, attr string, names ...string) (tfBlock, bool) {
	var hits []tfBlock
	for _, b := range resources(dirs, kind) {
		v := ""
		if a, k, ok := strings.Cut(attr, "."); ok {
			v = b.dir.tag(b.block.Body(), a, k)
		} else {
			v = b.dir.text(b.block.Body(), attr)
		}
		if v != "" && slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, v) }) {
			hits = append(hits, b)
		}
	}
	if len(hits) != 1 {
		return tfBlock{}, false // none, or no way to tell which
	}
	return hits[0], true
}

func setBool(b *hclwrite.Body, attr string, v bool) { b.SetAttributeValue(attr, cty.BoolVal(v)) }

func sub(b *hclwrite.Body, kind string) *hclwrite.Body {
	if x := b.FirstMatchingBlock(kind, nil); x != nil {
		return x.Body()
	}
	return b.AppendNewBlock(kind, nil).Body()
}

// openTo removes everyone from a list of address ranges. all is true when
// nobody else was in it.
func openTo(d *tfDir, b *hclwrite.Body, attr string) (open, all bool, keep []string) {
	l, ok := d.list(b, attr)
	if !ok {
		if s := d.text(b, attr); s != "" {
			l = []string{s}
		}
	}
	for _, c := range l {
		if everyone(c) {
			open = true
		} else {
			keep = append(keep, c)
		}
	}
	return open, len(keep) == 0, keep
}

func setList(b *hclwrite.Body, attr string, l []string) {
	v := make([]cty.Value, len(l))
	for i, s := range l {
		v[i] = cty.StringVal(s)
	}
	if len(v) == 0 {
		b.SetAttributeValue(attr, cty.ListValEmpty(cty.String))
		return
	}
	b.SetAttributeValue(attr, cty.ListVal(v))
}

// wrongPort reports whether a range of ports is one that the check is about.
func wrongPort(check string, from, to int) bool {
	switch check {
	case "network-all":
		return to-from >= 65000 || from == -1 || from == 0 && to == 0
	case "network-admin":
		for p := range adminPorts {
			if from <= p && p <= to || from == -1 {
				return true
			}
		}
	case "network-database":
		for p := range databasePorts {
			if from <= p && p <= to || from == -1 {
				return true
			}
		}
	}
	return false
}

func (d *tfDir) number(b *hclwrite.Body, attr string) int {
	n := -1
	if s := d.text(b, attr); s != "" {
		fmt.Sscan(s, &n)
	}
	return n
}

// otherPorts names what a rule opens besides the ports the check is about.
func otherPorts(check string, l []Port) string {
	names := map[string]map[int]string{"network-admin": adminPorts, "network-database": databasePorts}[check]
	if names == nil {
		return ""
	}
	var out []string
	for _, p := range l {
		s := "port " + strconv.Itoa(p.From)
		if p.To != p.From {
			s = "ports " + strconv.Itoa(p.From) + " to " + strconv.Itoa(p.To)
		} else if names[p.From] != "" {
			continue
		}
		out = append(out, s)
	}
	return joinAnd(uniqSorted(out), 6)
}

// policyRule finds the code of a rule of a Google firewall policy. The rule
// has no name of its own: its number and its policy say which one it is.
func policyRule(dirs []*tfDir, r *Resource) (tfBlock, bool) {
	kind, parent, key, name := "google_compute_network_firewall_policy_rule", "google_compute_network_firewall_policy", "name", r.Attrs["policy"]
	switch r.Attrs["policy_type"] {
	case "NETWORK":
	case "NETWORK_REGIONAL":
		kind, parent = "google_compute_region_network_firewall_policy_rule", "google_compute_region_network_firewall_policy"
	case "HIERARCHY": // its name is a number that Google gives, which the code does not know
		kind, parent, key, name = "google_compute_firewall_policy_rule", "google_compute_firewall_policy", "short_name", r.Attrs["policy_short"]
	default:
		return tfBlock{}, false
	}
	var hits []tfBlock
	for _, b := range resources(dirs, kind) {
		body := b.block.Body()
		if strconv.Itoa(b.dir.number(body, "priority")) != r.Attrs["rule"] || body.FirstMatchingBlock("match", nil) == nil {
			continue
		}
		if v := b.dir.text(body, "region"); v != "" && r.Region != "" && v != r.Region {
			continue
		}
		mine := last(b.dir.text(body, "firewall_policy")) == r.Attrs["policy"]
		for _, p := range resources(dirs, parent) {
			mine = mine || p.refers(b, "firewall_policy") && p.dir.text(p.block.Body(), key) == name
		}
		if mine {
			hits = append(hits, b)
		}
	}
	if len(hits) != 1 {
		return tfBlock{}, false
	}
	return hits[0], true
}

// patch changes the code of one issue in place. The answer names the block and
// says what was changed; ok is false when the code does not manage the
// resource, or when Kestiro cannot tell for sure what to write.
func patch(dirs []*tfDir, sn *Snapshot, i Issue) (at tfBlock, summary string, notes []string, ok bool) {
	on, _, _ := strings.Cut(i.On, "#")
	r := sn.resource(on)
	if r == nil {
		return at, "", nil, false
	}
	name, _, _ := strings.Cut(r.Name, " (sg-") // AWS firewall groups are shown with their number
	one := func(kind, attr, what string, set func(b *hclwrite.Body), names ...string) {
		if len(names) == 0 {
			names = []string{name}
		}
		if at, ok = named(dirs, kind, attr, names...); ok {
			set(at.block.Body())
			summary = what
		}
	}
	// drop takes away the rules that let everybody in.
	drop := func(blocks []tfBlock, attrs ...string) (gone int) {
		for _, b := range blocks {
			from, to := b.dir.number(b.block.Body(), "from_port"), b.dir.number(b.block.Body(), "to_port")
			if !wrongPort(i.Check, from, to) {
				continue
			}
			for _, a := range attrs {
				open, all, keep := openTo(b.dir, b.block.Body(), a)
				if !open {
					continue
				}
				gone++
				if !all {
					setList(b.block.Body(), a, keep)
					continue
				}
				other := false
				for _, o := range attrs {
					other = other || o != a && b.block.Body().GetAttribute(o) != nil
				}
				if other || b.block.Body().GetAttribute("security_groups") != nil || b.block.Body().GetAttribute("prefix_list_ids") != nil {
					b.block.Body().RemoveAttribute(a)
					continue
				}
				b.dir.files[b.file].Body().RemoveBlock(b.block)
				break
			}
		}
		return gone
	}
	switch sn.Provider {
	case AWS:
		switch i.Check {
		case "storage-public", "storage-public-write":
			b, found := named(dirs, "aws_s3_bucket", "bucket", name)
			if !found {
				return at, "", nil, false
			}
			at, ok = b, true
			body := (*hclwrite.Body)(nil)
			for _, x := range resources([]*tfDir{b.dir}, "aws_s3_bucket_public_access_block") {
				if b.refers(x, "bucket") || x.dir.text(x.block.Body(), "bucket") == name {
					body = x.block.Body()
				}
			}
			if body == nil {
				f := b.dir.files[b.file].Body()
				f.AppendNewline()
				body = f.AppendNewBlock("resource", []string{"aws_s3_bucket_public_access_block", b.block.Labels()[1]}).Body()
				body.SetAttributeTraversal("bucket", hcl.Traversal{hcl.TraverseRoot{Name: "aws_s3_bucket"}, hcl.TraverseAttr{Name: b.block.Labels()[1]}, hcl.TraverseAttr{Name: "id"}})
			}
			for _, a := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
				setBool(body, a, true)
			}
			private := func(x tfBlock) {
				if strings.HasPrefix(x.dir.text(x.block.Body(), "acl"), "public-") {
					x.block.Body().SetAttributeValue("acl", cty.StringVal("private"))
				}
			}
			private(b)
			for _, x := range resources([]*tfDir{b.dir}, "aws_s3_bucket_acl") {
				if b.refers(x, "bucket") {
					private(x)
				}
			}
			for _, x := range resources([]*tfDir{b.dir}, "aws_s3_bucket_policy") {
				if b.refers(x, "bucket") {
					notes = append(notes, "The bucket policy "+x.address()+" is still in the code. AWS no longer follows its public part; remove that part too.")
				}
			}
			summary = "Public access to the bucket " + name + " is blocked. Policies and access lists that let everybody in no longer work."
		case "storage-unencrypted":
			b, found := named(dirs, "aws_s3_bucket", "bucket", name)
			if !found {
				return at, "", nil, false
			}
			for _, x := range resources([]*tfDir{b.dir}, "aws_s3_bucket_server_side_encryption_configuration") {
				if b.refers(x, "bucket") {
					return at, "", nil, false // it is in the code already; the account is behind it
				}
			}
			at, ok = b, true
			f := b.dir.files[b.file].Body()
			f.AppendNewline()
			body := f.AppendNewBlock("resource", []string{"aws_s3_bucket_server_side_encryption_configuration", b.block.Labels()[1]}).Body()
			body.SetAttributeTraversal("bucket", hcl.Traversal{hcl.TraverseRoot{Name: "aws_s3_bucket"}, hcl.TraverseAttr{Name: b.block.Labels()[1]}, hcl.TraverseAttr{Name: "id"}})
			body.AppendNewline()
			body.AppendNewBlock("rule", nil).Body().AppendNewBlock("apply_server_side_encryption_by_default", nil).Body().SetAttributeValue("sse_algorithm", cty.StringVal("AES256"))
			summary = "New files in the bucket " + name + " are stored encrypted."
		case "storage-block-off":
			if l := resources(dirs, "aws_s3_account_public_access_block"); len(l) == 1 {
				at, ok = l[0], true
				for _, a := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
					setBool(l[0].block.Body(), a, true)
				}
				summary = "No bucket of the account can be made public by mistake."
			}
		case "network-admin", "network-all", "network-database":
			g, found := named(dirs, "aws_security_group", "name", name)
			if !found {
				if g, found = named(dirs, "aws_security_group", "tags.Name", name); !found {
					return at, "", nil, false
				}
			}
			gone := 0
			for _, x := range g.block.Body().Blocks() {
				if x.Type() != "ingress" {
					continue
				}
				from, to := g.dir.number(x.Body(), "from_port"), g.dir.number(x.Body(), "to_port")
				if !wrongPort(i.Check, from, to) {
					continue
				}
				hit, left := false, false
				for _, a := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
					open, all, keep := openTo(g.dir, x.Body(), a)
					switch {
					case open && all:
						hit = true
						x.Body().RemoveAttribute(a)
					case open:
						hit, left = true, true
						setList(x.Body(), a, keep)
					case x.Body().GetAttribute(a) != nil:
						left = true
					}
				}
				for _, a := range []string{"security_groups", "prefix_list_ids", "self"} {
					left = left || x.Body().GetAttribute(a) != nil
				}
				if hit {
					gone++
					if !left {
						g.block.Body().RemoveBlock(x)
					}
				}
			}
			var rules, single []tfBlock
			for _, x := range resources([]*tfDir{g.dir}, "aws_security_group_rule") {
				if g.refers(x, "security_group_id") && x.dir.text(x.block.Body(), "type") == "ingress" {
					rules = append(rules, x)
				}
			}
			for _, x := range resources([]*tfDir{g.dir}, "aws_vpc_security_group_ingress_rule") {
				if g.refers(x, "security_group_id") {
					single = append(single, x)
				}
			}
			gone += drop(rules, "cidr_blocks", "ipv6_cidr_blocks") + drop(single, "cidr_ipv4", "cidr_ipv6")
			if gone > 0 {
				at, ok = g, true
				summary = "The firewall rules of " + name + " that let everybody on the internet in are gone."
				if i.Check == "network-admin" {
					notes = append(notes, "Work on the servers with Session Manager, which needs no open port, or allow only your own address range.")
				} else {
					notes = append(notes, "Programs that used this way in need a rule of their own, for example with their security group as the source.")
				}
			}
		case "database-public", "database-public-ip":
			one("aws_db_instance", "identifier", "The database "+name+" no longer has a public address.", func(b *hclwrite.Body) { setBool(b, "publicly_accessible", false) })
			notes = append(notes, "Programs outside the network of the database can no longer reach it.")
		case "database-no-backup":
			one("aws_db_instance", "identifier", "The database "+name+" is backed up every day, and the copies are kept for 7 days.", func(b *hclwrite.Body) { b.SetAttributeValue("backup_retention_period", cty.NumberIntVal(7)) })
		case "server-metadata":
			one("aws_instance", "tags.Name", "The server "+name+" gives its credentials only to programs that ask in the safe way (IMDSv2).", func(b *hclwrite.Body) {
				m := sub(b, "metadata_options")
				m.SetAttributeValue("http_endpoint", cty.StringVal("enabled"))
				m.SetAttributeValue("http_tokens", cty.StringVal("required"))
			})
			notes = append(notes, "Programs on the server need an AWS library from 2020 or later.")
		case "key-no-rotation":
			one("aws_kms_key", "description", "AWS renews the key "+name+" every year.", func(b *hclwrite.Body) { setBool(b, "enable_key_rotation", true) })
		case "cluster-no-log":
			one("aws_eks_cluster", "name", "The cluster "+name+" records who did what.", func(b *hclwrite.Body) {
				setList(b, "enabled_cluster_log_types", []string{"api", "audit", "authenticator"})
			})
		case "password-rules":
			if l := resources(dirs, "aws_iam_account_password_policy"); len(l) == 1 {
				at, ok = l[0], true
				l[0].block.Body().SetAttributeValue("minimum_password_length", cty.NumberIntVal(14))
				summary = "Passwords need at least 14 characters."
			}
		}
	case GCP:
		if strings.HasPrefix(i.Check, "network-") && i.Check != "network-no-log" {
			if l := otherPorts(i.Check, r.Ports); l != "" {
				notes = append(notes, "This rule also opens "+l+". People outside will not reach that any more either, so check first that nobody needs it.")
			}
		}
		if r.Attrs["policy"] != "" {
			if at, ok = policyRule(dirs, r); !ok {
				break
			}
			if i.Check == "network-admin" {
				setList(at.block.Body().FirstMatchingBlock("match", nil).Body(), "src_ip_ranges", []string{"35.235.240.0/20"})
				summary = "The policy " + name + " lets only Google's Identity-Aware Proxy in, which asks people to sign in first."
				notes = append(notes, "Sign in to servers with: gcloud compute ssh SERVER --tunnel-through-iap")
				break
			}
			setBool(at.block.Body(), "disabled", true)
			summary = "The policy " + name + ", which let everybody in, is turned off."
			notes = append(notes, "Programs that used this way in need a rule of their own with their address range as the source.")
			break
		}
		switch i.Check {
		case "storage-public", "storage-public-write":
			one("google_storage_bucket", "name", "Nobody outside can be let into the bucket "+name+", whatever its rights say.", func(b *hclwrite.Body) {
				b.SetAttributeValue("public_access_prevention", cty.StringVal("enforced"))
			})
		case "network-admin":
			one("google_compute_firewall", "name", "The rule "+name+" lets only Google's Identity-Aware Proxy in, which asks people to sign in first.", func(b *hclwrite.Body) { setList(b, "source_ranges", []string{"35.235.240.0/20"}) })
			notes = append(notes, "Sign in to servers with: gcloud compute ssh SERVER --tunnel-through-iap")
		case "network-all", "network-database":
			one("google_compute_firewall", "name", "The rule "+name+", which let everybody in, is turned off.", func(b *hclwrite.Body) { setBool(b, "disabled", true) })
			notes = append(notes, "Programs that used this way in need a rule of their own with their address range as the source.")
		case "database-public":
			one("google_sql_database_instance", "name", "The database "+name+" no longer accepts connections from everywhere.", func(b *hclwrite.Body) {
				s := b.FirstMatchingBlock("settings", nil)
				if s == nil {
					return
				}
				c := s.Body().FirstMatchingBlock("ip_configuration", nil)
				if c == nil {
					return
				}
				for _, n := range c.Body().Blocks() {
					if n.Type() == "authorized_networks" && everyone(at.dir.text(n.Body(), "value")) {
						c.Body().RemoveBlock(n)
					}
				}
			})
			notes = append(notes, "Connect with the Cloud SQL Auth Proxy or a private address.")
		case "database-http":
			one("google_sql_database_instance", "name", "The database "+name+" accepts only encrypted connections.", func(b *hclwrite.Body) {
				sub(sub(b, "settings"), "ip_configuration").SetAttributeValue("ssl_mode", cty.StringVal("ENCRYPTED_ONLY"))
			})
		case "database-no-backup":
			one("google_sql_database_instance", "name", "The database "+name+" is backed up every day.", func(b *hclwrite.Body) {
				setBool(sub(sub(b, "settings"), "backup_configuration"), "enabled", true)
			})
		case "network-no-log":
			one("google_compute_subnetwork", "name", "The network "+name+" records its connections.", func(b *hclwrite.Body) {
				l := sub(b, "log_config")
				l.SetAttributeValue("aggregation_interval", cty.StringVal("INTERVAL_5_SEC"))
				l.SetAttributeValue("flow_sampling", cty.NumberFloatVal(0.5))
				l.SetAttributeValue("metadata", cty.StringVal("INCLUDE_ALL_METADATA"))
			})
		case "cluster-old-sign-in":
			one("google_container_cluster", "name", "The cluster "+name+" no longer uses the old rights system.", func(b *hclwrite.Body) { setBool(b, "enable_legacy_abac", false) })
		}
	case Azure:
		acct, _, _ := strings.Cut(name, "/")
		switch i.Check {
		case "storage-public":
			one("azurerm_storage_account", "name", "Nothing in the storage account "+acct+" can be public any more.", func(b *hclwrite.Body) {
				if b.GetAttribute("allow_blob_public_access") != nil { // the name until version 3 of the provider
					setBool(b, "allow_blob_public_access", false)
					return
				}
				setBool(b, "allow_nested_items_to_be_public", false)
			}, acct)
		case "storage-http":
			one("azurerm_storage_account", "name", "The storage account "+acct+" accepts only connections with up-to-date encryption.", func(b *hclwrite.Body) {
				a := "https_traffic_only_enabled"
				if b.GetAttribute("enable_https_traffic_only") != nil { // the name until version 4 of the provider
					a = "enable_https_traffic_only"
				}
				setBool(b, a, true)
				b.SetAttributeValue("min_tls_version", cty.StringVal("TLS1_2"))
			}, acct)
		case "network-admin", "network-all", "network-database":
			g, found := named(dirs, "azurerm_network_security_group", "name", name)
			if !found {
				return at, "", nil, false
			}
			bad := func(d *tfDir, b *hclwrite.Body) bool {
				if !strings.EqualFold(d.text(b, "direction"), "Inbound") || !strings.EqualFold(d.text(b, "access"), "Allow") {
					return false
				}
				from, _ := d.list(b, "source_address_prefixes")
				from = append(from, d.text(b, "source_address_prefix"))
				ports, _ := d.list(b, "destination_port_ranges")
				ports = append(ports, d.text(b, "destination_port_range"))
				hit := false
				for _, p := range ports {
					if p != "" {
						x := portRange(p, "tcp", "")
						hit = hit || wrongPort(i.Check, x.From, x.To)
					}
				}
				return hit && slices.ContainsFunc(from, everyone)
			}
			gone := 0
			for _, x := range g.block.Body().Blocks() {
				if x.Type() == "security_rule" && bad(g.dir, x.Body()) {
					g.block.Body().RemoveBlock(x)
					gone++
				}
			}
			for _, x := range resources([]*tfDir{g.dir}, "azurerm_network_security_rule") {
				if (g.refers(x, "network_security_group_name") || strings.EqualFold(x.dir.text(x.block.Body(), "network_security_group_name"), name)) && bad(x.dir, x.block.Body()) {
					x.dir.files[x.file].Body().RemoveBlock(x.block)
					gone++
				}
			}
			if gone > 0 {
				at, ok = g, true
				summary = "The firewall rules of " + name + " that let everybody on the internet in are gone."
				notes = append(notes, "Work on servers with Azure Bastion, or add a rule with your own address range as the source.")
			}
		case "database-public":
			for _, k := range [][2]string{{"azurerm_mssql_server", "azurerm_mssql_firewall_rule"}, {"azurerm_postgresql_flexible_server", "azurerm_postgresql_flexible_server_firewall_rule"}} {
				g, found := named(dirs, k[0], "name", name)
				if !found {
					continue
				}
				for _, x := range resources([]*tfDir{g.dir}, k[1]) {
					if x.dir.text(x.block.Body(), "start_ip_address") == "0.0.0.0" && x.dir.text(x.block.Body(), "end_ip_address") == "255.255.255.255" && g.refers(x, "server_id") {
						x.dir.files[x.file].Body().RemoveBlock(x.block)
						at, ok = g, true
						summary = "The rule that let the whole internet reach the database server " + name + " is gone."
						notes = []string{"Programs outside Azure that use the database need a rule with their own address."}
					}
				}
			}
		case "database-http":
			one("azurerm_mssql_server", "name", "The database server "+name+" accepts only connections with up-to-date encryption.", func(b *hclwrite.Body) { b.SetAttributeValue("minimum_tls_version", cty.StringVal("1.2")) })
		case "vault-delete":
			one("azurerm_key_vault", "name", "Nobody can delete the key vault "+name+" for good before its waiting time is over.", func(b *hclwrite.Body) { setBool(b, "purge_protection_enabled", true) })
			notes = append(notes, "Azure does not let you turn this off again.")
		}
	case GitHub:
		if i.Check == "base-write" {
			if l := resources(dirs, "github_organization_settings"); len(l) == 1 {
				at, ok = l[0], true
				l[0].block.Body().SetAttributeValue("default_repository_permission", cty.StringVal("read"))
				summary = "Members can read all repositories, and change only those they were given rights to."
			}
		}
	}
	if !ok {
		return tfBlock{}, "", nil, false
	}
	return at, summary, notes, true
}

// ErrNotInCode means that the linked code does not manage the resource, or
// that no safe change is known.
var ErrNotInCode = errors.New("the linked code does not manage this, or Kestiro knows no safe change for it")

// ChangeCode works out the repair of an issue in the Terraform code under
// root. It writes nothing.
func ChangeCode(root string, sn *Snapshot, i Issue) (*CodeChange, error) {
	dirs, err := readTerraform(root)
	if err != nil {
		return nil, err
	}
	at, summary, notes, ok := patch(dirs, sn, i)
	if !ok {
		return nil, ErrNotInCode
	}
	c := &CodeChange{File: at.file, Address: at.address(), Summary: summary, Notes: notes, Files: []CodeFile{}}
	if c.Notes == nil {
		c.Notes = []string{}
	}
	for _, d := range dirs {
		for _, f := range d.names() {
			out := hclwrite.Format(d.files[f].Bytes())
			if bytes.Equal(d.raw[f], d.files[f].Bytes()) {
				continue
			}
			if bytes.Contains(d.raw[f], []byte("\r\n")) { // keep the line ends of the file
				out = bytes.ReplaceAll(bytes.ReplaceAll(out, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
			}
			c.Files = append(c.Files, CodeFile{Path: f, Before: string(d.raw[f]), After: string(out)})
		}
	}
	if len(c.Files) == 0 {
		return nil, ErrNotInCode // the code is right already; it was not applied
	}
	if raw := at.dir.raw[at.file]; raw != nil {
		l := at.block.Labels()
		for n, line := range strings.Split(string(raw), "\n") {
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "resource") && strings.Contains(t, `"`+l[0]+`"`) && strings.Contains(t, `"`+l[1]+`"`) {
				c.Line = n + 1
				break
			}
		}
	}
	return c, nil
}

// CodeOptions is what making a change in the code needs.
type CodeOptions struct {
	Remote    string
	Protected []string
	TempDir   string
	Actor     string
	// Validate has Terraform or OpenTofu read a module: whether it is right,
	// what it said, or why it could not run.
	Validate func(ctx context.Context, dir, module string) (ok bool, out string, err error)
	Now      func() time.Time
}

// linked finds what a finding is about, in an account that is linked to code.
func (e *Engine) linked(ctx context.Context, f *findings.Finding) (a Account, sn *Snapshot, is Issue, err error) {
	accs, err := e.Store.Accounts(ctx)
	if err != nil {
		return a, nil, is, err
	}
	for _, x := range accs {
		s, err := e.Store.Snapshot(ctx, x.ID)
		if err != nil {
			return a, nil, is, err
		}
		if s == nil {
			continue
		}
		p, err := e.project(ctx, x)
		if err != nil {
			return a, nil, is, err
		}
		for _, i := range s.Issues {
			if p.ID == f.ProjectID && strings.EqualFold(i.Finding, f.ID) {
				a, sn, is = x, s, i
			}
		}
	}
	switch {
	case sn == nil:
		return a, nil, is, core.Usage("%s is not a finding of a connected account, or the last check did not see it any more", f.ID)
	case a.Code == "":
		return a, nil, is, core.Usage("the account %s is not linked to code. Link its Terraform folder with: kestiro accounts connect %s --account %s --code FOLDER, or follow the steps in the finding", orElse(a.Name, a.Ref), a.Provider.Command(), a.Ref)
	}
	return a, sn, is, nil
}

func notInCode(f *findings.Finding, err error) error {
	return core.Usage("%s: %v. Follow the steps in the finding instead", f.ID, err)
}

// PlanCode shows the change that FixCode would make, and writes nothing.
func (e *Engine) PlanCode(ctx context.Context, f *findings.Finding) (*CodeChange, error) {
	a, sn, is, err := e.linked(ctx, f)
	if err != nil {
		return nil, err
	}
	c, err := ChangeCode(a.Code, sn, is)
	if errors.Is(err, ErrNotInCode) {
		return nil, notInCode(f, err)
	}
	return c, err
}

// FixCode makes the change on a new branch of the linked repository, has
// Terraform check it, and looks whether the mistake is gone from the code. The
// result goes through the same steps as every other fix: a person reads it,
// and only then is a pull request opened.
func (e *Engine) FixCode(ctx context.Context, f *findings.Finding, o CodeOptions) (*fix.Result, error) {
	a, sn, is, err := e.linked(ctx, f)
	if err != nil {
		return nil, err
	}
	ri := verify.Inspect(ctx, a.Code, orElse(o.Remote, "origin"))
	if !ri.IsGit || ri.Head == "" {
		return nil, core.Usage("%s is not a Git repository with at least one commit, so the change cannot go on a branch of its own", a.Code)
	}
	ws, err := verify.NewWorkspace(ctx, a.Code, o.TempDir, true)
	if err != nil {
		return nil, err
	}
	defer ws.Close()
	c, err := ChangeCode(ws.Dir, sn, is)
	if errors.Is(err, ErrNotInCode) {
		return nil, notInCode(f, err)
	}
	if err != nil {
		return nil, err
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	yes, no := true, false
	win := &fix.Candidate{N: 1, Source: "terraform", Summary: strings.TrimSpace(c.Summary + " " + strings.Join(c.Notes, " ")), TestsPassed: true, Unreviewed: true, Rank: 1}
	res := &fix.Result{ID: core.NewID("run"), Title: f.Title, Base: ri.Head, Remote: orElse(o.Remote, "origin"), Candidates: []*fix.Candidate{win}, NoTests: true, Outcome: fix.OutcomeNoFix, Text: fix.OutcomeNoFix.Text(),
		RootCause: &fix.RootCause{Cause: f.Description, Exploit: is.Why}}
	mods := map[string]bool{}
	for _, x := range c.Files {
		full, err := verify.SafeJoin(ws.Dir, x.Path)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(full, []byte(x.After), 0o644); err != nil {
			return nil, err
		}
		win.Files = append(win.Files, x.Path)
		mods[path.Dir(x.Path)] = true
	}
	var log strings.Builder
	for _, m := range sortedKeys(mods) {
		fc := fix.FileCheck{Tool: "terraform validate", Target: m, State: fix.FileSkipped, Detail: "Terraform could not run here"}
		if o.Validate != nil {
			ok, out, err := o.Validate(ctx, ws.Dir, m)
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			fmt.Fprintf(&log, "terraform validate %s\n%s\n", m, out)
			switch {
			case err != nil:
				fc.Detail = clip(redact.String(err.Error()), 300)
			case ok:
				fc.State, fc.Detail = fix.FilePassed, ""
				if win.Valid == nil {
					win.Valid = &yes
				}
			default:
				fc.State, fc.Detail = fix.FileFailed, clip(strings.Join(strings.Fields(redact.String(out)), " "), 300)
				win.Valid = &no
				win.Discarded = "Terraform does not accept the changed code: " + fc.Detail
			}
		}
		win.FileChecks = append(win.FileChecks, fc)
	}
	// Reading the changed code again must find nothing left to change.
	_, err = ChangeCode(ws.Dir, sn, is)
	gone := errors.Is(err, ErrNotInCode)
	win.ProofGone = &gone
	if gone {
		win.Shown = fix.ShownByCheck
	} else {
		win.Shown, win.StillReported = fix.ShownByNothing, true
	}
	win.Commit, err = verify.GitCommit(ctx, ws.Dir, redact.String(fix.PRTitle(f)+"\n\n"+c.Summary))
	if err != nil {
		return nil, err
	}
	if win.Diff, err = verify.Git(ctx, ws.Dir, "diff", "--no-color", "--no-ext-diff", ri.Head, win.Commit); err != nil {
		return nil, err
	}
	for _, l := range strings.Split(win.Diff, "\n") {
		switch {
		case strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++"):
			win.Added++
		case strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "---"):
			win.Deleted++
		}
	}
	win.TestLog = log.String()
	res.Shown = win.Shown
	if win.Discarded != "" {
		return res, nil
	}
	if res.Branch, err = freeBranch(ctx, a.Code, "kestiro/fix-"+f.ID, o.Protected); err != nil {
		return nil, err
	}
	if _, err := verify.Git(ctx, a.Code, "branch", res.Branch, win.Commit); err != nil {
		return nil, err
	}
	res.Winner, res.Commit, res.Outcome, res.Text = 1, win.Commit, fix.OutcomeReady, fix.OutcomeReady.Text()
	if win.Valid == nil {
		res.Notes = append(res.Notes, "Terraform could not check the change here. Run terraform validate and terraform plan before you merge it.")
	} else {
		res.Notes = append(res.Notes, "Run terraform plan before you merge, and read what it will change.")
	}
	sum, err := json.MarshalIndent(map[string]any{"finding": map[string]any{"id": f.ID, "title": f.Title, "rule": f.RuleID, "file": f.Location.File}, "address": c.Address, "file": c.File, "line": c.Line,
		"branch": res.Branch, "commit": win.Commit, "base_commit": res.Base, "shown_by": res.Shown, "candidates": res.Candidates, "winner": 1, "created_at": now().UTC().Format(time.RFC3339)}, "", "  ")
	if err != nil {
		return nil, err
	}
	dir, err := e.sign(ctx, a, "fix", "fix-proof", map[string][]byte{"fix.json": sum, "fix.patch": []byte(redact.String(win.Diff)), "tests.txt": []byte(redact.String(win.TestLog))})
	if err != nil {
		return nil, err
	}
	if res.Proof = dir; dir != "" {
		if rep := evidence.Verify(dir, nil); rep.KeyID != "" {
			res.ProofKey = rep.KeyID
		}
	}
	res.PRBody = fix.PRBody(res, f, win)
	if _, err := e.Findings.UpdateStatus(ctx, f.ProjectID, f.UID, findings.StatusChange{To: core.StatusFixing, Reason: "fix ready on branch " + res.Branch, Actor: orElse(o.Actor, e.Actor)}); err != nil {
		res.Notes = append(res.Notes, "The finding's status could not be updated: "+clip(redact.String(err.Error()), 200))
	}
	return res, nil
}

func freeBranch(ctx context.Context, root, base string, protected []string) (string, error) {
	if err := fix.CheckBranch(base, "", protected); err != nil {
		return "", err
	}
	for i := 1; i <= 20; i++ {
		n := base
		if i > 1 {
			n = fmt.Sprintf("%s-%d", base, i)
		}
		if _, err := verify.Git(ctx, root, "rev-parse", "--verify", "-q", "refs/heads/"+n); err != nil {
			return n, nil
		}
	}
	return "", core.Usage("too many branches start with %s; delete old fix branches first", base)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
