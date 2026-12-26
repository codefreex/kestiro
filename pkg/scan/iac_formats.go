// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// This file finds the resources in each kind of template. The checks are in
// iac_cloud.go.

var cfnMark = regexp.MustCompile(`AWSTemplateFormatVersion|(?m)^\s*"?Type"?\s*:\s*["']?AWS::\w+::\w+`)

// secretParam says whether a parameter's name is that of a secret.
func secretParam(name string) bool {
	return secretNameRe.MatchString(name) && !cloudNotSecret.MatchString(plainName(name))
}

func (c *cloudCheck) visibleParam(k *yaml.Node, name string) {
	c.add(rCloudSecretParam, k, clipTitle(fmt.Sprintf("Parameter %s is shown in the deployment history", name)), "")
}

func cloudFormationHits(rel, text string) []Hit {
	docs := yamlDocs
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		docs = jsonDocs
	}
	c := &cloudCheck{where: inFile(rel, text)}
	for _, doc := range docs(text) {
		eachPair(yget(doc, "Parameters"), func(k, v *yaml.Node) {
			if !secretParam(k.Value) || !strings.EqualFold(yvalue(yget(v, "Type")), "String") {
				return
			}
			if d := yget(v, "Default"); cloudSecret(k.Value, d) {
				c.secret(d, d.Value)
			}
			if !ybool(yget(v, "NoEcho")) {
				c.visibleParam(k, k.Value)
			}
		})
		eachPair(yget(doc, "Resources"), func(k, v *yaml.Node) {
			if t := yget(v, "Type"); t != nil {
				c.resource(cloudRes{typ: t.Value, name: k.Value, props: yget(v, "Properties")})
			}
		})
	}
	return c.hits
}

func armHits(rel, text string) []Hit {
	c := &cloudCheck{where: inFile(rel, text)}
	var list func(l *yaml.Node, outer string, depth int)
	list = func(l *yaml.Node, outer string, depth int) {
		if l == nil || depth > 8 {
			return
		}
		one := func(r *yaml.Node, name string) {
			typ := yvalue(yget(r, "type"))
			if outer != "" && !strings.HasPrefix(strings.ToLower(typ), "microsoft.") {
				typ = outer + "/" + typ
			}
			c.resource(cloudRes{typ: typ, name: name, props: yget(r, "properties")})
			list(yget(r, "resources"), typ, depth+1)
			list(ypath(r, "properties", "template", "resources"), "", depth+1)
		}
		if l.Kind == yaml.MappingNode { // newer templates give resources names
			eachPair(l, func(k, v *yaml.Node) { one(v, k.Value) })
			return
		}
		for _, r := range l.Content {
			n := yvalue(yget(r, "name"))
			if strings.HasPrefix(n, "[") {
				n = ""
			}
			one(r, n)
		}
	}
	for _, doc := range jsonDocs(text) {
		eachPair(yget(doc, "parameters"), func(k, v *yaml.Node) {
			if !secretParam(k.Value) {
				return
			}
			if d := yget(v, "defaultValue"); cloudSecret(k.Value, d) {
				c.secret(d, d.Value)
			}
			if strings.EqualFold(yvalue(yget(v, "type")), "string") {
				c.visibleParam(k, k.Value)
			}
		})
		list(yget(doc, "resources"), "", 0)
	}
	return c.hits
}

func bicepHits(rel, text string) []Hit {
	c := &cloudCheck{where: inFile(rel, text)}
	p := &blockParser{s: text, line: 1}
	p.found = func(kind, typ, name string, body *yaml.Node, line int, deco string) {
		switch kind {
		case "resource":
			typ, _, _ = strings.Cut(typ, "@")
			c.resource(cloudRes{typ: typ, name: name, props: body})
		case "param":
			if !secretParam(name) || typ != "string" {
				return
			}
			if cloudSecret(name, body) {
				c.secret(body, body.Value)
			}
			if !strings.Contains(deco, "@secure()") {
				c.visibleParam(&yaml.Node{Line: line}, name)
			}
		}
	}
	p.body()
	return c.hits
}

func terraformCloudHits(rel, text string) []Hit {
	c := &cloudCheck{where: inFile(rel, text)}
	p := &blockParser{s: text, line: 1}
	p.found = func(kind, typ, name string, body *yaml.Node, _ int, _ string) {
		switch kind {
		case "variable":
			if d := yget(body, "default"); cloudSecret(name, d) {
				c.secret(d, d.Value)
			}
		case "resource", "data", "provider", "module":
			c.resource(cloudRes{typ: typ, name: name, props: body, terraform: true})
		}
	}
	p.body()
	return c.hits
}

// pulumiHits reads Pulumi programs that are written in YAML.
func pulumiHits(rel, text string) []Hit {
	c := &cloudCheck{where: inFile(rel, text)}
	for _, doc := range yamlDocs(text) {
		eachPair(yget(doc, "resources"), func(k, v *yaml.Node) {
			c.resource(cloudRes{typ: yvalue(yget(v, "type")), name: k.Value, props: yget(v, "properties")})
		})
		eachPair(yget(doc, "config"), func(k, v *yaml.Node) {
			if name := k.Value[strings.LastIndex(k.Value, ":")+1:]; cloudSecret(name, v) {
				c.secret(v, v.Value)
			}
		})
	}
	return c.hits
}

// cloudOutputHits reads what pulumi preview --json, pulumi stack export and
// terraform show -json print.
func cloudOutputHits(rel, text string) []Hit {
	c := &cloudCheck{where: inFile(rel, text)}
	seen := map[string]bool{}
	var walk func(n *yaml.Node, depth int)
	walk = func(n *yaml.Node, depth int) {
		if n == nil || depth > 60 {
			return
		}
		if t := yget(n, "type"); t != nil && t.Kind == yaml.ScalarNode {
			props := yget(n, "inputs")
			if props == nil && yget(n, "address") != nil {
				props = yget(n, "values")
			}
			if props == nil && yget(n, "urn") != nil {
				props = yget(n, "outputs") // a resource that was only read
			}
			if id := yvalue(yget(n, "urn")) + yvalue(yget(n, "address")); props != nil {
				if !seen[id] {
					seen[id] = true
					c.resource(cloudRes{typ: t.Value, name: id[strings.LastIndexAny(id, ":.")+1:], props: props})
				}
				return
			}
		}
		for _, x := range n.Content {
			walk(x, depth+1)
		}
	}
	for _, doc := range jsonDocs(text) {
		walk(doc, 0)
	}
	return c.hits
}
