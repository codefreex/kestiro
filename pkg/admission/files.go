// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package admission

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

// Object is one workload from a file or from a cluster.
type Object struct {
	Kind      string
	Namespace string
	Name      string
	JSON      json.RawMessage
}

// kinds are the objects that hold a pod.
var kinds = map[string]bool{"Pod": true, "Deployment": true, "ReplicaSet": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true, "ReplicationController": true, "PodTemplate": true}

// Objects reads the workloads from a YAML or JSON file with any number of
// documents and lists, such as the output of kubectl or helm template. It
// counts the objects that hold no pod.
func Objects(r io.Reader) (out []Object, others int, err error) {
	d := yaml.NewDecoder(r)
	for {
		var doc any
		if err := d.Decode(&doc); errors.Is(err, io.EOF) {
			return out, others, nil
		} else if err != nil {
			return nil, 0, err
		}
		if doc == nil {
			continue
		}
		b, err := json.Marshal(doc)
		if err != nil {
			return nil, 0, fmt.Errorf("this is not a Kubernetes file: %w", err)
		}
		o, n, err := objects(b, 0)
		if err != nil {
			return nil, 0, err
		}
		out, others = append(out, o...), others+n
	}
}

func objects(b json.RawMessage, depth int) (out []Object, others int, err error) {
	var o struct {
		Kind  string            `json:"kind"`
		Items []json.RawMessage `json:"items"`
		meta
	}
	if json.Unmarshal(b, &o) != nil || o.Kind == "" {
		return nil, 0, errors.New("this is not a Kubernetes file: a document has no kind")
	}
	if len(o.Items) > 0 && depth < 3 {
		for _, i := range o.Items {
			x, n, err := objects(i, depth+1)
			if err != nil {
				return nil, 0, err
			}
			out, others = append(out, x...), others+n
		}
		return out, others, nil
	}
	if !kinds[o.Kind] {
		return nil, 1, nil
	}
	name, owned := o.app()
	if owned {
		return nil, 0, nil // the object that made it is in the list as well
	}
	return []Object{{o.Kind, o.Metadata.Namespace, name, b}}, 0, nil
}

// BlockImage adds an image to the blocked images of a policy file and keeps
// everything else in the file, also the notes. added is false when the image
// is in the list already.
func BlockImage(policy []byte, image, reason string) (out []byte, added bool, err error) {
	p, err := Parse(policy)
	if err != nil {
		return nil, false, err
	}
	for _, b := range p.Images.Blocked {
		if b.Image == image {
			return policy, false, nil
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(policy, &doc); err != nil {
		return nil, false, err
	}
	if len(doc.Content) == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	child := func(m *yaml.Node, key string, kind yaml.Kind, tag string) *yaml.Node {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				n := m.Content[i+1]
				if n.Kind != kind { // the value is empty
					*n = yaml.Node{Kind: kind, Tag: tag}
				}
				return n
			}
		}
		n := &yaml.Node{Kind: kind, Tag: tag}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, n)
		return n
	}
	list := child(child(doc.Content[0], "images", yaml.MappingNode, "!!map"), "blocked", yaml.SequenceNode, "!!seq")
	var n yaml.Node
	if err := n.Encode(BlockedImage{Image: image, Reason: reason}); err != nil {
		return nil, false, err
	}
	list.Style = 0
	list.Content = append(list.Content, &n)
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	if err := errors.Join(e.Encode(&doc), e.Close()); err != nil {
		return nil, false, err
	}
	if _, err := Parse(b.Bytes()); err != nil {
		return nil, false, err
	}
	return b.Bytes(), true, nil
}
