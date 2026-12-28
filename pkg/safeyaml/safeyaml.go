// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package safeyaml guards the YAML library against files that are made to use
// up time and memory. The library compares every key of a mapping with every
// other one, and writes a line for each pair that is the same: a file of 50 KB
// with one key repeated gives gigabytes of error text.
package safeyaml

import (
	"bytes"
	"errors"

	"go.yaml.in/yaml/v3"
)

const (
	// maxPairs is how many pairs of keys the library may compare in one file.
	// A lock file with 40,000 packages stays below it.
	maxPairs = 1_500_000_000
	// maxRepeats is how many pairs of equal keys it may write about.
	maxRepeats = 100
)

var (
	ErrRepeated = errors.New("the same key is repeated too many times")
	ErrKeys     = errors.New("it has too many keys to read safely")
)

// Unmarshal is yaml.Unmarshal for a file that somebody else wrote.
func Unmarshal(data []byte, out any) error {
	var n yaml.Node
	if err := yaml.Unmarshal(data, &n); err != nil || n.Kind == 0 {
		return err
	}
	if err := (&meter{}).check(&n); err != nil {
		return err
	}
	return n.Decode(out)
}

// Check reports whether every document of a file can be read safely, for a
// reader that needs a decoder of its own. A file that is not valid YAML passes:
// the reader itself says what is wrong with it.
func Check(data []byte) error {
	d := yaml.NewDecoder(bytes.NewReader(data))
	m := &meter{}
	for {
		var n yaml.Node
		if d.Decode(&n) != nil {
			return nil
		}
		if err := m.check(&n); err != nil {
			return err
		}
	}
}

type cost struct{ pairs, repeats int }

func (c *cost) add(o cost) {
	c.pairs = min(c.pairs+o.pairs, maxPairs+1)
	c.repeats = min(c.repeats+o.repeats, maxRepeats+1)
}

type meter struct {
	total cost
	// named are the costs of the parts that have a name: the library reads
	// such a part again wherever the name is used.
	named map[*yaml.Node]cost
}

func (m *meter) check(n *yaml.Node) error {
	m.named = map[*yaml.Node]cost{}
	m.total.add(m.of(n))
	switch {
	case m.total.repeats > maxRepeats:
		return ErrRepeated
	case m.total.pairs > maxPairs:
		return ErrKeys
	}
	return nil
}

func (m *meter) of(n *yaml.Node) cost {
	if n.Kind == yaml.AliasNode {
		return m.named[n.Alias] // none yet: a part inside itself, which the library refuses
	}
	var c cost
	if n.Kind == yaml.MappingNode {
		type key struct {
			kind  yaml.Kind
			value string
		}
		seen := make(map[key]int, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := key{n.Content[i].Kind, n.Content[i].Value}
			c.add(cost{pairs: i / 2, repeats: seen[k]})
			seen[k]++
		}
	}
	for _, x := range n.Content {
		c.add(m.of(x))
	}
	if n.Anchor != "" {
		m.named[n] = c
	}
	return c
}
