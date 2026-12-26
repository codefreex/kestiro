// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rewind

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
)

// A plan with tens of thousands of rows is many megabytes, more than MySQL
// and MariaDB take in one statement, so large plans are stored compressed.

const (
	packedPrefix = "gz:"
	packFrom     = 64 << 10
	unpackMost   = 2 << 30
)

func packPlan(p *Plan) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	if len(b) < packFrom {
		return string(b), nil
	}
	var buf bytes.Buffer
	buf.WriteString(packedPrefix)
	enc := base64.NewEncoder(base64.StdEncoding, &buf)
	z := gzip.NewWriter(enc)
	if _, err := z.Write(b); err != nil {
		return "", err
	}
	if err := z.Close(); err != nil {
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func unpackPlan(s string) (*Plan, error) {
	var r io.Reader = strings.NewReader(s)
	if rest, ok := strings.CutPrefix(s, packedPrefix); ok {
		z, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(rest)))
		if err != nil {
			return nil, err
		}
		defer z.Close()
		r = io.LimitReader(z, unpackMost)
	}
	dec := json.NewDecoder(r)
	dec.UseNumber()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	return &p, nil
}
