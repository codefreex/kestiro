// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Prometheus checks that a query stays under a limit. It works with every
// server that has the Prometheus query interface.
// https://prometheus.io/docs/prometheus/latest/querying/api/
type Prometheus struct {
	URL    string
	Query  string
	Max    float64
	Header http.Header
	Client *http.Client
}

// Check is the health check for a rollout.
func (p Prometheus) Check(ctx context.Context) error {
	v, ok, err := p.value(ctx)
	if err != nil {
		return err
	}
	if ok && v > p.Max {
		return fmt.Errorf("the value is %s, the limit is %s", number(v), number(p.Max))
	}
	return nil
}

func number(v float64) string { return strconv.FormatFloat(v, 'g', 4, 64) }

// value gives the largest value of the answer. ok is false when there is no
// data, which is usual just after a start.
func (p Prometheus) value(ctx context.Context) (v float64, ok bool, err error) {
	c := p.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second, CheckRedirect: keepHeadersThere}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.URL, "/")+"/api/v1/query", strings.NewReader(url.Values{"query": {p.Query}}.Encode()))
	if err != nil {
		return 0, false, errors.New("the address of the metrics server is not valid")
	}
	for k, h := range p.Header {
		req.Header[k] = h
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		return 0, false, errors.New("the metrics server does not answer")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, false, err
	}
	var d struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			Type   string          `json:"resultType"`
			Result json.RawMessage `json:"result"`
		} `json:"data"`
	}
	if json.Unmarshal(b, &d) != nil || d.Status == "" {
		return 0, false, fmt.Errorf("the metrics server answers with status %d", resp.StatusCode)
	}
	if d.Status != "success" {
		return 0, false, fmt.Errorf("the metrics server refuses the query: %s", clip(d.Error, 200))
	}
	var points [][2]any
	switch d.Data.Type {
	case "scalar":
		var one [2]any
		err = json.Unmarshal(d.Data.Result, &one)
		points = append(points, one)
	case "vector":
		var list []struct {
			Value [2]any `json:"value"`
		}
		err = json.Unmarshal(d.Data.Result, &list)
		for _, x := range list {
			points = append(points, x.Value)
		}
	default:
		return 0, false, errors.New("the query must give one value for now, not a range")
	}
	if err != nil {
		return 0, false, err
	}
	v = math.Inf(-1)
	for _, x := range points {
		s, _ := x[1].(string)
		if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) {
			v, ok = max(v, f), true
		}
	}
	return v, ok, nil
}
