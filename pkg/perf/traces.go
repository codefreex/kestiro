// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package perf

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Span is one timed operation of a trace.
type Span struct {
	Trace, Service, Version, Name string
	Start                         time.Time
	Took                          time.Duration
	Failed                        bool
}

// maxTraces is the most trace data read at once.
const maxTraces = 1 << 30

// ReadSpans reads traces as OpenTelemetry (OTLP) JSON, one document or one
// per line, as Jaeger JSON, or as Zipkin JSON. The file may be packed with
// gzip.
func ReadSpans(b []byte) ([]Span, error) {
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		if b, err = io.ReadAll(io.LimitReader(z, maxTraces+1)); err != nil {
			return nil, err
		}
		if len(b) > maxTraces {
			return nil, errors.New("the file is too large; use a shorter time range")
		}
	}
	b = bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
	if len(b) == 0 {
		return nil, errors.New("the file is empty")
	}
	if b[0] == '[' {
		return zipkin(b)
	}
	var out []Span
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var d struct {
			Resource []otlpResource `json:"resourceSpans"`
			Batches  []otlpResource `json:"batches"` // Grafana Tempo
			Data     []jaegerTrace  `json:"data"`
		}
		if err := dec.Decode(&d); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("read the traces: %w", err)
		}
		for _, r := range append(d.Resource, d.Batches...) {
			out = append(out, r.spans()...)
		}
		for _, t := range d.Data {
			out = append(out, t.spans()...)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no traces found; Kestiro reads OpenTelemetry (OTLP), Jaeger and Zipkin JSON")
	}
	return out, nil
}

// otlpNumber is a 64-bit number, which JSON gives as text.
type otlpNumber int64

func (n *otlpNumber) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseInt(strings.Trim(string(b), `"`), 10, 64)
	*n = otlpNumber(v)
	return err
}

type otlpResource struct {
	Resource struct {
		Attributes []struct {
			Key   string `json:"key"`
			Value struct {
				String string `json:"stringValue"`
			} `json:"value"`
		} `json:"attributes"`
	} `json:"resource"`
	Scopes []struct {
		Spans []struct {
			Trace  string     `json:"traceId"`
			Name   string     `json:"name"`
			Start  otlpNumber `json:"startTimeUnixNano"`
			End    otlpNumber `json:"endTimeUnixNano"`
			Status struct {
				Code any `json:"code"`
			} `json:"status"`
		} `json:"spans"`
	} `json:"scopeSpans"`
}

func (r otlpResource) spans() (out []Span) {
	at := map[string]string{}
	for _, a := range r.Resource.Attributes {
		at[a.Key] = a.Value.String
	}
	for _, sc := range r.Scopes {
		for _, s := range sc.Spans {
			if s.End < s.Start || s.Start == 0 {
				continue
			}
			code := fmt.Sprint(s.Status.Code)
			out = append(out, Span{Trace: s.Trace, Service: at["service.name"], Version: at["service.version"], Name: s.Name,
				Start: time.Unix(0, int64(s.Start)), Took: time.Duration(s.End - s.Start), Failed: code == "2" || code == "STATUS_CODE_ERROR"})
		}
	}
	return out
}

type jaegerTag struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
}

func tag(ts []jaegerTag, key string) string {
	for _, t := range ts {
		if t.Key == key {
			return fmt.Sprint(t.Value)
		}
	}
	return ""
}

type jaegerTrace struct {
	Spans []struct {
		Trace   string      `json:"traceID"`
		Name    string      `json:"operationName"`
		Start   int64       `json:"startTime"` // microseconds
		Took    int64       `json:"duration"`
		Process string      `json:"processID"`
		Tags    []jaegerTag `json:"tags"`
	} `json:"spans"`
	Processes map[string]struct {
		Service string      `json:"serviceName"`
		Tags    []jaegerTag `json:"tags"`
	} `json:"processes"`
}

func (t jaegerTrace) spans() (out []Span) {
	for _, s := range t.Spans {
		p := t.Processes[s.Process]
		out = append(out, Span{Trace: s.Trace, Service: p.Service, Version: tag(p.Tags, "service.version"), Name: s.Name,
			Start: time.UnixMicro(s.Start), Took: time.Duration(s.Took) * time.Microsecond, Failed: tag(s.Tags, "error") == "true"})
	}
	return out
}

type zipkinSpan struct {
	Trace string `json:"traceId"`
	Name  string `json:"name"`
	Start int64  `json:"timestamp"` // microseconds
	Took  int64  `json:"duration"`
	Local struct {
		Service string `json:"serviceName"`
	} `json:"localEndpoint"`
	Tags map[string]string `json:"tags"`
}

func zipkin(b []byte) (out []Span, err error) {
	var list []zipkinSpan
	if json.Unmarshal(b, &list) != nil {
		var traces [][]zipkinSpan // as the Zipkin server gives them
		if err := json.Unmarshal(b, &traces); err != nil {
			return nil, fmt.Errorf("read the traces: %w", err)
		}
		list = nil
		for _, t := range traces {
			list = append(list, t...)
		}
	}
	for _, s := range list {
		if s.Start == 0 || s.Took == 0 {
			continue
		}
		_, failed := s.Tags["error"]
		out = append(out, Span{Trace: s.Trace, Service: s.Local.Service, Version: s.Tags["service.version"], Name: s.Name,
			Start: time.UnixMicro(s.Start), Took: time.Duration(s.Took) * time.Microsecond, Failed: failed})
	}
	if len(out) == 0 {
		return nil, errors.New("the traces have no timed operations")
	}
	return out, nil
}

// Split tells to which side of the change a span belongs.
type Split struct {
	At                          time.Time     // time of the change, or
	BeforeVersion, AfterVersion string        // the two versions
	Skip                        time.Duration // time right after the change that does not count
	Service                     string        // only this service, when set
}

func (sp Split) side(s Span) (after, ok bool) {
	if sp.Service != "" && s.Service != sp.Service || s.Failed {
		return false, false // a request that failed fast or timed out says nothing about speed
	}
	if sp.AfterVersion != "" {
		return s.Version == sp.AfterVersion, s.Version == sp.AfterVersion || s.Version == sp.BeforeVersion
	}
	if s.Start.Before(sp.At) {
		return false, !s.Start.Add(s.Took).After(sp.At)
	}
	return true, !s.Start.Before(sp.At.Add(sp.Skip))
}

// OperationSeries sorts spans into operations. Each trace counts once for an
// operation: calls of one request are not independent, and counting each of
// them would make the answer look surer than it is.
func OperationSeries(spans []Span, sp Split) []Series {
	type sum struct {
		at    time.Time
		total float64
		n     float64
	}
	type sides [2]map[string]*sum
	ops := map[string]*sides{}
	for _, s := range spans {
		after, ok := sp.side(s)
		if !ok {
			continue
		}
		name := s.Service + ": " + s.Name
		if ops[name] == nil {
			ops[name] = &sides{{}, {}}
		}
		m := ops[name][0]
		if after {
			m = ops[name][1]
		}
		t := m[s.Trace]
		if t == nil {
			t = &sum{at: s.Start}
			m[s.Trace] = t
		}
		t.total += float64(s.Took) / float64(time.Millisecond)
		t.n++
	}
	values := func(m map[string]*sum) []float64 {
		list := make([]*sum, 0, len(m))
		for _, t := range m {
			list = append(list, t)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].at.Before(list[j].at) })
		out := make([]float64, len(list))
		for i, t := range list {
			out[i] = t.total / t.n
		}
		return out
	}
	var out []Series
	for name, s := range ops {
		x := Series{Name: name, Unit: "ms", Before: values(s[0]), After: values(s[1])}
		x.Usual = Drift(x.Before)
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
