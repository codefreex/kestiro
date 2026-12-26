// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package perf

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Results are the measurements in a benchmark file: name to values. Unit is
// the same for all of them.
type Results struct {
	Unit   string
	Values map[string][]float64
}

func (r *Results) add(name string, v ...float64) {
	if r.Values == nil {
		r.Values = map[string][]float64{}
	}
	if len(v) > 0 {
		r.Values[name] = append(r.Values[name], v...)
	}
}

// ReadResults reads the output of common benchmark programs: go test -bench,
// hyperfine, pytest-benchmark, Google Benchmark, JMH, or plain numbers.
func ReadResults(b []byte) (Results, error) {
	b = bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
	if len(b) == 0 {
		return Results{}, errors.New("the file is empty")
	}
	read := readText
	switch b[0] {
	case '{':
		read = readObject
	case '[':
		read = readList
	}
	r, err := read(b)
	if err == nil && len(r.Values) == 0 {
		err = errors.New("no measurements found; Kestiro reads go test -bench, hyperfine, pytest-benchmark, Google Benchmark, JMH and plain numbers")
	}
	return r, err
}

func readText(b []byte) (r Results, err error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 1 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				r.add("measurements", v)
			}
			continue
		}
		if len(f) < 4 || !strings.HasPrefix(f[0], "Benchmark") {
			continue
		}
		for i := 2; i+1 < len(f); i += 2 {
			if v, err := strconv.ParseFloat(f[i], 64); err == nil && f[i+1] == "ns/op" {
				r.Unit = "ns"
				name := f[0]
				if i := strings.LastIndex(name, "-"); i > 0 { // the number of processors
					if _, err := strconv.Atoi(name[i+1:]); err == nil {
						name = name[:i]
					}
				}
				r.add(name, v)
			}
		}
	}
	return r, sc.Err()
}

// readList reads JMH results or a list of numbers.
func readList(b []byte) (r Results, err error) {
	var numbers []float64
	if json.Unmarshal(b, &numbers) == nil {
		r.add("measurements", numbers...)
		return r, nil
	}
	var jmh []struct {
		Benchmark string            `json:"benchmark"`
		Mode      string            `json:"mode"`
		Params    map[string]string `json:"params"`
		Primary   struct {
			Unit string      `json:"scoreUnit"`
			Raw  [][]float64 `json:"rawData"`
		} `json:"primaryMetric"`
	}
	if err := json.Unmarshal(b, &jmh); err != nil {
		return r, fmt.Errorf("read the file: %w", err)
	}
	for _, j := range jmh {
		if j.Mode == "thrpt" {
			return r, fmt.Errorf("%s was measured as throughput; run JMH with -bm avgt", j.Benchmark)
		}
		var ps []string
		for k, v := range j.Params {
			ps = append(ps, k+"="+v)
		}
		sort.Strings(ps)
		name := j.Benchmark
		if len(ps) > 0 {
			name += " (" + strings.Join(ps, ", ") + ")"
		}
		r.Unit = strings.TrimSuffix(j.Primary.Unit, "/op")
		for _, fork := range j.Primary.Raw {
			r.add(name, fork...)
		}
	}
	return r, nil
}

// readObject reads hyperfine, pytest-benchmark and Google Benchmark results.
func readObject(b []byte) (r Results, err error) {
	var d struct {
		Hyperfine []struct {
			Command string    `json:"command"`
			Times   []float64 `json:"times"`
		} `json:"results"`
		Benchmarks []struct {
			Name  string `json:"name"`
			Full  string `json:"fullname"`
			Stats struct {
				Data []float64 `json:"data"`
			} `json:"stats"` // pytest-benchmark
			RunType string  `json:"run_type"` // Google Benchmark
			RunName string  `json:"run_name"`
			Real    float64 `json:"real_time"`
			Unit    string  `json:"time_unit"`
		} `json:"benchmarks"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return r, fmt.Errorf("read the file: %w", err)
	}
	for _, h := range d.Hyperfine {
		r.Unit = "s"
		r.add(h.Command, h.Times...)
	}
	for _, x := range d.Benchmarks {
		if len(x.Stats.Data) > 0 {
			r.Unit = "s"
			r.add(x.Full, x.Stats.Data...)
		}
		if x.RunType != "iteration" {
			continue
		}
		scale := map[string]float64{"ns": 1, "us": 1e3, "ms": 1e6, "s": 1e9}[x.Unit]
		if scale == 0 {
			return r, fmt.Errorf("%s uses the unknown unit %q", x.Name, x.Unit)
		}
		r.Unit = "ns"
		r.add(x.RunName, x.Real*scale)
	}
	if len(d.Benchmarks) > 0 && len(r.Values) == 0 {
		return r, errors.New("the file has only totals; run pytest with --benchmark-save-data")
	}
	return r, nil
}

// Pair lines up two files. Names that are in one of them only are returned
// apart. When both files have one entry, the names do not have to match.
func Pair(before, after Results) (all []Series, onlyBefore, onlyAfter []string) {
	single := len(before.Values) == 1 && len(after.Values) == 1
	for name, v := range before.Values {
		w, ok := after.Values[name]
		if single {
			for _, w = range after.Values {
				ok = true
			}
		}
		if ok {
			all = append(all, Series{Name: name, Unit: after.Unit, Before: v, After: w})
		} else {
			onlyBefore = append(onlyBefore, name)
		}
	}
	for name := range after.Values {
		if _, ok := before.Values[name]; !ok && !single {
			onlyAfter = append(onlyAfter, name)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	sort.Strings(onlyBefore)
	sort.Strings(onlyAfter)
	return all, onlyBefore, onlyAfter
}
