// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

import (
	"errors"
	"math"
	"strings"
)

// CVSS3BaseScore computes the CVSS v3.0/v3.1 base score of a vector such as
// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" (FIRST specification,
// section 7). OSV records often carry only the vector.
func CVSS3BaseScore(vector string) (float64, error) {
	v := strings.TrimSpace(vector)
	if !strings.HasPrefix(v, "CVSS:3.0/") && !strings.HasPrefix(v, "CVSS:3.1/") {
		return 0, errors.New("not a CVSS 3 vector")
	}
	m := map[string]string{}
	for _, kv := range strings.Split(v[len("CVSS:3.x/"):], "/") {
		k, val, ok := strings.Cut(kv, ":")
		if !ok {
			return 0, errors.New("malformed CVSS 3 vector")
		}
		m[k] = val
	}
	weight := func(metric string, table map[string]float64) (float64, error) {
		w, ok := table[m[metric]]
		if !ok {
			return 0, errors.New("CVSS 3 vector lacks " + metric)
		}
		return w, nil
	}
	av, err := weight("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if err != nil {
		return 0, err
	}
	ac, err := weight("AC", map[string]float64{"L": 0.77, "H": 0.44})
	if err != nil {
		return 0, err
	}
	ui, err := weight("UI", map[string]float64{"N": 0.85, "R": 0.62})
	if err != nil {
		return 0, err
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, errors.New("CVSS 3 vector lacks S")
	}
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scope == "C" {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, err := weight("PR", prTable)
	if err != nil {
		return 0, err
	}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, err := weight("C", cia)
	if err != nil {
		return 0, err
	}
	i, err := weight("I", cia)
	if err != nil {
		return 0, err
	}
	a, err := weight("A", cia)
	if err != nil {
		return 0, err
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, nil
	}
	if scope == "U" {
		return roundUp(math.Min(impact+expl, 10)), nil
	}
	return roundUp(math.Min(1.08*(impact+expl), 10)), nil
}

// roundUp is the CVSS 3.1 Roundup function (smallest one-decimal value
// greater than or equal to the input, free of floating-point drift).
func roundUp(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}
