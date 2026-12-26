// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package cvss works out the numbers of CVSS 4.0 and CVSS 3.x vectors the
// way FIRST's specifications define them.
package cvss

import (
	"math"
	"strings"
)

// metrics splits a vector into its parts. ok is false when a part is not
// name:value or stands there twice.
func metrics(v string) (map[string]string, bool) {
	m := map[string]string{}
	for _, p := range strings.Split(v, "/") {
		k, val, ok := strings.Cut(p, ":")
		if !ok || val == "" || m[k] != "" {
			return nil, false
		}
		m[k] = val
	}
	return m, true
}

// Score returns the number of a CVSS 4.0, 3.1 or 3.0 vector: with its threat
// and environment parts when it has them, otherwise the base score.
func Score(vector string) (float64, bool) {
	v := strings.TrimSpace(vector)
	if strings.HasPrefix(v, "CVSS:4.0/") {
		return score4(v[9:])
	}
	if strings.HasPrefix(v, "CVSS:3.1/") || strings.HasPrefix(v, "CVSS:3.0/") {
		_, _, env, ok := scores3(v[9:])
		return env, ok
	}
	return 0, false
}

// Rating is the word for a score that both versions use.
func Rating(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "none"
}

// table4 holds the score of the worst vector of every group of CVSS 4.0
// vectors (section 8 of the specification). The numbers come from the
// published calculator, Copyright FIRST, Red Hat, and contributors,
// BSD-2-Clause.
var table4 = map[int]float64{
	0: 10, 1: 9.9, 10: 9.8, 11: 9.5, 20: 9.5, 21: 9.2, 100: 10, 101: 9.6,
	110: 9.3, 111: 8.7, 120: 9.1, 121: 8.1, 200: 9.3, 201: 9, 210: 8.9, 211: 8,
	220: 8.1, 221: 6.8, 1000: 9.8, 1001: 9.5, 1010: 9.5, 1011: 9.2, 1020: 9, 1021: 8.4,
	1100: 9.3, 1101: 9.2, 1110: 8.9, 1111: 8.1, 1120: 8.1, 1121: 6.5, 1200: 8.8, 1201: 8,
	1210: 7.8, 1211: 7, 1220: 6.9, 1221: 4.8, 2001: 9.2, 2011: 8.2, 2021: 7.2, 2101: 7.9,
	2111: 6.9, 2121: 5, 2201: 6.9, 2211: 5.5, 2221: 2.7, 10000: 9.9, 10001: 9.7, 10010: 9.5,
	10011: 9.2, 10020: 9.2, 10021: 8.5, 10100: 9.5, 10101: 9.1, 10110: 9, 10111: 8.3, 10120: 8.4,
	10121: 7.1, 10200: 9.2, 10201: 8.1, 10210: 8.2, 10211: 7.1, 10220: 7.2, 10221: 5.3, 11000: 9.5,
	11001: 9.3, 11010: 9.2, 11011: 8.5, 11020: 8.5, 11021: 7.3, 11100: 9.2, 11101: 8.2, 11110: 8,
	11111: 7.2, 11120: 7, 11121: 5.9, 11200: 8.4, 11201: 7, 11210: 7.1, 11211: 5.2, 11220: 5,
	11221: 3, 12001: 8.6, 12011: 7.5, 12021: 5.2, 12101: 7.1, 12111: 5.2, 12121: 2.9, 12201: 6.3,
	12211: 2.9, 12221: 1.7, 100000: 9.8, 100001: 9.5, 100010: 9.4, 100011: 8.7, 100020: 9.1, 100021: 8.1,
	100100: 9.4, 100101: 8.9, 100110: 8.6, 100111: 7.4, 100120: 7.7, 100121: 6.4, 100200: 8.7, 100201: 7.5,
	100210: 7.4, 100211: 6.3, 100220: 6.3, 100221: 4.9, 101000: 9.4, 101001: 8.9, 101010: 8.8, 101011: 7.7,
	101020: 7.6, 101021: 6.7, 101100: 8.6, 101101: 7.6, 101110: 7.4, 101111: 5.8, 101120: 5.9, 101121: 5,
	101200: 7.2, 101201: 5.7, 101210: 5.7, 101211: 5.2, 101220: 5.2, 101221: 2.5, 102001: 8.3, 102011: 7,
	102021: 5.4, 102101: 6.5, 102111: 5.8, 102121: 2.6, 102201: 5.3, 102211: 2.1, 102221: 1.3, 110000: 9.5,
	110001: 9, 110010: 8.8, 110011: 7.6, 110020: 7.6, 110021: 7, 110100: 9, 110101: 7.7, 110110: 7.5,
	110111: 6.2, 110120: 6.1, 110121: 5.3, 110200: 7.7, 110201: 6.6, 110210: 6.8, 110211: 5.9, 110220: 5.2,
	110221: 3, 111000: 8.9, 111001: 7.8, 111010: 7.6, 111011: 6.7, 111020: 6.2, 111021: 5.8, 111100: 7.4,
	111101: 5.9, 111110: 5.7, 111111: 5.7, 111120: 4.7, 111121: 2.3, 111200: 6.1, 111201: 5.2, 111210: 5.7,
	111211: 2.9, 111220: 2.4, 111221: 1.6, 112001: 7.1, 112011: 5.9, 112021: 3, 112101: 5.8, 112111: 2.6,
	112121: 1.5, 112201: 2.3, 112211: 1.3, 112221: 0.6, 200000: 9.3, 200001: 8.7, 200010: 8.6, 200011: 7.2,
	200020: 7.5, 200021: 5.8, 200100: 8.6, 200101: 7.4, 200110: 7.4, 200111: 6.1, 200120: 5.6, 200121: 3.4,
	200200: 7, 200201: 5.4, 200210: 5.2, 200211: 4, 200220: 4, 200221: 2.2, 201000: 8.5, 201001: 7.5,
	201010: 7.4, 201011: 5.5, 201020: 6.2, 201021: 5.1, 201100: 7.2, 201101: 5.7, 201110: 5.5, 201111: 4.1,
	201120: 4.6, 201121: 1.9, 201200: 5.3, 201201: 3.6, 201210: 3.4, 201211: 1.9, 201220: 1.9, 201221: 0.8,
	202001: 6.4, 202011: 5.1, 202021: 2, 202101: 4.7, 202111: 2.1, 202121: 1.1, 202201: 2.4, 202211: 0.9,
	202221: 0.4, 210000: 8.8, 210001: 7.5, 210010: 7.3, 210011: 5.3, 210020: 6, 210021: 5, 210100: 7.3,
	210101: 5.5, 210110: 5.9, 210111: 4, 210120: 4.1, 210121: 2, 210200: 5.4, 210201: 4.3, 210210: 4.5,
	210211: 2.2, 210220: 2, 210221: 1.1, 211000: 7.5, 211001: 5.5, 211010: 5.8, 211011: 4.5, 211020: 4,
	211021: 2.1, 211100: 6.1, 211101: 5.1, 211110: 4.8, 211111: 1.8, 211120: 2, 211121: 0.9, 211200: 4.6,
	211201: 1.8, 211210: 1.7, 211211: 0.7, 211220: 0.8, 211221: 0.2, 212001: 5.3, 212011: 2.4, 212021: 1.4,
	212101: 2.4, 212111: 1.2, 212121: 0.5, 212201: 1, 212211: 0.3, 212221: 0.1,
}

// worst4 are the worst vectors of each group, as [metric]level lists: the
// level is how many steps a value is from the worst one.
var (
	worstEQ1 = [][][3]int{{{0, 0, 0}}, {{1, 0, 0}, {0, 1, 0}, {0, 0, 1}}, {{3, 0, 0}, {1, 1, 1}}} // AV PR UI
	worstEQ2 = [][][2]int{{{0, 0}}, {{1, 0}, {0, 1}}}                                             // AC AT
	worstEQ4 = [][3]int{{1, 0, 0}, {1, 1, 1}, {2, 2, 2}}                                          // SC SI SA
	// VC VI VA CR IR AR, by group 3 and group 6
	worstEQ36 = map[[2]int][][6]int{
		{0, 0}: {{0, 0, 0, 0, 0, 0}},
		{0, 1}: {{0, 0, 1, 1, 1, 0}, {0, 0, 0, 1, 1, 1}},
		{1, 0}: {{1, 0, 0, 0, 0, 0}, {0, 1, 0, 0, 0, 0}},
		{1, 1}: {{1, 0, 1, 0, 1, 0}, {1, 0, 0, 0, 1, 1}, {0, 1, 0, 1, 0, 1}, {0, 1, 1, 1, 0, 0}, {1, 1, 0, 0, 0, 1}},
		{2, 1}: {{1, 1, 1, 0, 0, 0}},
	}
	depthEQ1  = []float64{1, 4, 5}
	depthEQ2  = []float64{1, 2}
	depthEQ36 = map[[2]int]float64{{0, 0}: 7, {0, 1}: 6, {1, 0}: 8, {1, 1}: 8, {2, 1}: 10}
	depthEQ4  = []float64{6, 5, 4}
)

// levels4 orders the values of each metric from worst to best.
var levels4 = map[string]string{"AV": "NALP", "PR": "NLH", "UI": "NPA", "AC": "LH", "AT": "NP", "VC": "HLN", "VI": "HLN", "VA": "HLN",
	"SC": "SHLN", "SI": "SHLN", "SA": "SHLN", "CR": "HML", "IR": "HML", "AR": "HML", "E": "APU"}

var base4 = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

func score4(v string) (float64, bool) {
	m, ok := metrics(v)
	if !ok {
		return 0, false
	}
	for _, k := range base4 {
		if m[k] == "" || strings.Contains("SC SI SA", k) && m[k] == "S" {
			return 0, false
		}
	}
	// lv is how far a metric is from its worst value, after the changes
	// that the environment part makes.
	bad := false
	lv := func(k string) int {
		val := m[k]
		switch k {
		case "E", "CR", "IR", "AR":
			if val == "" || val == "X" {
				return 0
			}
		default:
			if mod := m["M"+k]; mod != "" && mod != "X" {
				val = mod
			}
		}
		i := strings.Index(levels4[k], val)
		if i < 0 || len(val) != 1 {
			bad = true
			return 0
		}
		return i
	}
	av, pr, ui, ac, at := lv("AV"), lv("PR"), lv("UI"), lv("AC"), lv("AT")
	c := [6]int{lv("VC"), lv("VI"), lv("VA"), lv("CR"), lv("IR"), lv("AR")}
	s := [3]int{lv("SC"), lv("SI"), lv("SA")}
	e := lv("E")
	if bad || s[0] == 0 {
		return 0, false
	}
	if c[0] == 2 && c[1] == 2 && c[2] == 2 && s == [3]int{3, 3, 3} {
		return 0, true
	}
	var eq [7]int
	switch {
	case av == 0 && pr == 0 && ui == 0:
		eq[1] = 0
	case (av == 0 || pr == 0 || ui == 0) && av != 3:
		eq[1] = 1
	default:
		eq[1] = 2
	}
	if ac != 0 || at != 0 {
		eq[2] = 1
	}
	switch {
	case c[0] == 0 && c[1] == 0:
		eq[3] = 0
	case c[0] == 0 || c[1] == 0 || c[2] == 0:
		eq[3] = 1
	default:
		eq[3] = 2
	}
	switch {
	case s[1] == 0 || s[2] == 0:
		eq[4] = 0
	case s[0] == 1 || s[1] == 1 || s[2] == 1:
		eq[4] = 1
	default:
		eq[4] = 2
	}
	eq[5], eq[6] = e, 1
	for i := 0; i < 3; i++ {
		if c[i] == 0 && c[i+3] == 0 {
			eq[6] = 0
		}
	}
	at4 := func(n [7]int) (float64, bool) {
		for i, top := range []int{0, 2, 1, 2, 2, 2, 1} {
			if n[i] > top {
				return 0, false
			}
		}
		x, ok := table4[n[1]*100000+n[2]*10000+n[3]*1000+n[4]*100+n[5]*10+n[6]]
		return x, ok
	}
	value, ok := at4(eq)
	if !ok {
		return 0, false
	}
	next := func(i int) (float64, bool) { n := eq; n[i]++; return at4(n) }

	// Distances to the worst vector of the group, in steps of 0.1. The
	// order of the sums follows the published calculator, so that rounding
	// agrees with it in every case.
	d1, d2, d36, d4 := 0.0, 0.0, 0.0, 0.0
	for _, w := range worstEQ1[eq[1]] {
		if av >= w[0] && pr >= w[1] && ui >= w[2] {
			d1 = steps(av, w[0]) + steps(pr, w[1]) + steps(ui, w[2])
			break
		}
	}
	for _, w := range worstEQ2[eq[2]] {
		if ac >= w[0] && at >= w[1] {
			d2 = steps(ac, w[0]) + steps(at, w[1])
			break
		}
	}
	k36 := [2]int{eq[3], eq[6]}
worst:
	for _, w := range worstEQ36[k36] {
		for i := range w {
			if c[i] < w[i] {
				continue worst
			}
		}
		d36 = 0
		for i := range w {
			d36 += steps(c[i], w[i])
		}
		break
	}
	w4 := worstEQ4[eq[4]]
	for i := range w4 {
		d4 += steps(s[i], w4[i])
	}

	sum, n := 0.0, 0.0
	add := func(lower float64, ok bool, d, depth float64) {
		if ok {
			n++
			sum += (value - lower) * (d / (depth * 0.1))
		}
	}
	x, ok := next(1)
	add(x, ok, d1, depthEQ1[eq[1]])
	x, ok = next(2)
	add(x, ok, d2, depthEQ2[eq[2]])
	switch k36 {
	case [2]int{0, 0}:
		l, lok := next(6)
		r, rok := next(3)
		if !lok || rok && !(l > r) {
			l, lok = r, rok
		}
		x, ok = l, lok
	case [2]int{1, 0}:
		x, ok = next(6)
	default:
		x, ok = next(3)
	}
	add(x, ok, d36, depthEQ36[k36])
	x, ok = next(4)
	add(x, ok, d4, depthEQ4[eq[4]])
	if _, ok = next(5); ok {
		n++
	}
	if n > 0 {
		value -= sum / n
	}
	value = math.Max(0, math.Min(10, value))
	return math.Floor(value*10+0.5) / 10, true
}

// steps is the distance between two levels of a metric.
func steps(a, b int) float64 { return tenth[a] - tenth[b] }

var tenth = [4]float64{0.0, 0.1, 0.2, 0.3}

var (
	av3 = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	ac3 = map[string]float64{"L": 0.77, "H": 0.44}
	ui3 = map[string]float64{"N": 0.85, "R": 0.62}
	ci3 = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	rq3 = map[string]float64{"X": 1, "H": 1.5, "M": 1, "L": 0.5}
	pr3 = map[string]map[string]float64{"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
	e3  = map[string]float64{"X": 1, "H": 1, "F": 0.97, "P": 0.94, "U": 0.91}
	rl3 = map[string]float64{"X": 1, "U": 1, "W": 0.97, "T": 0.96, "O": 0.95}
	rc3 = map[string]float64{"X": 1, "C": 1, "R": 0.96, "U": 0.92}
)

// Score3 returns the base, temporal and environmental score of a CVSS 3.0 or
// 3.1 vector.
func Score3(vector string) (base, temporal, environmental float64, ok bool) {
	v := strings.TrimSpace(vector)
	if !strings.HasPrefix(v, "CVSS:3.1/") && !strings.HasPrefix(v, "CVSS:3.0/") {
		return 0, 0, 0, false
	}
	return scores3(v[9:])
}

func scores3(v string) (base, temporal, environmental float64, ok bool) {
	m, ok := metrics(v)
	if !ok {
		return 0, 0, 0, false
	}
	bad := false
	get := func(t map[string]float64, k string) float64 {
		x, ok := t[k]
		bad = bad || !ok
		return x
	}
	opt := func(k string) string {
		if m[k] == "" {
			return "X"
		}
		return m[k]
	}
	mod := func(k string) string {
		if x := opt("M" + k); x != "X" {
			return x
		}
		return m[k]
	}
	scope := m["S"]
	if pr3[scope] == nil {
		return 0, 0, 0, false
	}
	iss := 1 - (1-get(ci3, m["C"]))*(1-get(ci3, m["I"]))*(1-get(ci3, m["A"]))
	impact := 6.42 * iss
	if scope == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	expl := 8.22 * get(av3, m["AV"]) * get(ac3, m["AC"]) * get(pr3[scope], m["PR"]) * get(ui3, m["UI"])
	switch {
	case impact <= 0:
	case scope == "U":
		base = roundUp(math.Min(expl+impact, 10))
	default:
		base = roundUp(math.Min(1.08*(expl+impact), 10))
	}
	e, rl, rc := get(e3, opt("E")), get(rl3, opt("RL")), get(rc3, opt("RC"))
	temporal = roundUp(base * e * rl * rc)

	ms := mod("S")
	if pr3[ms] == nil {
		return 0, 0, 0, false
	}
	miss := math.Min(1-(1-get(ci3, mod("C"))*get(rq3, opt("CR")))*(1-get(ci3, mod("I"))*get(rq3, opt("IR")))*(1-get(ci3, mod("A"))*get(rq3, opt("AR"))), 0.915)
	impact = 6.42 * miss
	if ms == "C" {
		impact = 7.52*(miss-0.029) - 3.25*math.Pow(miss*0.9731-0.02, 13)
	}
	expl = 8.22 * get(av3, mod("AV")) * get(ac3, mod("AC")) * get(pr3[ms], mod("PR")) * get(ui3, mod("UI"))
	switch {
	case impact <= 0:
	case ms == "U":
		environmental = roundUp(roundUp(math.Min(impact+expl, 10)) * e * rl * rc)
	default:
		environmental = roundUp(roundUp(math.Min(1.08*(impact+expl), 10)) * e * rl * rc)
	}
	return base, temporal, environmental, !bad
}

// roundUp gives the smallest number with one decimal that is not less than
// x, worked out in whole numbers so that no fraction is lost.
func roundUp(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}
