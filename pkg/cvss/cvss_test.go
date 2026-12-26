// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cvss

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestREQ_DET022_ReferenceScores compares 1,200 vectors of each version with
// the numbers that FIRST's own calculators give for them
// (testdata/reference.txt was written by running those calculators).
func TestREQ_DET022_ReferenceScores(t *testing.T) {
	f, err := os.Open("testdata/reference.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n4, n3, bad := 0, 0, 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		p := strings.Fields(sc.Text())
		num := func(i int) float64 { x, _ := strconv.ParseFloat(p[i], 64); return x }
		if strings.HasPrefix(p[0], "CVSS:4.0") {
			n4++
			if got, ok := Score(p[0]); !ok || got != num(1) {
				bad++
				t.Errorf("%s = %v, want %v", p[0], got, num(1))
			}
			continue
		}
		n3++
		b, tm, e, ok := Score3(p[0])
		if !ok || b != num(1) || tm != num(2) || e != num(3) {
			bad++
			t.Errorf("%s = %v %v %v, want %v", p[0], b, tm, e, p[1:])
		}
		if bad > 20 {
			t.Fatal("too many differences")
		}
	}
	if n4 != 1200 || n3 != 1200 {
		t.Fatalf("compared %d and %d vectors", n4, n3)
	}
}

// TestREQ_DET022_PublishedExamples uses vectors and
// scores printed in FIRST's CVSS v4.0 examples document.
func TestREQ_DET022_PublishedExamples(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N":                                                                                      7.3,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N":                                                                                      7.7,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U":                                                                                  5.2,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N":                                                                                      8.3,
		"CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N/CR:H/IR:L/AR:L/MAV:N/MAC:H/MVC:H/MVI:L/MVA:L":                                         8.1,
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N":                                                                                      4.6,
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H":                                                                                      9.4,
		"CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:H/SA:N/S:P/V:D":                                                                              8.3,
		"CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/MAC:L/MAT:N/MVC:N/MVI:N/MVA:L":                                                    5.5,
		"CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:H/SI:N/SA:H":                                                                                      6.4,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N/E:U/CR:L/IR:L/AR:L":                                                                   2.7,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P/CR:L/IR:H/AR:L/MAV:L/MAC:H/MAT:N/MPR:N/MUI:N/MVC:N/MVI:H/MVA:L/MSC:N/MSI:S/MSA:L": 7.0,
		"CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MSI:S/S:P":                                                                            9.7,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:H/E:U/MAV:A/R:U/V:C":                                                                    2.4,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H":                                                                                      10,
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/MVC:N/MVI:N/MVA:N":                                                                0,
		"CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H":                                                                                                         7.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N":                                                                                                         6.1,
		"CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N":                                                                                                         6.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N/E:F/RL:O/RC:C":                                                                                           7.0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:H":                                                                                                         9.9,
		"CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H":                                                                                                         7.8,
	} {
		if got, ok := Score(v); !ok || got != want {
			t.Errorf("%s = %v, want %v", v, got, want)
		}
	}
	for _, v := range []string{"", "CVSS:2.0/AV:N", "CVSS:4.0/AV:N", "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"} {
		if s, ok := Score(v); ok {
			t.Errorf("%q gave %v", v, s)
		}
	}
	for s, want := range map[float64]string{10: "critical", 9: "critical", 8.9: "high", 6.9: "medium", 0.1: "low", 0: "none"} {
		if Rating(s) != want {
			t.Errorf("rating of %v = %s", s, Rating(s))
		}
	}
}
