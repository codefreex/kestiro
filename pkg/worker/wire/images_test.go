// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package wire

import (
	"regexp"
	"strings"
	"testing"
)

func TestDefaultImages(t *testing.T) {
	pinned := regexp.MustCompile(`^[a-z0-9./-]+:[a-z0-9.-]+@sha256:[a-f0-9]{64}$`)
	for name, img := range programImages {
		if !pinned.MatchString(img) {
			t.Errorf("%s: %s is not pinned", name, img)
		}
	}
	if !pinned.MatchString(KestiroImage) || strings.Contains(KestiroImage, strings.Repeat("0", 64)) {
		t.Errorf("the Kestiro image has no real digest: %s", KestiroImage)
	}
	for _, c := range []struct {
		kind    string
		command []string
		want    string
	}{
		{KindScan, nil, KestiroImage},
		{KindBenchmark, nil, KestiroImage},
		{KindThread, nil, KestiroImage},
		{KindVerify, []string{"python3", "-m", "pytest"}, imagePython},
		{KindVerify, []string{"/usr/bin/node", "proof.js"}, imageNode},
		{KindVerify, []string{"sh", "-c", "go test ./..."}, imageGo},
		{KindVerify, []string{"env", "CI=1", "bundle", "exec", "rspec"}, imageRuby},
		{KindVerify, []string{"./mvnw", "test"}, imageMaven},
		{KindVerify, []string{"sh", "proof.sh"}, imagePython},
		{KindVerify, nil, imagePython},
		{"something else", nil, ""},
	} {
		if got := DefaultImage(c.kind, c.command); got != c.want {
			t.Errorf("%s %v: %s, want %s", c.kind, c.command, got, c.want)
		}
	}
}
