// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestScanSpeed times one kind of check on a folder of your choice:
//
//	KESTIRO_TEST_FOLDER=/src/grafana KESTIRO_TEST_KIND=secrets go test -run ScanSpeed -cpuprofile cpu.out ./pkg/scan
func TestScanSpeed(t *testing.T) {
	root := os.Getenv("KESTIRO_TEST_FOLDER")
	if root == "" {
		t.Skip("set KESTIRO_TEST_FOLDER to time a scan")
	}
	start := time.Now()
	res, err := Run(context.Background(), Options{Root: root, Kinds: []Kind{Kind(os.Getenv("KESTIRO_TEST_KIND"))}, Offline: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %d findings in %s", os.Getenv("KESTIRO_TEST_KIND"), len(res.Hits), time.Since(start).Round(time.Millisecond))
}
