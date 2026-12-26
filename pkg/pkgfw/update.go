// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package pkgfw

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/store"
)

// DefaultOSVBase is where OSV publishes per-ecosystem exports.
const DefaultOSVBase = "https://osv-vulnerabilities.storage.googleapis.com"

const maxExport = 4 << 30

// Dir returns the folder that holds downloaded advisory lists
// (~/.kestiro/pkgfw), creating it 0700.
func Dir() (string, error) {
	h, err := store.Home()
	if err != nil {
		return "", err
	}
	d := filepath.Join(h, "pkgfw")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", d, err)
	}
	return d, nil
}

// UpdateOptions configure Update.
type UpdateOptions struct {
	Dir        string
	Ecosystems []string
	BaseURL    string
	Client     *http.Client
}

// UpdateResult counts what was stored per ecosystem.
type UpdateResult struct {
	Ecosystem string `json:"ecosystem"`
	Total     int    `json:"advisories"`
	Malicious int    `json:"malicious"`
	File      string `json:"file"`
}

// Update downloads the OSV export of each ecosystem (malicious-package
// reports and vulnerabilities) and stores a compact copy as
// osv-<ecosystem>.jsonl in the folder, replacing the previous one only once
// the new one is complete.
func Update(ctx context.Context, o UpdateOptions) ([]UpdateResult, error) {
	if o.BaseURL == "" {
		o.BaseURL = DefaultOSVBase
	}
	if o.Dir == "" {
		// Without a folder the lists would land in the working directory
		// (and LoadDefault would never find them).
		d, err := Dir()
		if err != nil {
			return nil, err
		}
		o.Dir = d
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 30 * time.Minute}
	}
	if len(o.Ecosystems) == 0 {
		o.Ecosystems = []string{NPM, PyPI}
	}
	var out []UpdateResult
	for _, eco := range o.Ecosystems {
		r, err := updateOne(ctx, o, eco)
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}

func updateOne(ctx context.Context, o UpdateOptions, eco string) (UpdateResult, error) {
	res := UpdateResult{Ecosystem: eco}
	u := strings.TrimRight(o.BaseURL, "/") + "/" + eco + "/all.zip"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("User-Agent", "kestiro-pkgfw/"+core.Version)
	resp, err := o.Client.Do(req)
	if err != nil {
		return res, fmt.Errorf("download the %s advisory list: %w", eco, scrub(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("download the %s advisory list: the server answered %s", eco, resp.Status)
	}
	tmpZip, err := os.CreateTemp(o.Dir, "osv-*.zip.part")
	if err != nil {
		return res, err
	}
	defer os.Remove(tmpZip.Name())
	n, err := io.Copy(tmpZip, io.LimitReader(resp.Body, maxExport+1))
	tmpZip.Close()
	if err != nil {
		return res, fmt.Errorf("download the %s advisory list: %w", eco, err)
	}
	if n > maxExport {
		return res, fmt.Errorf("the %s advisory list is larger than expected; not used", eco)
	}
	zr, err := zip.OpenReader(tmpZip.Name())
	if err != nil {
		return res, fmt.Errorf("the %s advisory list is not a valid zip file: %w", eco, err)
	}
	defer zr.Close()
	final := filepath.Join(o.Dir, "osv-"+eco+".jsonl")
	tmp, err := os.CreateTemp(o.Dir, "osv-*.jsonl.part")
	if err != nil {
		return res, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	w := bufio.NewWriterSize(tmp, 1<<20)
	enc := json.NewEncoder(w)
	for _, f := range zr.File {
		if !strings.HasSuffix(strings.ToLower(f.Name), ".json") || f.UncompressedSize64 > 16<<20 {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			tmp.Close()
			return res, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 16<<20))
		rc.Close()
		if err != nil {
			tmp.Close()
			return res, err
		}
		list, err := ParseOSV(b)
		if err != nil {
			continue
		}
		for _, adv := range list {
			if adv.Withdrawn != "" {
				continue
			}
			compact(adv)
			if err := enc.Encode(adv); err != nil {
				tmp.Close()
				return res, err
			}
			res.Total++
			if adv.Malicious() {
				res.Malicious++
			}
		}
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		return res, err
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}
	_ = os.Chmod(tmpName, 0o600)
	if err := os.Rename(tmpName, final); err != nil {
		return res, fmt.Errorf("save the %s advisory list: %w", eco, err)
	}
	res.File = final
	return res, nil
}

// compact trims an advisory to what matching and findings need.
func compact(o *OSV) {
	o.Details = cutText(o.Details, 1503)
	if len(o.References) > 8 {
		o.References = o.References[:8]
	}
	for i := range o.Affected {
		o.Affected[i].DatabaseSpecific = nil
	}
	for k := range o.DatabaseSpecific {
		if k != "severity" && k != "cwe_ids" {
			delete(o.DatabaseSpecific, k)
		}
	}
}

// LoadDefault builds the advisory database: the built-in malicious list,
// every downloaded list in dir, and any extra paths (folders or files of
// OSV advisories, for example a copy of the OSSF malicious-packages list).
// downloaded is false when nothing was found in dir.
func LoadDefault(dir string, extra ...string) (db *DB, downloaded bool, err error) {
	db = NewDB()
	db.LoadBuiltin()
	if dir != "" {
		for _, eco := range []string{NPM, PyPI} {
			p := filepath.Join(dir, "osv-"+eco+".jsonl")
			if _, err := os.Stat(p); err == nil {
				if _, err := db.LoadPath(p); err != nil {
					return nil, false, err
				}
				downloaded = true
			}
		}
	}
	for _, p := range extra {
		if p == "" {
			continue
		}
		if _, err := db.LoadPath(p); err != nil {
			return nil, downloaded, err
		}
	}
	return db, downloaded, nil
}
