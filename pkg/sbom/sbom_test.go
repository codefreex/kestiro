// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

func samplePkgs() []deps.Package {
	return []deps.Package{
		{Ecosystem: deps.NPM, Name: "@babel/core", Version: "7.23.0", File: "package-lock.json", Direct: true, License: "MIT"},
		{Ecosystem: deps.NPM, Name: "jest", Version: "29.7.0", File: "package-lock.json", Dev: true, License: "MIT"},
		{Ecosystem: deps.PyPI, Name: "requests", Version: "2.31.0", File: "requirements.txt", Direct: true, License: "Apache-2.0"},
		{Ecosystem: deps.Go, Name: "github.com/gin-gonic/gin", Version: "1.9.0", File: "go.mod", Direct: true},
		{Ecosystem: deps.Maven, Name: "org.mariadb.jdbc:mariadb-java-client", Version: "3.1.0", File: "pom.xml", License: "LGPL-2.1-or-later"},
		{Ecosystem: deps.NPM, Name: "@babel/core", Version: "7.23.0", File: "web/package-lock.json"}, // duplicate
		{Ecosystem: deps.PyPI, Name: "unpinned", File: "requirements.txt"},                           // no version
	}
}

var (
	spdxIDRe = regexp.MustCompile(`^SPDXRef-[A-Za-z0-9.\-]+$`)
	uuidRe   = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// validateCycloneDX checks the rules of the CycloneDX 1.6 JSON schema that
// this writer can break: required fields, enumerations, unique bom-refs and
// dependency references that resolve.
func validateCycloneDX(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" || doc["version"].(float64) != 1 {
		t.Fatalf("header: %v %v %v", doc["bomFormat"], doc["specVersion"], doc["version"])
	}
	if !uuidRe.MatchString(doc["serialNumber"].(string)) {
		t.Fatalf("serialNumber %v", doc["serialNumber"])
	}
	md := doc["metadata"].(map[string]any)
	if _, err := time.Parse(time.RFC3339, md["timestamp"].(string)); err != nil {
		t.Fatal(err)
	}
	types := map[string]bool{"application": true, "framework": true, "library": true, "container": true, "platform": true, "operating-system": true,
		"device": true, "device-driver": true, "firmware": true, "file": true, "machine-learning-model": true, "data": true, "cryptographic-asset": true}
	refs := map[string]bool{}
	root := md["component"].(map[string]any)
	refs[root["bom-ref"].(string)] = true
	for _, c := range doc["components"].([]any) {
		cm := c.(map[string]any)
		if !types[cm["type"].(string)] || cm["name"] == "" {
			t.Fatalf("bad component %v", cm)
		}
		if s, ok := cm["scope"]; ok && s != "required" && s != "optional" && s != "excluded" {
			t.Fatalf("bad scope %v", s)
		}
		ref := cm["bom-ref"].(string)
		if refs[ref] {
			t.Fatalf("duplicate bom-ref %s", ref)
		}
		refs[ref] = true
		if lic, ok := cm["licenses"]; ok {
			for _, l := range lic.([]any) {
				lm := l.(map[string]any)
				_, hasL := lm["license"]
				_, hasE := lm["expression"]
				if hasL == hasE {
					t.Fatalf("licence must be either license or expression: %v", lm)
				}
			}
		}
	}
	if svcs, ok := doc["services"]; ok {
		for _, s := range svcs.([]any) {
			sm := s.(map[string]any)
			if sm["name"] == "" {
				t.Fatal("service without name")
			}
			refs[sm["bom-ref"].(string)] = true
		}
	}
	for _, d := range doc["dependencies"].([]any) {
		dm := d.(map[string]any)
		if !refs[dm["ref"].(string)] {
			t.Fatalf("dependency ref %v not defined", dm["ref"])
		}
		for _, x := range dm["dependsOn"].([]any) {
			if !refs[x.(string)] {
				t.Fatalf("dependsOn %v not defined", x)
			}
		}
	}
	return doc
}

// validateSPDX checks the required fields of SPDX 2.3 JSON.
func validateSPDX(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["spdxVersion"] != "SPDX-2.3" || doc["dataLicense"] != "CC0-1.0" || doc["SPDXID"] != "SPDXRef-DOCUMENT" || doc["name"] == "" {
		t.Fatalf("header %v", doc)
	}
	if !strings.HasPrefix(doc["documentNamespace"].(string), "https://") {
		t.Fatal("namespace must be a URI")
	}
	ci := doc["creationInfo"].(map[string]any)
	if _, err := time.Parse(time.RFC3339, ci["created"].(string)); err != nil || len(ci["creators"].([]any)) == 0 {
		t.Fatalf("creationInfo %v", ci)
	}
	ids := map[string]bool{"SPDXRef-DOCUMENT": true}
	purposes := map[string]bool{"APPLICATION": true, "FRAMEWORK": true, "LIBRARY": true, "CONTAINER": true, "OPERATING-SYSTEM": true, "DEVICE": true,
		"FIRMWARE": true, "SOURCE": true, "ARCHIVE": true, "FILE": true, "INSTALL": true, "OTHER": true}
	for _, p := range doc["packages"].([]any) {
		pm := p.(map[string]any)
		id := pm["SPDXID"].(string)
		if !spdxIDRe.MatchString(id) || ids[id] {
			t.Fatalf("bad or duplicate SPDXID %s", id)
		}
		ids[id] = true
		if pm["name"] == "" || pm["downloadLocation"] == "" || pm["licenseConcluded"] == "" || pm["licenseDeclared"] == "" || pm["copyrightText"] == "" {
			t.Fatalf("package missing fields: %v", pm)
		}
		if pp, ok := pm["primaryPackagePurpose"]; ok && !purposes[pp.(string)] {
			t.Fatalf("bad purpose %v", pp)
		}
	}
	for _, r := range doc["relationships"].([]any) {
		rm := r.(map[string]any)
		if !ids[rm["spdxElementId"].(string)] || !ids[rm["relatedSpdxElement"].(string)] {
			t.Fatalf("dangling relationship %v", rm)
		}
	}
	return doc
}

// TestREQ_DET006_SBOMValidatesBothFormats writes CycloneDX 1.6 and SPDX 2.3
// documents, including AI components, and validates their structure.
func TestREQ_DET006_SBOMValidatesBothFormats(t *testing.T) {
	ai := []AIComponent{
		{Kind: AIModelFile, Name: "models/llama.gguf", Where: "models/llama.gguf", Format: "GGUF"},
		{Kind: AIModelRef, Name: "gpt-4o", Provider: "OpenAI", Where: "src/ai.py"},
		{Kind: AIDataset, Name: "squad", Provider: "Hugging Face Hub", Where: "train.py"},
		{Kind: AIMCPServer, Name: "files", Where: ".mcp.json", Endpoint: "npx -y @modelcontextprotocol/server-filesystem /tmp"},
		{Kind: AIMCPServer, Name: "remote", Where: ".mcp.json", Endpoint: "https://mcp.example.com/sse"},
	}
	doc := New("shop-api", "1.2.0", samplePkgs(), ai, "0.1.0", time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC))
	doc.ProjectLicense = "Apache-2.0"
	if len(doc.Packages) != 5 {
		t.Fatalf("packages = %d (duplicates and unpinned should be dropped)", len(doc.Packages))
	}
	b, err := doc.Write(CycloneDX)
	if err != nil {
		t.Fatal(err)
	}
	cdx := validateCycloneDX(t, b)
	kinds := map[string]int{}
	for _, c := range cdx["components"].([]any) {
		kinds[c.(map[string]any)["type"].(string)]++
	}
	if kinds["library"] != 5 || kinds["machine-learning-model"] != 2 || kinds["data"] != 1 || len(cdx["services"].([]any)) != 2 {
		t.Fatalf("component kinds = %v services=%v", kinds, cdx["services"])
	}
	if !strings.Contains(string(b), `"pkg:npm/%40babel/core@7.23.0"`) || !strings.Contains(string(b), `"group": "@babel"`) {
		t.Fatal("scoped npm package not written as group and name")
	}
	b, err = doc.Write(SPDX)
	if err != nil {
		t.Fatal(err)
	}
	spdx := validateSPDX(t, b)
	if n := len(spdx["packages"].([]any)); n != 1+5+5 {
		t.Fatalf("SPDX packages = %d", n)
	}
	if !strings.Contains(string(b), `"DEV_DEPENDENCY_OF"`) || !strings.Contains(string(b), `"LGPL-2.1-or-later"`) {
		t.Fatal("SPDX relationships or licences missing")
	}
}

func TestLicenseClassification(t *testing.T) {
	cases := map[string]Class{
		"MIT": ClassPermissive, "Apache 2.0": ClassPermissive, "BSD": ClassPermissive, "(MIT OR GPL-3.0)": ClassPermissive,
		"MIT OR GPL-3.0-only": ClassPermissive, "MIT AND GPL-2.0-only": ClassStrongCopyleft, "GPLv3": ClassStrongCopyleft,
		"GPL-2.0-or-later WITH Classpath-exception-2.0": ClassStrongCopyleft, "AGPL-3.0": ClassNetworkCopyleft, "SSPL-1.0": ClassNetworkCopyleft,
		"LGPL-2.1": ClassWeakCopyleft, "MPL-2.0": ClassWeakCopyleft, "BUSL-1.1": ClassSourceAvailable, "UNLICENSED": ClassProprietary,
		"": ClassUnknown, "SEE LICENSE IN LICENSE.md": ClassUnknown, "Unlicense": ClassPublicDomain, "CC0-1.0": ClassPublicDomain,
		"OFL-1.1": ClassPermissive, "SIL Open Font License 1.1": ClassPermissive,
		"GNU General Public License v3 (GPLv3)": ClassStrongCopyleft, "Apache-2.0/MIT": ClassPermissive,
	}
	for in, want := range cases {
		if got := Classify(in); got != want {
			t.Errorf("Classify(%q) = %s, want %s", in, got, want)
		}
	}
	texts := map[string]string{
		"Permission is hereby granted, free of charge, to any person obtaining a copy":                   "MIT",
		"Apache License\n   Version 2.0, January 2004":                                                   "Apache-2.0",
		"GNU AFFERO GENERAL PUBLIC LICENSE Version 3":                                                    "AGPL-3.0-only",
		"GNU GENERAL PUBLIC LICENSE\n Version 2, June 1991":                                              "GPL-2.0-only",
		"Redistribution and use in source and binary forms ... Neither the name of the copyright holder": "BSD-3-Clause",
		"This is free and unencumbered software released into the public domain.":                        "Unlicense",
	}
	for in, want := range texts {
		if got := ClassifyText(in); got != want {
			t.Errorf("ClassifyText(%q) = %s, want %s", in, got, want)
		}
	}
}

// TestREQ_DET006_LicenseCheckForProprietaryProjects flags GPL and AGPL for a
// proprietary project, not for development-only use, and is quiet for a
// permissive set.
func TestREQ_DET006_LicenseCheckForProprietaryProjects(t *testing.T) {
	pkgs := []deps.Package{
		{Ecosystem: deps.NPM, Name: "gpl-lib", Version: "1.0.0", License: "GPL-3.0-only", Direct: true},
		{Ecosystem: deps.NPM, Name: "agpl-lib", Version: "1.0.0", License: "AGPL-3.0-only"},
		{Ecosystem: deps.NPM, Name: "lgpl-lib", Version: "1.0.0", License: "LGPL-2.1-only"},
		{Ecosystem: deps.NPM, Name: "dev-gpl", Version: "1.0.0", License: "GPL-2.0-only", Dev: true},
		{Ecosystem: deps.NPM, Name: "mit-lib", Version: "1.0.0", License: "MIT", Direct: true},
		{Ecosystem: deps.NPM, Name: "bsl-lib", Version: "1.0.0", License: "BUSL-1.1"},
	}
	issues := Check(pkgs, "UNLICENSED", true)
	sev := map[string]core.Severity{}
	for _, is := range issues {
		sev[is.Package.Name] = is.Severity
	}
	want := map[string]core.Severity{"gpl-lib": core.SevHigh, "agpl-lib": core.SevHigh, "lgpl-lib": core.SevLow, "dev-gpl": core.SevLow, "bsl-lib": core.SevMedium}
	for k, v := range want {
		if sev[k] != v {
			t.Errorf("%s: %s, want %s", k, sev[k], v)
		}
	}
	if _, ok := sev["mit-lib"]; ok {
		t.Error("MIT flagged")
	}
	// An Apache-2.0 project: GPL is medium (changes terms of the combined work), LGPL is fine.
	open := Check(pkgs, "Apache-2.0", false)
	for _, is := range open {
		if is.Package.Name == "lgpl-lib" || is.Package.Name == "mit-lib" {
			t.Errorf("open-source project flagged %s", is.Package.Name)
		}
		if is.Package.Name == "gpl-lib" && is.Severity != core.SevMedium {
			t.Errorf("gpl-lib for open-source project = %s", is.Severity)
		}
	}
}

func TestProjectLicenseAndFindAI(t *testing.T) {
	fsys := fstest.MapFS{
		"LICENSE":          {Data: []byte("MIT License\n\nPermission is hereby granted, free of charge, to any person")},
		"src/ai.py":        {Data: []byte("m = AutoModel.from_pretrained(\"meta-llama/Llama-3.1-8B\")\nclient.chat.completions.create(model=\"gpt-4o-mini\", messages=m)\nds = load_dataset(\"squad\")\n")},
		"models/x.gguf":    {Data: []byte("GGUF")},
		".cursor/mcp.json": {Data: []byte(`{"mcpServers":{"github":{"command":"docker","args":["run","ghcr.io/github/github-mcp-server"]}}}`)},
	}
	lic, prop := ProjectLicense(fsys)
	if lic != "MIT" || prop {
		t.Fatalf("project licence = %s %v", lic, prop)
	}
	ai := FindAI(fsys, []string{"src/ai.py", "models/x.gguf", ".cursor/mcp.json"})
	names := map[string]AIKind{}
	for _, a := range ai {
		names[a.Name] = a.Kind
	}
	for n, k := range map[string]AIKind{"meta-llama/Llama-3.1-8B": AIModelRef, "gpt-4o-mini": AIModelRef, "squad": AIDataset, "models/x.gguf": AIModelFile, "github": AIMCPServer} {
		if names[n] != k {
			t.Errorf("%s: %s, want %s (all: %v)", n, names[n], k, names)
		}
	}
	none, prop := ProjectLicense(fstest.MapFS{"package.json": {Data: []byte(`{"name":"x","private":true,"license":"UNLICENSED"}`)}})
	if none != "UNLICENSED" || !prop {
		t.Fatalf("private package = %s %v", none, prop)
	}
}

func TestResolveFromNodeModules(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "node_modules", "@scope", "pkg")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"@scope/pkg","license":{"type":"ISC"}}`), 0o600)
	pkgs := []deps.Package{{Ecosystem: deps.NPM, Name: "@scope/pkg", Version: "1.0.0"}, {Ecosystem: deps.Go, Name: "stdlib", Version: "1.22.1"}}
	if n := Resolve(pkgs, LocalCaches{Root: root}); n != 2 || pkgs[0].License != "ISC" || pkgs[1].License != "BSD-3-Clause" {
		t.Fatalf("resolved %d: %+v", n, pkgs)
	}
}
