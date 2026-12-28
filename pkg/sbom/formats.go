// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// ---- CycloneDX 1.6 ----

// CDXBom is the subset of CycloneDX 1.6 that Kestiro writes.
type CDXBom struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     CDXMetadata     `json:"metadata"`
	Components   []CDXComponent  `json:"components"`
	Services     []CDXService    `json:"services,omitempty"`
	Dependencies []CDXDependency `json:"dependencies,omitempty"`
	// Compositions says that the list is not complete, when it is not.
	Compositions []CDXComposition `json:"compositions,omitempty"`
}

type CDXComposition struct {
	Aggregate    string   `json:"aggregate"`
	Dependencies []string `json:"dependencies"`
}

type CDXMetadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []CDXComponent `json:"components"`
	} `json:"tools"`
	Component  *CDXComponent `json:"component,omitempty"`
	Properties []CDXProperty `json:"properties,omitempty"`
}

type CDXComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref,omitempty"`
	Group      string        `json:"group,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	Scope      string        `json:"scope,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Licenses   []CDXLicense  `json:"licenses,omitempty"`
	Publisher  string        `json:"publisher,omitempty"`
	Properties []CDXProperty `json:"properties,omitempty"`
}

type CDXLicense struct {
	License    *CDXLicenseID `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

type CDXLicenseID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type CDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CDXService struct {
	BOMRef     string        `json:"bom-ref"`
	Provider   *CDXOrg       `json:"provider,omitempty"`
	Name       string        `json:"name"`
	Endpoints  []string      `json:"endpoints,omitempty"`
	Properties []CDXProperty `json:"properties,omitempty"`
}

type CDXOrg struct {
	Name string `json:"name"`
}

type CDXDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func cdxLicenses(lic string) []CDXLicense {
	lic = strings.TrimSpace(lic)
	if lic == "" {
		return nil
	}
	if strings.Contains(lic, " OR ") || strings.Contains(lic, " AND ") || strings.Contains(lic, " WITH ") {
		return []CDXLicense{{Expression: lic}}
	}
	if id := NormalizeLicense(lic); IsSPDXID(id) {
		return []CDXLicense{{License: &CDXLicenseID{ID: id}}}
	}
	return []CDXLicense{{License: &CDXLicenseID{Name: lic}}}
}

// CycloneDX converts the document.
func (d *Doc) CycloneDX() *CDXBom {
	bom := &CDXBom{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + d.serial, Version: 1}
	bom.Metadata.Timestamp = d.Created.Format(time.RFC3339)
	bom.Metadata.Tools.Components = []CDXComponent{{Type: "application", Name: "kestiro", Version: d.ToolVersion, Publisher: "Codefreex"}}
	rootRef := "project:" + safeRef(d.Project)
	root := &CDXComponent{Type: "application", BOMRef: rootRef, Name: d.Project, Version: d.ProjectVersion, Licenses: cdxLicenses(d.ProjectLicense)}
	bom.Metadata.Component = root
	bom.Components = []CDXComponent{}
	var direct []string
	refs := map[string]bool{}
	for _, p := range d.Packages {
		ref := p.PURL()
		if refs[ref] {
			continue
		}
		refs[ref] = true
		c := CDXComponent{Type: "library", BOMRef: ref, Name: p.Name, Version: p.Version, PURL: ref, Licenses: cdxLicenses(p.License)}
		if p.Ecosystem == deps.Maven {
			g, a, _ := strings.Cut(p.Name, ":")
			c.Group, c.Name = g, a
		} else if p.Ecosystem == deps.NPM && strings.HasPrefix(p.Name, "@") {
			g, a, _ := strings.Cut(p.Name, "/")
			c.Group, c.Name = g, a
		}
		if p.Dev {
			c.Scope = "optional"
			c.Properties = append(c.Properties, CDXProperty{Name: "kestiro:dependency-type", Value: "development"})
		} else {
			c.Scope = "required"
		}
		c.Properties = append(c.Properties, CDXProperty{Name: "kestiro:found-in", Value: p.File})
		if p.InstallScript {
			c.Properties = append(c.Properties, CDXProperty{Name: "kestiro:install-script", Value: "true"})
		}
		bom.Components = append(bom.Components, c)
		if p.Direct {
			direct = append(direct, ref)
		}
	}
	for _, a := range d.AI {
		ref := "ai:" + string(a.Kind) + ":" + safeRef(a.Name)
		// bom-ref values must be unique; two names can clean to one ref.
		for n := 2; refs[ref]; n++ {
			ref = fmt.Sprintf("ai:%s:%s-%d", a.Kind, safeRef(a.Name), n)
		}
		refs[ref] = true
		switch a.Kind {
		case AIModelFile, AIModelRef:
			c := CDXComponent{Type: "machine-learning-model", BOMRef: ref, Name: a.Name, Publisher: a.Provider,
				Properties: []CDXProperty{{Name: "kestiro:found-in", Value: a.Where}}}
			if a.Format != "" {
				c.Properties = append(c.Properties, CDXProperty{Name: "kestiro:model-format", Value: a.Format})
			}
			if a.Kind == AIModelRef {
				c.Properties = append(c.Properties, CDXProperty{Name: "kestiro:model-source", Value: "used by name (hosted or downloaded)"})
			}
			bom.Components = append(bom.Components, c)
		case AIDataset:
			bom.Components = append(bom.Components, CDXComponent{Type: "data", BOMRef: ref, Name: a.Name, Publisher: a.Provider,
				Properties: []CDXProperty{{Name: "kestiro:found-in", Value: a.Where}}})
		case AIMCPServer:
			s := CDXService{BOMRef: ref, Name: a.Name, Properties: []CDXProperty{{Name: "kestiro:service-type", Value: "mcp-server"}, {Name: "kestiro:found-in", Value: a.Where}}}
			if strings.HasPrefix(a.Endpoint, "http://") || strings.HasPrefix(a.Endpoint, "https://") {
				s.Endpoints = []string{a.Endpoint}
			} else if a.Endpoint != "" {
				s.Properties = append(s.Properties, CDXProperty{Name: "kestiro:command", Value: a.Endpoint})
			}
			bom.Services = append(bom.Services, s)
		}
	}
	sort.Strings(direct)
	if direct == nil {
		direct = []string{}
	}
	bom.Dependencies = []CDXDependency{{Ref: rootRef, DependsOn: direct}}
	if len(d.Open) > 0 {
		bom.Compositions = []CDXComposition{{Aggregate: "incomplete", Dependencies: []string{rootRef}}}
		for _, o := range d.Open {
			bom.Metadata.Properties = append(bom.Metadata.Properties, CDXProperty{Name: "kestiro:not-complete", Value: o.String()})
		}
	}
	return bom
}

var refUnsafe = regexp.MustCompile(`[^A-Za-z0-9._\-/@:]+`)

func safeRef(s string) string {
	s = refUnsafe.ReplaceAllString(s, "-")
	if s == "" {
		return "unnamed"
	}
	return s
}

// ---- SPDX 2.3 ----

// SPDXDoc is the subset of SPDX 2.3 JSON that Kestiro writes.
type SPDXDoc struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      SPDXCreation       `json:"creationInfo"`
	Comment           string             `json:"comment,omitempty"`
	Packages          []SPDXPackage      `json:"packages"`
	Relationships     []SPDXRelationship `json:"relationships"`
}

type SPDXCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type SPDXPackage struct {
	SPDXID                string       `json:"SPDXID"`
	Name                  string       `json:"name"`
	VersionInfo           string       `json:"versionInfo,omitempty"`
	DownloadLocation      string       `json:"downloadLocation"`
	FilesAnalyzed         bool         `json:"filesAnalyzed"`
	LicenseConcluded      string       `json:"licenseConcluded"`
	LicenseDeclared       string       `json:"licenseDeclared"`
	CopyrightText         string       `json:"copyrightText"`
	PrimaryPackagePurpose string       `json:"primaryPackagePurpose,omitempty"`
	Comment               string       `json:"comment,omitempty"`
	ExternalRefs          []SPDXExtRef `json:"externalRefs,omitempty"`
	Supplier              string       `json:"supplier,omitempty"`
}

type SPDXExtRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

type SPDXRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

var spdxIDUnsafe = regexp.MustCompile(`[^A-Za-z0-9.\-]+`)

func spdxID(prefix, s string) string {
	h := sha256.Sum256([]byte(s))
	clean := spdxIDUnsafe.ReplaceAllString(s, "-")
	if len(clean) > 60 {
		clean = clean[:60]
	}
	return "SPDXRef-" + prefix + "-" + strings.Trim(clean, "-") + "-" + hex.EncodeToString(h[:4])
}

func spdxLicense(lic string) string {
	lic = strings.TrimSpace(lic)
	if lic == "" {
		return "NOASSERTION"
	}
	if strings.Contains(lic, " OR ") || strings.Contains(lic, " AND ") || strings.Contains(lic, " WITH ") {
		parts := regexp.MustCompile(`\s+(OR|AND|WITH)\s+`).Split(lic, -1)
		for _, p := range parts {
			if !IsSPDXID(NormalizeLicense(strings.Trim(p, "() "))) {
				return "NOASSERTION"
			}
		}
		return lic
	}
	if id := NormalizeLicense(lic); IsSPDXID(id) {
		return id
	}
	return "NOASSERTION"
}

// SPDX converts the document.
func (d *Doc) SPDX() *SPDXDoc {
	ns := fmt.Sprintf("https://kestiro.io/spdx/%s-%s", safeRef(strings.ReplaceAll(d.Project, " ", "-")), d.serial)
	doc := &SPDXDoc{SPDXVersion: "SPDX-2.3", DataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", Name: "SBOM for " + d.Project, DocumentNamespace: ns,
		CreationInfo: SPDXCreation{Created: d.Created.Format(time.RFC3339), Creators: []string{"Tool: kestiro-" + d.ToolVersion, "Organization: Codefreex"}}}
	rootID := "SPDXRef-Package-root"
	doc.Packages = append(doc.Packages, SPDXPackage{SPDXID: rootID, Name: d.Project, VersionInfo: d.ProjectVersion, DownloadLocation: "NOASSERTION",
		LicenseConcluded: "NOASSERTION", LicenseDeclared: spdxLicense(d.ProjectLicense), CopyrightText: "NOASSERTION", PrimaryPackagePurpose: "APPLICATION"})
	doc.Relationships = append(doc.Relationships, SPDXRelationship{SPDXElementID: "SPDXRef-DOCUMENT", RelationshipType: "DESCRIBES", RelatedSPDXElement: rootID})
	if len(d.Open) > 0 {
		// This relationship is how SPDX says that there are more.
		doc.Relationships = append(doc.Relationships, SPDXRelationship{SPDXElementID: rootID, RelationshipType: "DEPENDS_ON", RelatedSPDXElement: "NOASSERTION"})
		say := []string{"This list is not complete."}
		for _, o := range d.Open {
			say = append(say, o.String())
		}
		doc.Comment = strings.Join(say, " ")
	}
	ids := map[string]bool{rootID: true}
	for _, p := range d.Packages {
		id := spdxID("Package", p.PURL())
		if ids[id] {
			continue
		}
		ids[id] = true
		pk := SPDXPackage{SPDXID: id, Name: p.Name, VersionInfo: p.Version, DownloadLocation: "NOASSERTION", LicenseConcluded: "NOASSERTION",
			LicenseDeclared: spdxLicense(p.License), CopyrightText: "NOASSERTION", PrimaryPackagePurpose: "LIBRARY",
			ExternalRefs: []SPDXExtRef{{ReferenceCategory: "PACKAGE-MANAGER", ReferenceType: "purl", ReferenceLocator: p.PURL()}}}
		doc.Packages = append(doc.Packages, pk)
		rel := "DEPENDS_ON"
		if p.Dev {
			rel = "DEV_DEPENDENCY_OF"
			doc.Relationships = append(doc.Relationships, SPDXRelationship{SPDXElementID: id, RelationshipType: rel, RelatedSPDXElement: rootID})
			continue
		}
		doc.Relationships = append(doc.Relationships, SPDXRelationship{SPDXElementID: rootID, RelationshipType: rel, RelatedSPDXElement: id})
	}
	for _, a := range d.AI {
		id := spdxID("AI", string(a.Kind)+":"+a.Name)
		if ids[id] {
			continue
		}
		ids[id] = true
		comment := "AI component (" + string(a.Kind) + ") found in " + a.Where
		if a.Endpoint != "" {
			comment += "; endpoint: " + a.Endpoint
		}
		pk := SPDXPackage{SPDXID: id, Name: a.Name, DownloadLocation: "NOASSERTION", LicenseConcluded: "NOASSERTION", LicenseDeclared: "NOASSERTION",
			CopyrightText: "NOASSERTION", PrimaryPackagePurpose: "OTHER", Comment: comment}
		if a.Kind == AIModelFile {
			pk.PrimaryPackagePurpose = "FILE"
		}
		if a.Provider != "" {
			pk.Supplier = "Organization: " + a.Provider
		}
		doc.Packages = append(doc.Packages, pk)
		doc.Relationships = append(doc.Relationships, SPDXRelationship{SPDXElementID: rootID, RelationshipType: "DEPENDS_ON", RelatedSPDXElement: id})
	}
	return doc
}
