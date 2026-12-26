// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package sarif holds the subset of the SARIF 2.1.0 object model that Kestiro
// reads (findings import, DET-023) and writes (reports, UI-012), plus a
// structural validator that checks a document against the rules of the
// SARIF 2.1.0 JSON schema that matter for interchange: required properties,
// enumerations, minimum values and the closed property sets of the objects.
//
// The types are written from the OASIS SARIF 2.1.0 specification. No code is
// taken from other projects.
package sarif

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Version and schema URI of the format Kestiro writes.
const (
	Version   = "2.1.0"
	SchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
)

// Log is the top-level sarifLog object.
type Log struct {
	Schema  string `json:"$schema,omitempty"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is one invocation of one tool.
type Run struct {
	Tool               Tool                        `json:"tool"`
	AutomationDetails  *RunAutomationDetails       `json:"automationDetails,omitempty"`
	OriginalURIBaseIDs map[string]ArtifactLocation `json:"originalUriBaseIds,omitempty"`
	Results            []Result                    `json:"results"`
	Properties         map[string]any              `json:"properties,omitempty"`
}

// RunAutomationDetails identifies the run (Kestiro writes the scan id).
type RunAutomationDetails struct {
	ID   string `json:"id,omitempty"`
	GUID string `json:"guid,omitempty"`
}

// Tool wraps the driver component.
type Tool struct {
	Driver ToolComponent `json:"driver"`
}

// ToolComponent describes the analysis tool.
type ToolComponent struct {
	Name            string                `json:"name"`
	FullName        string                `json:"fullName,omitempty"`
	Version         string                `json:"version,omitempty"`
	SemanticVersion string                `json:"semanticVersion,omitempty"`
	InformationURI  string                `json:"informationUri,omitempty"`
	Organization    string                `json:"organization,omitempty"`
	Rules           []ReportingDescriptor `json:"rules,omitempty"`
}

// ReportingDescriptor is a rule.
type ReportingDescriptor struct {
	ID                   string                   `json:"id"`
	Name                 string                   `json:"name,omitempty"`
	ShortDescription     *MultiformatMessage      `json:"shortDescription,omitempty"`
	FullDescription      *MultiformatMessage      `json:"fullDescription,omitempty"`
	Help                 *MultiformatMessage      `json:"help,omitempty"`
	HelpURI              string                   `json:"helpUri,omitempty"`
	DefaultConfiguration *ReportingConfiguration  `json:"defaultConfiguration,omitempty"`
	Properties           map[string]any           `json:"properties,omitempty"`
	Relationships        []map[string]interface{} `json:"relationships,omitempty"`
}

// ReportingConfiguration carries the default level of a rule.
type ReportingConfiguration struct {
	Level string `json:"level,omitempty"`
}

// MultiformatMessage is a multiformatMessageString.
type MultiformatMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// Message is a result or location message.
type Message struct {
	Text     string `json:"text,omitempty"`
	Markdown string `json:"markdown,omitempty"`
	ID       string `json:"id,omitempty"`
}

// Result is one finding.
type Result struct {
	RuleID              string            `json:"ruleId,omitempty"`
	RuleIndex           *int              `json:"ruleIndex,omitempty"`
	Kind                string            `json:"kind,omitempty"`
	Level               string            `json:"level,omitempty"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Fingerprints        map[string]string `json:"fingerprints,omitempty"`
	CodeFlows           []CodeFlow        `json:"codeFlows,omitempty"`
	Suppressions        []Suppression     `json:"suppressions,omitempty"`
	BaselineState       string            `json:"baselineState,omitempty"`
	Rank                *float64          `json:"rank,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

// Location of a result.
type Location struct {
	PhysicalLocation *PhysicalLocation `json:"physicalLocation,omitempty"`
	Message          *Message          `json:"message,omitempty"`
}

// PhysicalLocation is a file and region.
type PhysicalLocation struct {
	ArtifactLocation *ArtifactLocation `json:"artifactLocation,omitempty"`
	Region           *Region           `json:"region,omitempty"`
}

// ArtifactLocation is a file reference.
type ArtifactLocation struct {
	URI       string `json:"uri,omitempty"`
	URIBaseID string `json:"uriBaseId,omitempty"`
	Index     *int   `json:"index,omitempty"`
}

// Region inside a file.
type Region struct {
	StartLine   int              `json:"startLine,omitempty"`
	StartColumn int              `json:"startColumn,omitempty"`
	EndLine     int              `json:"endLine,omitempty"`
	EndColumn   int              `json:"endColumn,omitempty"`
	Snippet     *ArtifactContent `json:"snippet,omitempty"`
}

// ArtifactContent holds snippet text.
type ArtifactContent struct {
	Text string `json:"text,omitempty"`
}

// CodeFlow is a data flow through the program.
type CodeFlow struct {
	Message     *Message     `json:"message,omitempty"`
	ThreadFlows []ThreadFlow `json:"threadFlows"`
}

// ThreadFlow is a sequence of locations.
type ThreadFlow struct {
	Locations []ThreadFlowLocation `json:"locations"`
}

// ThreadFlowLocation is one step.
type ThreadFlowLocation struct {
	Location *Location `json:"location,omitempty"`
}

// Suppression marks a result as accepted or dismissed.
type Suppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

// Parse decodes a SARIF log leniently (unknown properties are ignored) so
// that output from any SARIF producer can be imported. Use Validate for the
// strict structural check.
func Parse(b []byte) (*Log, error) {
	var l Log
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("read SARIF: %w", err)
	}
	if l.Version != Version {
		return nil, fmt.Errorf("SARIF version %q is not supported (need %s)", l.Version, Version)
	}
	return &l, nil
}

// Looks reports whether b looks like a SARIF log (cheap sniff for format
// detection).
func Looks(b []byte) bool {
	var probe struct {
		Version string            `json:"version"`
		Runs    []json.RawMessage `json:"runs"`
		Schema  string            `json:"$schema"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return false
	}
	return probe.Runs != nil && (strings.HasPrefix(probe.Version, "2.") || strings.Contains(strings.ToLower(probe.Schema), "sarif"))
}

// ---------------------------------------------------------------------------
// Structural validation against the SARIF 2.1.0 schema rules.

// ValidationError lists every problem found.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "SARIF document is not valid 2.1.0: " + strings.Join(e.Problems, "; ")
}

// Closed property sets from the SARIF 2.1.0 schema (additionalProperties is
// false on these objects).
var allowed = map[string][]string{
	"sarifLog":               {"$schema", "version", "runs", "inlineExternalProperties", "properties"},
	"run":                    {"tool", "invocations", "conversion", "language", "versionControlProvenance", "originalUriBaseIds", "artifacts", "logicalLocations", "graphs", "results", "automationDetails", "runAggregates", "baselineGuid", "redactionTokens", "defaultEncoding", "defaultSourceLanguage", "newlineSequences", "columnKind", "externalPropertyFileReferences", "threadFlowLocations", "taxonomies", "addresses", "translations", "policies", "webRequests", "webResponses", "specialLocations", "properties"},
	"tool":                   {"driver", "extensions", "properties"},
	"toolComponent":          {"guid", "name", "organization", "product", "productSuite", "shortDescription", "fullDescription", "fullName", "version", "semanticVersion", "dottedQuadFileVersion", "releaseDateUtc", "downloadUri", "informationUri", "globalMessageStrings", "notifications", "rules", "taxa", "locations", "language", "contents", "isComprehensive", "localizedDataSemanticVersion", "minimumRequiredLocalizedDataSemanticVersion", "associatedComponent", "translationMetadata", "supportedTaxonomies", "properties"},
	"reportingDescriptor":    {"id", "deprecatedIds", "guid", "deprecatedGuids", "name", "deprecatedNames", "shortDescription", "fullDescription", "messageStrings", "defaultConfiguration", "helpUri", "help", "relationships", "properties"},
	"reportingConfiguration": {"enabled", "level", "rank", "parameters", "properties"},
	"multiformatMessage":     {"text", "markdown", "properties"},
	"message":                {"text", "markdown", "id", "arguments", "properties"},
	"result":                 {"ruleId", "ruleIndex", "rule", "kind", "level", "message", "analysisTarget", "locations", "guid", "correlationGuid", "occurrenceCount", "partialFingerprints", "fingerprints", "stacks", "codeFlows", "graphs", "graphTraversals", "relatedLocations", "suppressions", "baselineState", "rank", "attachments", "hostedViewerUri", "workItemUris", "provenance", "fixes", "taxa", "webRequest", "webResponse", "properties"},
	"location":               {"id", "physicalLocation", "logicalLocations", "message", "annotations", "relationships", "properties"},
	"physicalLocation":       {"address", "artifactLocation", "region", "contextRegion", "properties"},
	"artifactLocation":       {"uri", "uriBaseId", "index", "description", "properties"},
	"region":                 {"startLine", "startColumn", "endLine", "endColumn", "charOffset", "charLength", "byteOffset", "byteLength", "snippet", "message", "sourceLanguage", "properties"},
	"artifactContent":        {"text", "binary", "rendered", "properties"},
	"suppression":            {"guid", "kind", "status", "justification", "location", "properties"},
	"runAutomationDetails":   {"description", "id", "guid", "correlationGuid", "properties"},
	"codeFlow":               {"message", "threadFlows", "properties"},
	"threadFlow":             {"id", "message", "initialState", "immutableState", "locations", "properties"},
	"threadFlowLocation":     {"index", "location", "stack", "kinds", "taxa", "module", "state", "nestingLevel", "executionOrder", "executionTimeUtc", "importance", "webRequest", "webResponse", "properties"},
}

var enums = map[string][]string{
	"level":           {"none", "note", "warning", "error"},
	"kind":            {"notApplicable", "pass", "fail", "review", "open", "informational"},
	"suppressionKind": {"inSource", "external"},
	"suppressionStat": {"accepted", "underReview", "rejected"},
	"baselineState":   {"new", "unchanged", "updated", "absent"},
}

type validator struct {
	problems []string
	ruleIDs  []string
}

func (v *validator) add(path, format string, a ...any) {
	v.problems = append(v.problems, path+": "+fmt.Sprintf(format, a...))
}

// Validate checks b against the SARIF 2.1.0 schema rules for every object
// type in the allowed table. It returns nil when the document conforms.
func Validate(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return &ValidationError{Problems: []string{"not JSON: " + err.Error()}}
	}
	v := &validator{}
	obj, ok := v.object("$", root, "sarifLog")
	if !ok {
		return &ValidationError{Problems: v.problems}
	}
	if ver, ok := obj["version"]; !ok {
		v.add("$", "missing required property version")
	} else if s, _ := ver.(string); s != Version {
		v.add("$.version", "must be %q", Version)
	}
	if s, ok := obj["$schema"]; ok {
		if _, isStr := s.(string); !isStr {
			v.add("$.$schema", "must be a string")
		}
	}
	runs, ok := obj["runs"]
	if !ok {
		v.add("$", "missing required property runs")
	} else if runs != nil {
		arr, isArr := runs.([]any)
		if !isArr {
			v.add("$.runs", "must be an array or null")
		}
		for i, r := range arr {
			v.run(fmt.Sprintf("$.runs[%d]", i), r)
		}
	}
	v.properties("$", obj)
	if len(v.problems) > 0 {
		return &ValidationError{Problems: v.problems}
	}
	return nil
}

func (v *validator) object(path string, x any, kind string) (map[string]any, bool) {
	m, ok := x.(map[string]any)
	if !ok {
		v.add(path, "must be an object")
		return nil, false
	}
	if keys, ok := allowed[kind]; ok {
		set := make(map[string]bool, len(keys))
		for _, k := range keys {
			set[k] = true
		}
		var extra []string
		for k := range m {
			if !set[k] {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		for _, k := range extra {
			v.add(path, "property %q is not allowed on %s", k, kind)
		}
	}
	return m, true
}

func (v *validator) properties(path string, m map[string]any) {
	p, ok := m["properties"]
	if !ok {
		return
	}
	bag, ok := p.(map[string]any)
	if !ok {
		v.add(path+".properties", "must be an object")
		return
	}
	if tags, ok := bag["tags"]; ok {
		arr, ok := tags.([]any)
		if !ok {
			v.add(path+".properties.tags", "must be an array")
			return
		}
		seen := map[string]bool{}
		for i, t := range arr {
			s, ok := t.(string)
			if !ok {
				v.add(fmt.Sprintf("%s.properties.tags[%d]", path, i), "must be a string")
				continue
			}
			if seen[s] {
				v.add(path+".properties.tags", "items must be unique (%q repeats)", s)
			}
			seen[s] = true
		}
	}
}

func (v *validator) str(path string, m map[string]any, key string, required bool) (string, bool) {
	x, ok := m[key]
	if !ok {
		if required {
			v.add(path, "missing required property %s", key)
		}
		return "", false
	}
	s, ok := x.(string)
	if !ok {
		v.add(path+"."+key, "must be a string")
		return "", false
	}
	return s, true
}

func (v *validator) enum(path string, m map[string]any, key, enumName string) {
	s, ok := v.str(path, m, key, false)
	if !ok {
		return
	}
	for _, e := range enums[enumName] {
		if s == e {
			return
		}
	}
	v.add(path+"."+key, "%q is not one of %s", s, strings.Join(enums[enumName], ", "))
}

func (v *validator) integer(path string, m map[string]any, key string, min int64) {
	x, ok := m[key]
	if !ok {
		return
	}
	n, ok := x.(json.Number)
	if !ok {
		v.add(path+"."+key, "must be an integer")
		return
	}
	i, err := n.Int64()
	if err != nil {
		v.add(path+"."+key, "must be an integer")
		return
	}
	if i < min {
		v.add(path+"."+key, "must be at least %d", min)
	}
}

func (v *validator) array(path string, m map[string]any, key string, required bool) []any {
	x, ok := m[key]
	if !ok {
		if required {
			v.add(path, "missing required property %s", key)
		}
		return nil
	}
	arr, ok := x.([]any)
	if !ok {
		v.add(path+"."+key, "must be an array")
		return nil
	}
	return arr
}

func (v *validator) run(path string, x any) {
	m, ok := v.object(path, x, "run")
	if !ok {
		return
	}
	v.properties(path, m)
	tool, ok := m["tool"]
	if !ok {
		v.add(path, "missing required property tool")
	} else if tm, ok := v.object(path+".tool", tool, "tool"); ok {
		v.properties(path+".tool", tm)
		if d, ok := tm["driver"]; !ok {
			v.add(path+".tool", "missing required property driver")
		} else {
			v.ruleIDs = nil
			v.toolComponent(path+".tool.driver", d)
		}
		for i, e := range v.array(path+".tool", tm, "extensions", false) {
			v.toolComponent(fmt.Sprintf("%s.tool.extensions[%d]", path, i), e)
		}
	}
	if ad, ok := m["automationDetails"]; ok {
		if am, ok := v.object(path+".automationDetails", ad, "runAutomationDetails"); ok {
			v.str(path+".automationDetails", am, "id", false)
			v.properties(path+".automationDetails", am)
		}
	}
	if ob, ok := m["originalUriBaseIds"]; ok {
		om, ok := ob.(map[string]any)
		if !ok {
			v.add(path+".originalUriBaseIds", "must be an object")
		}
		for k, al := range om {
			v.artifactLocation(path+".originalUriBaseIds."+k, al)
		}
	}
	if res, ok := m["results"]; ok && res != nil {
		arr, ok := res.([]any)
		if !ok {
			v.add(path+".results", "must be an array or null")
		}
		for i, r := range arr {
			v.result(fmt.Sprintf("%s.results[%d]", path, i), r)
		}
	}
}

func (v *validator) toolComponent(path string, x any) {
	m, ok := v.object(path, x, "toolComponent")
	if !ok {
		return
	}
	v.str(path, m, "name", true)
	v.str(path, m, "version", false)
	v.str(path, m, "informationUri", false)
	v.properties(path, m)
	for _, k := range []string{"shortDescription", "fullDescription"} {
		if d, ok := m[k]; ok {
			v.multiformat(path+"."+k, d)
		}
	}
	ids := map[string]bool{}
	for i, r := range v.array(path, m, "rules", false) {
		rp := fmt.Sprintf("%s.rules[%d]", path, i)
		rm, ok := v.object(rp, r, "reportingDescriptor")
		if !ok {
			continue
		}
		id, _ := v.str(rp, rm, "id", true)
		if id != "" && ids[id] {
			v.add(rp+".id", "rule id %q repeats", id)
		}
		ids[id] = true
		v.ruleIDs = append(v.ruleIDs, id)
		v.str(rp, rm, "helpUri", false)
		for _, k := range []string{"shortDescription", "fullDescription", "help"} {
			if d, ok := rm[k]; ok {
				v.multiformat(rp+"."+k, d)
			}
		}
		if dc, ok := rm["defaultConfiguration"]; ok {
			if dm, ok := v.object(rp+".defaultConfiguration", dc, "reportingConfiguration"); ok {
				v.enum(rp+".defaultConfiguration", dm, "level", "level")
			}
		}
		v.properties(rp, rm)
	}
}

func (v *validator) multiformat(path string, x any) {
	m, ok := v.object(path, x, "multiformatMessage")
	if !ok {
		return
	}
	v.str(path, m, "text", true)
	v.str(path, m, "markdown", false)
}

func (v *validator) message(path string, x any) {
	m, ok := v.object(path, x, "message")
	if !ok {
		return
	}
	_, hasText := m["text"]
	_, hasID := m["id"]
	if !hasText && !hasID {
		v.add(path, "message needs text or id")
	}
	v.str(path, m, "text", false)
	v.str(path, m, "id", false)
	v.str(path, m, "markdown", false)
}

func (v *validator) result(path string, x any) {
	m, ok := v.object(path, x, "result")
	if !ok {
		return
	}
	if msg, ok := m["message"]; !ok {
		v.add(path, "missing required property message")
	} else {
		v.message(path+".message", msg)
	}
	ruleID, _ := v.str(path, m, "ruleId", false)
	v.integer(path, m, "ruleIndex", -1)
	if len(v.ruleIDs) > 0 {
		if ruleID != "" {
			found := false
			for _, id := range v.ruleIDs {
				if id == ruleID {
					found = true
					break
				}
			}
			if !found {
				v.add(path+".ruleId", "rule %q is not declared on the tool", ruleID)
			}
		}
		if x, ok := m["ruleIndex"]; ok {
			if n, isNum := x.(json.Number); isNum {
				if i, err := n.Int64(); err == nil && i >= 0 {
					if int(i) >= len(v.ruleIDs) {
						v.add(path+".ruleIndex", "must name a declared rule")
					} else if ruleID != "" && v.ruleIDs[i] != ruleID {
						v.add(path+".ruleIndex", "does not match ruleId %q", ruleID)
					}
				}
			}
		}
	}
	v.integer(path, m, "occurrenceCount", 1)
	v.enum(path, m, "level", "level")
	v.enum(path, m, "kind", "kind")
	v.enum(path, m, "baselineState", "baselineState")
	if r, ok := m["rank"]; ok {
		n, isNum := r.(json.Number)
		f, err := n.Float64()
		if !isNum || err != nil || f < -1 || f > 100 {
			v.add(path+".rank", "must be a number from -1 to 100")
		}
	}
	for _, k := range []string{"partialFingerprints", "fingerprints"} {
		if fp, ok := m[k]; ok {
			fm, ok := fp.(map[string]any)
			if !ok {
				v.add(path+"."+k, "must be an object")
				continue
			}
			for fk, fv := range fm {
				if _, ok := fv.(string); !ok {
					v.add(path+"."+k+"."+fk, "must be a string")
				}
			}
		}
	}
	for i, l := range v.array(path, m, "locations", false) {
		v.location(fmt.Sprintf("%s.locations[%d]", path, i), l)
	}
	for i, cf := range v.array(path, m, "codeFlows", false) {
		cp := fmt.Sprintf("%s.codeFlows[%d]", path, i)
		cm, ok := v.object(cp, cf, "codeFlow")
		if !ok {
			continue
		}
		tfs := v.array(cp, cm, "threadFlows", true)
		if tfs != nil && len(tfs) == 0 {
			v.add(cp+".threadFlows", "must have at least one item")
		}
		for j, tf := range tfs {
			tp := fmt.Sprintf("%s.threadFlows[%d]", cp, j)
			tm, ok := v.object(tp, tf, "threadFlow")
			if !ok {
				continue
			}
			locs := v.array(tp, tm, "locations", true)
			if locs != nil && len(locs) == 0 {
				v.add(tp+".locations", "must have at least one item")
			}
			for k, tl := range locs {
				lp := fmt.Sprintf("%s.locations[%d]", tp, k)
				lm, ok := v.object(lp, tl, "threadFlowLocation")
				if !ok {
					continue
				}
				if loc, ok := lm["location"]; ok {
					v.location(lp+".location", loc)
				}
			}
		}
	}
	for i, s := range v.array(path, m, "suppressions", false) {
		sp := fmt.Sprintf("%s.suppressions[%d]", path, i)
		sm, ok := v.object(sp, s, "suppression")
		if !ok {
			continue
		}
		if _, ok := sm["kind"]; !ok {
			v.add(sp, "missing required property kind")
		}
		v.enum(sp, sm, "kind", "suppressionKind")
		v.enum(sp, sm, "status", "suppressionStat")
		v.str(sp, sm, "justification", false)
	}
	v.properties(path, m)
}

func (v *validator) location(path string, x any) {
	m, ok := v.object(path, x, "location")
	if !ok {
		return
	}
	if msg, ok := m["message"]; ok {
		v.message(path+".message", msg)
	}
	if pl, ok := m["physicalLocation"]; ok {
		pm, ok := v.object(path+".physicalLocation", pl, "physicalLocation")
		if ok {
			_, hasAddr := pm["address"]
			al, hasArt := pm["artifactLocation"]
			if !hasAddr && !hasArt {
				v.add(path+".physicalLocation", "needs address or artifactLocation")
			}
			if hasArt {
				v.artifactLocation(path+".physicalLocation.artifactLocation", al)
			}
			for _, k := range []string{"region", "contextRegion"} {
				if r, ok := pm[k]; ok {
					v.region(path+".physicalLocation."+k, r)
				}
			}
		}
	}
	v.properties(path, m)
}

func (v *validator) artifactLocation(path string, x any) {
	m, ok := v.object(path, x, "artifactLocation")
	if !ok {
		return
	}
	u, hasURI := v.str(path, m, "uri", false)
	if hasURI && strings.ContainsAny(u, " \t\n\\") {
		v.add(path+".uri", "must be a URI reference (use forward slashes and percent-encoding): %q", u)
	}
	if _, hasBase := v.str(path, m, "uriBaseId", false); hasBase && hasURI && HasScheme(u) {
		// SARIF 2.1.0 §3.4.4: uriBaseId is absent when uri is absolute.
		v.add(path+".uriBaseId", "must be absent because uri %q is absolute", u)
	}
	v.integer(path, m, "index", -1)
}

func (v *validator) region(path string, x any) {
	m, ok := v.object(path, x, "region")
	if !ok {
		return
	}
	for _, k := range []string{"startLine", "startColumn", "endLine", "endColumn"} {
		v.integer(path, m, k, 1)
	}
	for _, k := range []string{"charOffset", "byteOffset"} {
		v.integer(path, m, k, -1)
	}
	for _, k := range []string{"charLength", "byteLength"} {
		v.integer(path, m, k, 0)
	}
	if s, ok := m["snippet"]; ok {
		if sm, ok := v.object(path+".snippet", s, "artifactContent"); ok {
			v.str(path+".snippet", sm, "text", false)
		}
	}
}

// HasScheme reports whether u is an absolute URI (it starts with a scheme
// such as file: or https:).
func HasScheme(u string) bool {
	i := strings.Index(u, ":")
	if i < 1 {
		return false
	}
	for j := 0; j < i; j++ {
		c := u[j]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !(letter || j > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return false
		}
	}
	return true
}

// ErrNotSARIF is returned by helpers when input is not a SARIF log.
var ErrNotSARIF = errors.New("not a SARIF 2.1.0 log")
