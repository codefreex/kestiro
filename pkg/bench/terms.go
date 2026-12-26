// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package bench

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/core"
)

// Whether measurements of an outside tool may be published (BEN-002). Many
// products forbid it in their terms, so nothing is published by default.
const (
	// PublishYes: an open-source licence that says nothing against it.
	PublishYes = "yes"
	// PublishAsk: the terms do not mention it, or allow it only for some
	// uses. A person has to decide and write the decision down.
	PublishAsk = "ask"
	// PublishNo: the terms forbid comparisons, or allow no competing use.
	PublishNo = "no"
)

// Terms are what a tool's licence says about publishing measurements.
type Terms struct {
	Tool    string `json:"tool"`
	Title   string `json:"title"`
	Licence string `json:"licence"`
	Publish string `json:"publish"`
	Why     string `json:"why"`
	Source  string `json:"source"`
	// Checked is the day the terms were read, empty when nobody has.
	Checked string `json:"checked,omitempty"`
}

const checked = "2026-12-25"

// ToolTerms lists the outside tools Kestiro knows. It is a reading aid, not
// legal advice; terms change, so read them again before publishing.
var ToolTerms = []Terms{
	{"bandit", "Bandit", "Apache-2.0", PublishYes, "Open source, no limit on publishing results.", "https://github.com/PyCQA/bandit/blob/main/LICENSE", checked},
	{"gosec", "gosec", "Apache-2.0", PublishYes, "Open source, no limit on publishing results.", "https://github.com/securego/gosec/blob/master/LICENSE.txt", checked},
	{"opengrep", "Opengrep with your own rules", "LGPL-2.1", PublishYes, "Open source, no limit on publishing results. The licence of the rules you use applies as well.", "https://github.com/opengrep/opengrep/blob/main/LICENSE", checked},
	{"mini-swe-agent", "mini-SWE-agent", "MIT", PublishYes, "Open source, no limit on publishing results. The terms of the AI model you connect apply as well.", "https://github.com/SWE-agent/mini-swe-agent/blob/main/LICENSE.md", checked},
	{"semgrep", "Semgrep with rules from its registry", "LGPL-2.1, rules under the Semgrep Rules License", PublishAsk, "The program is open source. Its registry rules may be used for your own internal business purposes only, and the text does not mention publishing results.", "https://semgrep.dev/legal/rules-license/", checked},
	{"codeql", "CodeQL", "GitHub CodeQL terms", PublishAsk, "Without a paid licence it may be used on open-source code and for academic research only. The terms do not mention publishing results.", "https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md", checked},
	{"claude-code", "Claude Code", "Anthropic commercial terms", PublishAsk, "The terms forbid use to build a competing product and do not mention publishing results.", "https://www.anthropic.com/legal/commercial-terms", checked},
	{"codex-cli", "Codex CLI", "Apache-2.0, service under the OpenAI agreement", PublishAsk, "The program is open source. The service agreement does not mention publishing results, and it limits the use of names in marketing.", "https://openai.com/policies/services-agreement/", checked},
	{"gemini-cli", "Gemini CLI", "Apache-2.0, service under Google's terms", PublishAsk, "The program is open source. The terms of the service have not been read for this list.", "https://github.com/google-gemini/gemini-cli/blob/main/LICENSE", ""},
	{"sonarqube", "SonarQube", "LGPL-3.0, analyzers under the Sonar Source-Available License", PublishNo, "The analyzers may be used for a non-competitive purpose only, and the licence rules out analysing their results with AI.", "https://www.sonarsource.com/license/ssal/", checked},
	{"semgrep-platform", "Semgrep AppSec Platform", "Semgrep terms of service", PublishNo, "The terms forbid measuring the service for a competitive purpose without written consent.", "https://semgrep.dev/legal/terms", checked},
	{"snyk", "Snyk", "Snyk agreement", PublishNo, "The agreement is reported to forbid competitive comparisons. It has not been read for this list, so nothing is published.", "https://snyk.io/policies/", ""},
}

// TermsFor finds the terms of a tool. An unknown tool is never published
// before a person has read its terms.
func TermsFor(tool string) Terms {
	i := slices.IndexFunc(ToolTerms, func(t Terms) bool { return t.Tool == strings.ToLower(tool) })
	if i < 0 {
		return Terms{Tool: tool, Title: tool, Licence: "not known", Publish: PublishAsk, Why: "Nobody has read the terms of this tool for this list."}
	}
	return ToolTerms[i]
}

// Permission is a person's decision to publish measurements of a tool whose
// terms leave it open.
type Permission struct {
	Tool   string `json:"tool"`
	By     string `json:"decided_by"`
	Date   string `json:"date"`
	Reason string `json:"reason"`
}

// LoadPermissions reads the decisions; no file means none.
func LoadPermissions(path string) ([]Permission, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ps []Permission
	if err := json.Unmarshal(b, &ps); err != nil {
		return nil, core.Usage("%s cannot be read: %v", path, err)
	}
	for _, p := range ps {
		if p.Tool == "" || p.By == "" || p.Date == "" || p.Reason == "" {
			return nil, core.Usage("%s: every decision needs tool, decided_by, date and reason", path)
		}
	}
	return ps, nil
}

// MayPublish reports whether the numbers of a system may be published, and
// if not, why.
func MayPublish(s System, ps []Permission) (bool, string) {
	if s.Tool == "" {
		return true, ""
	}
	t := TermsFor(s.Tool)
	switch t.Publish {
	case PublishYes:
		return true, ""
	case PublishAsk:
		if slices.ContainsFunc(ps, func(p Permission) bool { return strings.EqualFold(p.Tool, s.Tool) }) {
			return true, ""
		}
	}
	return false, t.Why
}
