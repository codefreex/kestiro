// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package resilience

import (
	"context"
	"strings"

	"github.com/codefreex/kestiro/pkg/extensions/connectors"
	"github.com/codefreex/kestiro/pkg/findings"
)

// SitesProject is the project that findings of websites and shops go to.
const SitesProject = "Websites and shops"

// SaveSite turns what a look at a website, shop or payment account found
// into findings.
func SaveSite(ctx context.Context, fs *findings.Store, home string, s connectors.SiteState) error {
	if s.Report == nil {
		return nil
	}
	issues := make([]Issue, 0, len(s.Report.Issues))
	for _, i := range s.Report.Issues {
		issues = append(issues, Issue{Rule: i.Rule, Title: i.Title, On: strings.NewReplacer("\\", "/", "\n", " ").Replace(i.On), Why: i.Why, Fix: i.Fix, Severity: i.Severity, CWE: i.CWE, Money: s.Service != "wordpress"})
	}
	return Report{Findings: fs, Home: home, Folder: "sites", Project: SitesProject, Prefix: s.Service + "/" + strings.ReplaceAll(s.Name, "/", " "), Rules: "sites/", Title: s.Name}.Save(ctx, issues)
}
