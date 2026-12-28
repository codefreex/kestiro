// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
	"github.com/codefreex/kestiro/pkg/sbom"
	"github.com/codefreex/kestiro/pkg/scan"
	"github.com/codefreex/kestiro/pkg/scan/deps"
)

// newSBOMCmd builds `kestiro sbom` (DET-005 to DET-007).
func newSBOMCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sbom",
		Short: "Generate a software bill of materials and check licenses",
		Long: `Work with the project's software bill of materials (SBOM):

  generate   write a CycloneDX 1.6 or SPDX 2.3 SBOM from the lockfiles and the exact versions in
             manifests, including AI components (model files, models used by name, datasets and
             MCP servers)
  check      check dependencies for known vulnerabilities, malicious or look-alike packages,
             install scripts and license problems
  licenses   list dependency licenses and flag ones that do not fit the project

Supported lockfiles: package-lock.json, pnpm-lock.yaml, yarn.lock, go.mod, go.sum, requirements*.txt,
poetry.lock, uv.lock, Pipfile.lock, composer.lock, Gemfile.lock, Cargo.lock, pom.xml, gradle.lockfile and
packages.lock.json.

Without a lockfile, the exact versions in package.json, composer.json, Gemfile, pyproject.toml, Pipfile,
Cargo.toml, build.gradle(.kts), gradle/libs.versions.toml, .csproj, .fsproj, .vbproj and
Directory.Packages.props are used. Ranges are not guessed: the output says which files have packages that
are missing from the result, and how to get their lockfile.`,
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newSBOMGenerateCmd(app), newSBOMCheckCmd(app), newSBOMLicensesCmd(app))
	return cmd
}

type sbomInputs struct {
	root     string
	name     string
	pkgs     []deps.Package
	files    []string
	license  string
	propriet bool
	notes    []string
	open     []deps.Open
}

func sbomLoad(cmd *cobra.Command, app *App, args []string, resolveLicenses bool) (*sbomInputs, error) {
	root := app.Project()
	if len(args) == 1 {
		root = args[0]
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, core.Usage("cannot use the folder %s: %v", root, err)
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return nil, core.Usage("the folder %s does not exist", root)
	}
	fsys := os.DirFS(abs)
	list, err := scan.ListFiles(cmd.Context(), fsys)
	if err != nil {
		return nil, err
	}
	in := &sbomInputs{root: abs, name: filepath.Base(abs)}
	for _, f := range list {
		in.files = append(in.files, f.Rel)
	}
	proj := deps.ReadProject(fsys, scan.PackageFiles(list))
	in.pkgs, in.open, in.notes = proj.Packages, proj.Open, proj.Notes()
	if resolveLicenses {
		sbom.Resolve(in.pkgs, sbom.DefaultCaches(abs))
	}
	in.license, in.propriet = sbom.ProjectLicense(fsys)
	if b, err := os.ReadFile(filepath.Join(abs, "package.json")); err == nil {
		var pj struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(b, &pj) == nil && pj.Name != "" {
			in.name = pj.Name
		}
	}
	return in, nil
}

func newSBOMGenerateCmd(app *App) *cobra.Command {
	var format, output, version string
	var noAI, noLicenses bool
	cmd := &cobra.Command{
		Use:   "generate [path]",
		Short: "Write a CycloneDX or SPDX SBOM",
		Example: `  kestiro sbom generate -o sbom.cdx.json
  kestiro sbom generate --format spdx -o sbom.spdx.json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := sbom.ParseFormat(format)
			if err != nil {
				return core.Usage("--format: %v", err)
			}
			in, err := sbomLoad(cmd, app, args, !noLicenses)
			if err != nil {
				return err
			}
			var ai []sbom.AIComponent
			if !noAI {
				ai = sbom.FindAI(os.DirFS(in.root), in.files)
			}
			doc := sbom.New(in.name, version, in.pkgs, ai, core.Version, time.Now())
			doc.ProjectLicense, doc.Open = in.license, in.open
			b, err := doc.Write(f)
			if err != nil {
				return err
			}
			for _, n := range in.notes {
				if output == "" || output == "-" { // standard output is the bill itself
					fmt.Fprintln(app.Err, "Note: "+n)
				} else {
					app.Infof("Note: %s", n)
				}
			}
			if output == "" || output == "-" {
				_, err := app.Out.Write(b)
				return err
			}
			if err := fndWriteFile(output, b); err != nil {
				return err
			}
			return app.Print(map[string]any{"path": output, "format": string(f), "packages": len(doc.Packages), "ai_components": len(doc.AI), "complete": len(doc.Open) == 0, "dependencies_not_checked": doc.Open}, func(w io.Writer) {
				name := "CycloneDX 1.6"
				if f == sbom.SPDX {
					name = "SPDX 2.3"
				}
				fmt.Fprintf(w, "Wrote a %s SBOM with %s and %s to %s.\n", name, scnCount(len(doc.Packages), "package", "packages"), scnCount(len(doc.AI), "AI component", "AI components"), output)
			})
		},
	}
	cmd.Flags().StringVar(&format, "format", "cyclonedx", "cyclonedx or spdx")
	cmd.Flags().StringVarP(&output, "output", "o", "", "write to this file instead of standard output")
	cmd.Flags().StringVar(&version, "version", "", "version of this project to record")
	cmd.Flags().BoolVar(&noAI, "no-ai", false, "leave out AI components")
	cmd.Flags().BoolVar(&noLicenses, "no-licenses", false, "do not read installed packages to fill in missing licenses")
	return cmd
}

// sbomProblem is one row of `sbom check`.
type sbomProblem struct {
	Severity core.Severity `json:"severity"`
	Type     string        `json:"type"` // vulnerability, malicious, look-alike, install-script, license
	Package  string        `json:"package"`
	Version  string        `json:"version"`
	ID       string        `json:"id,omitempty"`
	Title    string        `json:"title"`
	Fix      string        `json:"fix,omitempty"`
	File     string        `json:"file,omitempty"`
}

func newSBOMCheckCmd(app *App) *cobra.Command {
	var sbomFile, failOn, policy string
	var noLicenses bool
	cmd := &cobra.Command{
		Use:   "check [path]",
		Short: "Check dependencies for vulnerabilities, malicious packages and license problems",
		Long: `Check the project's dependencies (or an existing SBOM file) against the OSV advisory database, which
includes known malicious packages. It also flags names that imitate popular packages, npm packages that
run code when installed, and licenses that do not fit the project.

Advisory results are cached in ~/.kestiro/cache/osv; with --offline only the cache is used.
Exit code 1 when a problem is at or above --fail-on (default high), and 4 when packages could not be looked
up because the database did not answer. With --fail-on none neither happens.`,
		Example: `  kestiro sbom check
  kestiro sbom check --sbom vendor-sbom.cdx.json --fail-on critical
  kestiro sbom check --policy proprietary`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			failSev := core.Severity("")
			if failOn != "" && failOn != "none" {
				s, err := core.ParseSeverity(failOn)
				if err != nil {
					return core.Usage("--fail-on: %v", err)
				}
				failSev = s
			}
			pol, ok := sbom.ParsePolicy(policy)
			if !ok {
				return core.Usage("--policy must be auto, proprietary or open-source")
			}
			var in *sbomInputs
			var err error
			if sbomFile != "" {
				in = &sbomInputs{name: sbomFile}
				if in.pkgs, err = readSBOMFile(sbomFile); err != nil {
					return core.Usage("--sbom: %v", err)
				}
				in.propriet = true
			} else {
				if in, err = sbomLoad(cmd, app, args, !noLicenses); err != nil {
					return err
				}
			}
			proprietary := in.propriet
			switch pol {
			case sbom.PolicyProprietary:
				proprietary = true
			case sbom.PolicyOpenSource:
				proprietary = false
			}
			var src deps.Source = &deps.OSV{CacheDir: scan.DefaultCacheDir()}
			if app.Offline {
				src = offlineAdvisories(ctx, app)
			} else if scanAdvisories != nil {
				src = scanAdvisories
			}
			adv, st, err := src.Lookup(ctx, in.pkgs)
			if err != nil {
				return err
			}
			var probs []sbomProblem
			for _, p := range in.pkgs {
				fix := deps.FixForAll(p.Version, adv[p.Key()])
				for _, a := range adv[p.Key()] {
					pr := sbomProblem{Severity: a.Severity, Type: "vulnerability", Package: p.Name, Version: p.Version, ID: a.BestID(), Title: a.Summary, File: p.File}
					if a.Malicious {
						pr.Type, pr.ID, pr.Title = "malicious", a.ID, "Known malicious package"
					}
					if len(a.Fixed) > 0 {
						own := a.FixFor(p.Version)
						pr.Fix = "upgrade to " + own
						if deps.Newer(own, p.Version) && deps.Newer(fix, own) {
							pr.Fix = "upgrade to " + fix + " (this flaw alone: " + own + ")"
						}
					}
					probs = append(probs, pr)
				}
				if look, ok := deps.LookAlike(p.Ecosystem, p.Name); ok {
					probs = append(probs, sbomProblem{Severity: core.SevMedium, Type: "look-alike", Package: p.Name, Version: p.Version, Title: "Name looks like the popular package " + look, File: p.File})
				}
				if deps.UnusualInstallScript(p) {
					probs = append(probs, sbomProblem{Severity: core.SevLow, Type: "install-script", Package: p.Name, Version: p.Version, Title: "Runs code when installed", File: p.File})
				}
			}
			for _, is := range sbom.Check(in.pkgs, in.license, proprietary) {
				lic := is.License
				if lic == "" {
					lic = "unknown"
				}
				probs = append(probs, sbomProblem{Severity: is.Severity, Type: "licence", Package: is.Package.Name, Version: is.Package.Version, ID: lic, Title: is.Message, File: is.Package.File})
			}
			sort.SliceStable(probs, func(i, j int) bool { return probs[i].Severity.Rank() > probs[j].Severity.Rank() })
			notes := append(in.notes, st.Notes...)
			notLooked := st.Unchecked
			st.Unchecked += deps.Project{Open: in.open}.Unchecked()
			result := map[string]any{"packages": len(in.pkgs), "checked": st.Checked, "not_checked": st.Unchecked, "dependencies_not_checked": in.open, "problems": probs, "notes": notes,
				"project_license": in.license, "proprietary": proprietary}
			if err := app.Print(result, func(w io.Writer) {
				fmt.Fprintf(w, "Checked %s (%d looked up", scnCount(len(in.pkgs), "package", "packages"), st.Checked)
				if st.Unchecked > 0 {
					fmt.Fprintf(w, ", %d could not be checked", st.Unchecked)
				}
				fmt.Fprintln(w, ").")
				if len(probs) == 0 && (len(in.open) > 0 || st.Unchecked > 0) {
					fmt.Fprintln(w, "No problems found in the packages that could be checked.")
				} else if len(probs) == 0 {
					fmt.Fprintln(w, "No problems found.")
				} else {
					tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
					fmt.Fprintln(tw, "SEVERITY\tTYPE\tPACKAGE\tID\tDETAIL")
					for _, p := range probs {
						detail := p.Title
						if p.Fix != "" {
							detail += " (" + p.Fix + ")"
						}
						fmt.Fprintf(tw, "%s\t%s\t%s@%s\t%s\t%s\n", findings.SeverityText(p.Severity), p.Type, p.Package, p.Version, p.ID, fndTrunc(detail, 90))
					}
					tw.Flush()
				}
				for _, n := range notes {
					fmt.Fprintln(w, "Note: "+n)
				}
			}); err != nil {
				return err
			}
			if failSev != "" {
				n := 0
				for _, p := range probs {
					if p.Severity.Rank() >= failSev.Rank() {
						n++
					}
				}
				found := fmt.Sprintf("%s at or above %s", scnCount(n, "problem", "problems"), strings.ToLower(findings.SeverityWord(failSev)))
				// As in a scan: a list that did not answer is not a pass, and
				// --offline is a choice.
				if notLooked > 0 && !app.Offline {
					err := fmt.Errorf("partial result: %s. The notes say why. Run the check again when that is solved", scanNotLooked(notLooked))
					if n > 0 {
						err = fmt.Errorf("%w. What was checked has %s", err, found)
					}
					return &core.ExitError{Code: core.ExitPartial, Err: err}
				}
				if n > 0 {
					return &core.ExitError{Code: core.ExitFindings, Err: errors.New(found)}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&sbomFile, "sbom", "", "check this CycloneDX or SPDX JSON file instead of the project's lockfiles")
	cmd.Flags().StringVar(&failOn, "fail-on", "high", "exit 1 if a problem is at or above this severity (or none)")
	cmd.Flags().StringVar(&policy, "policy", "auto", "license policy: auto (from the project's license), proprietary or open-source")
	cmd.Flags().BoolVar(&noLicenses, "no-licenses", false, "do not read installed packages to fill in missing licenses")
	return cmd
}

// readSBOMFile reads package URLs from a CycloneDX or SPDX JSON file.
func readSBOMFile(path string) ([]deps.Package, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
				Expression string `json:"expression"`
			} `json:"licenses"`
		} `json:"components"`
		SPDXVersion string `json:"spdxVersion"`
		Packages    []struct {
			LicenseDeclared string `json:"licenseDeclared"`
			ExternalRefs    []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("not a JSON SBOM: %v", err)
	}
	var out []deps.Package
	switch {
	case doc.BOMFormat == "CycloneDX":
		for _, c := range doc.Components {
			p, ok := deps.ParsePURL(c.PURL)
			if !ok {
				continue
			}
			for _, l := range c.Licenses {
				switch {
				case l.Expression != "":
					p.License = l.Expression
				case l.License.ID != "":
					p.License = l.License.ID
				default:
					p.License = l.License.Name
				}
			}
			p.File = path
			out = append(out, p)
		}
	case doc.SPDXVersion != "":
		for _, pk := range doc.Packages {
			for _, r := range pk.ExternalRefs {
				if r.Type != "purl" {
					continue
				}
				if p, ok := deps.ParsePURL(r.Locator); ok {
					if pk.LicenseDeclared != "NOASSERTION" {
						p.License = pk.LicenseDeclared
					}
					p.File = path
					out = append(out, p)
				}
			}
		}
	default:
		return nil, fmt.Errorf("the file is neither CycloneDX nor SPDX JSON")
	}
	return out, nil
}

func newSBOMLicensesCmd(app *App) *cobra.Command {
	var policy, failOn string
	var all bool
	cmd := &cobra.Command{
		Use:   "licenses [path]",
		Short: "List dependency licenses and flag ones that do not fit the project",
		Long: `List the license of every dependency, grouped by kind, and flag licenses that do not fit the project.
For a proprietary project (no open-source license, "UNLICENSED" or a private package) GPL, AGPL and SSPL are
flagged as high. Licenses are read from lockfiles and from installed packages on this machine (node_modules,
the Go module cache, Cargo registry, virtualenvs, NuGet and Maven caches); nothing is sent over the network.`,
		Aliases: []string{"licences"},
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pol, ok := sbom.ParsePolicy(policy)
			if !ok {
				return core.Usage("--policy must be auto, proprietary or open-source")
			}
			var failSev core.Severity
			if failOn != "" {
				s, err := core.ParseSeverity(failOn)
				if err != nil {
					return core.Usage("--fail-on: %v", err)
				}
				failSev = s
			}
			in, err := sbomLoad(cmd, app, args, true)
			if err != nil {
				return err
			}
			proprietary := in.propriet
			if pol == sbom.PolicyProprietary {
				proprietary = true
			} else if pol == sbom.PolicyOpenSource {
				proprietary = false
			}
			issues := sbom.Check(in.pkgs, in.license, proprietary)
			byClass := map[sbom.Class]int{}
			type row struct {
				Package string     `json:"package"`
				Version string     `json:"version"`
				License string     `json:"license"`
				Class   sbom.Class `json:"class"`
				Dev     bool       `json:"dev,omitempty"`
			}
			var rows []row
			seen := map[string]bool{}
			for _, p := range in.pkgs {
				if p.Version == "" || seen[p.Key()] {
					continue
				}
				seen[p.Key()] = true
				c := sbom.Classify(p.License)
				byClass[c]++
				rows = append(rows, row{p.Name, p.Version, p.License, c, p.Dev})
			}
			projLic := in.license
			if projLic == "" {
				projLic = "none found"
			}
			if err := app.Print(map[string]any{"project_license": in.license, "proprietary": proprietary, "by_class": byClass, "packages": rows, "issues": issues, "dependencies_not_checked": in.open, "notes": in.notes}, func(w io.Writer) {
				kind := "open source"
				if proprietary {
					kind = "proprietary"
				}
				fmt.Fprintf(w, "Project license: %s (treated as %s).\n", projLic, kind)
				fmt.Fprintf(w, "%s:\n", scnCount(len(rows), "dependency", "dependencies"))
				for _, c := range []sbom.Class{sbom.ClassPermissive, sbom.ClassPublicDomain, sbom.ClassWeakCopyleft, sbom.ClassStrongCopyleft, sbom.ClassNetworkCopyleft, sbom.ClassSourceAvailable, sbom.ClassProprietary, sbom.ClassUnknown} {
					if n := byClass[c]; n > 0 {
						fmt.Fprintf(w, "  %-48s %d\n", sbom.ClassText(c), n)
					}
				}
				if all {
					tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
					fmt.Fprintln(tw, "\nPACKAGE\tVERSION\tLICENCE\tKIND")
					for _, r := range rows {
						lic := r.License
						if lic == "" {
							lic = "unknown"
						}
						fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Package, r.Version, lic, sbom.ClassText(r.Class))
					}
					tw.Flush()
				}
				for _, n := range in.notes {
					fmt.Fprintln(w, "Note: "+n)
				}
				if len(issues) == 0 {
					fmt.Fprintln(w, "No license problems found.")
					return
				}
				fmt.Fprintln(w, "\nNeeds attention:")
				for _, is := range issues {
					lic := is.License
					if lic == "" {
						lic = "unknown"
					}
					fmt.Fprintf(w, "  %s  %s@%s (%s): %s\n", findings.SeverityText(is.Severity), is.Package.Name, is.Package.Version, lic, is.Message)
				}
			}); err != nil {
				return err
			}
			if failSev != "" {
				for _, is := range issues {
					if is.Severity.Rank() >= failSev.Rank() {
						return &core.ExitError{Code: core.ExitFindings, Err: fmt.Errorf("license problems at or above %s", strings.ToLower(findings.SeverityWord(failSev)))}
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&policy, "policy", "auto", "auto (from the project's license), proprietary or open-source")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit 1 if a license problem is at or above this severity")
	cmd.Flags().BoolVar(&all, "all", false, "list every package with its license")
	return cmd
}
