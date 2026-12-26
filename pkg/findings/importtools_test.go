// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package findings

import (
	"strings"
	"testing"

	"github.com/codefreex/kestiro/pkg/core"
)

func TestREQ_CMP008_ImportsFromOtherScannersMeet(t *testing.T) {
	snyk := `{"vulnerabilities":[{"id":"SNYK-JS-LODASH-1018905","title":"Prototype Pollution","severity":"high","packageName":"lodash","version":"4.17.15","identifiers":{"CVE":["CVE-2019-10744"],"CWE":["CWE-1321"],"GHSA":["GHSA-jf85-cpcp-j695"]},"description":"Prototype pollution","fixedIn":["4.17.19"]}],"ok":false,"packageManager":"npm","displayTargetFile":"package-lock.json"}`
	trivy := `{"SchemaVersion":2,"ArtifactName":"shop","Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2019-10744","PkgName":"lodash","InstalledVersion":"4.17.15","FixedVersion":"4.17.19","Title":"lodash: Prototype Pollution","Severity":"HIGH","CweIDs":["CWE-1321"]}]}]}`
	csv := "title,severity,file,line,cwe,rule\nSQL injection,high,app/db.py,12,CWE-89,sql-concat\n"

	if got := DetectFormat([]byte(snyk)); got != FormatSnyk {
		t.Fatalf("snyk format %q", got)
	}
	if got := DetectFormat([]byte(trivy)); got != FormatTrivy {
		t.Fatalf("trivy format %q", got)
	}
	if got := DetectFormat([]byte(csv)); got != FormatCSV {
		t.Fatalf("csv format %q", got)
	}

	f := newFixture(t)
	res, err := f.st.Import(f.ctx, f.proj.ID, strings.NewReader(snyk), FormatAuto, "dev")
	mustNoErr(t, err)
	if res.Created != 1 {
		t.Fatalf("snyk created %+v", res)
	}
	res, err = f.st.Import(f.ctx, f.proj.ID, strings.NewReader(trivy), FormatAuto, "dev")
	mustNoErr(t, err)
	if res.Created != 0 || res.Seen != 1 {
		t.Fatalf("trivy should meet the Snyk finding: %+v", res)
	}
	list, err := f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
	mustNoErr(t, err)
	if len(list) != 1 || list[0].RuleID != "GHSA-jf85-cpcp-j695" || list[0].Label != core.LabelLead {
		t.Fatalf("kept finding %+v", list)
	}

	res, err = f.st.Import(f.ctx, f.proj.ID, strings.NewReader(csv), FormatCSV, "dev")
	mustNoErr(t, err)
	if res.Created != 1 {
		t.Fatalf("csv %+v", res)
	}
	list, _ = f.st.List(f.ctx, Filter{ProjectID: f.proj.ID})
	g := byTitle(list, "SQL injection")
	if g == nil || g.CWE != "CWE-89" || g.Location.File != "app/db.py" || g.Label != core.LabelLead {
		t.Fatalf("csv finding %+v", g)
	}
}
