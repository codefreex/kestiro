// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package ti

// Replayed feeds for tests, written for this suite in each source's public
// format. Identifiers mirror real public advisories so the shapes are
// realistic; descriptions are short paraphrases.

const osvFeed = `[
 {
  "id": "GHSA-35jh-r3h4-6jhm",
  "modified": "2024-03-01T00:00:00Z",
  "published": "2021-05-06T16:05:51Z",
  "aliases": ["CVE-2021-23337"],
  "summary": "Command injection in lodash",
  "details": "The template function can run attacker-supplied code.",
  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
  "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
  "references": [{"type": "ADVISORY", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}],
  "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-77", "CWE-94"]}
 },
 {
  "id": "PYSEC-2023-0001",
  "modified": "2023-02-01T00:00:00Z",
  "published": "2023-02-01T00:00:00Z",
  "aliases": ["CVE-2023-0001"],
  "summary": "SQL injection in demo-orm",
  "affected": [{"package": {"ecosystem": "PyPI", "name": "Demo_ORM"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.4.1"}]}]}]
 }
]`

const ghsaFeed = `[
 {
  "ghsa_id": "GHSA-35jh-r3h4-6jhm",
  "cve_id": "CVE-2021-23337",
  "html_url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
  "summary": "Command Injection in lodash",
  "description": "lodash versions prior to 4.17.21 are vulnerable to command injection via the template function.",
  "severity": "high",
  "identifiers": [{"type": "GHSA", "value": "GHSA-35jh-r3h4-6jhm"}, {"type": "CVE", "value": "CVE-2021-23337"}],
  "references": ["https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c"],
  "published_at": "2021-05-06T16:05:51Z",
  "updated_at": "2024-03-02T00:00:00Z",
  "withdrawn_at": null,
  "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "lodash"}, "vulnerable_version_range": "< 4.17.21", "first_patched_version": "4.17.21"}],
  "cvss": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "score": 7.2},
  "cwes": [{"cwe_id": "CWE-94", "name": "Code Injection"}]
 },
 {
  "ghsa_id": "GHSA-aaaa-bbbb-cccc",
  "cve_id": null,
  "summary": "Prototype pollution in tiny-merge",
  "severity": "critical",
  "published_at": "2026-12-19T09:00:00Z",
  "updated_at": "2026-12-19T09:00:00Z",
  "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "tiny-merge"}, "vulnerable_version_range": ">= 1.0.0, < 1.3.2", "first_patched_version": {"identifier": "1.3.2"}}]
 }
]`

const nvdFeed = `{
 "resultsPerPage": 2, "format": "NVD_CVE", "version": "2.0",
 "vulnerabilities": [
  {"cve": {"id": "CVE-2021-23337", "published": "2021-02-15T13:15:12.560", "lastModified": "2024-03-03T00:00:00.000", "vulnStatus": "Modified",
   "descriptions": [{"lang": "en", "value": "Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function."}],
   "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "baseScore": 7.2, "baseSeverity": "HIGH"}}]},
   "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-77"}]}],
   "references": [{"url": "https://snyk.io/vuln/SNYK-JS-LODASH-1040724"}]}},
  {"cve": {"id": "CVE-2021-44228", "published": "2021-12-10T10:15:09.143", "lastModified": "2024-02-01T00:00:00.000", "vulnStatus": "Analyzed",
   "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints."}],
   "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
   "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}]}],
   "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}]}}
 ]
}`

const kevFeed = `{
 "title": "CISA Catalog of Known Exploited Vulnerabilities",
 "catalogVersion": "2026.12.19",
 "dateReleased": "2026-12-19T12:00:00.000Z",
 "count": 1,
 "vulnerabilities": [
  {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
   "dateAdded": "2021-12-10", "shortDescription": "Apache Log4j2 contains a remote code execution flaw.", "requiredAction": "Apply updates per vendor instructions.",
   "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-20"]}
 ]
}`

const epssFeed = `#model_version:v2025.03.14,score_date:2026-12-19T00:00:00+0000
cve,epss,percentile
CVE-2021-23337,0.01234,0.85
CVE-2021-44228,0.94358,0.99995
`

// kevLodash adds the lodash CVE to the exploited list (used by the P0 test).
const kevLodash = `{
 "catalogVersion": "2026.12.20",
 "vulnerabilities": [
  {"cveID": "CVE-2021-23337", "vendorProject": "lodash", "product": "lodash", "vulnerabilityName": "lodash command injection",
   "dateAdded": "2026-12-20", "shortDescription": "Seeded test entry.", "requiredAction": "Upgrade.", "dueDate": "2027-01-10", "knownRansomwareCampaignUse": "Unknown"}
 ]
}`
