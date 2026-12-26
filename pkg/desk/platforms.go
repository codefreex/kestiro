// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import "strings"

// Platform is where a report goes.
type Platform string

const (
	HackerOne   Platform = "hackerone"
	Bugcrowd    Platform = "bugcrowd"
	Intigriti   Platform = "intigriti"
	YesWeHack   Platform = "yeswehack"
	Huntr       Platform = "huntr"
	Immunefi    Platform = "immunefi"
	HackenProof Platform = "hackenproof"
	GitHub      Platform = "github" // private vulnerability reporting to a maintainer
	Vendor      Platform = "vendor" // a vendor's own policy, contacted by mail or form
)

// How a report reaches a platform.
const (
	ChannelAPI      = "api"      // the platform's published interface
	ChannelAdvisory = "advisory" // GitHub private vulnerability reporting
	ChannelEmail    = "email"
	ChannelForm     = "form" // Kestiro prepares it; the person pastes it into the platform's page
)

// How programme rules are read.
const (
	ImportAPI  = "api"
	ImportFile = "file"
	ImportPage = "page" // security.txt and a repository's security policy
	ImportHand = "manual"
)

// PlatformInfo says what Kestiro can do on a platform, and where the person
// does the rest. ImportNote and SubmitNote are shown to people.
type PlatformInfo struct {
	ID          Platform `json:"id"`
	Name        string   `json:"name"`
	Import      string   `json:"import"`
	ImportNote  string   `json:"import_note"`
	Channel     string   `json:"channel"`
	SubmitNote  string   `json:"submit_note"`
	Outcomes    bool     `json:"outcomes_read"`
	NeedsKey    bool     `json:"needs_key"`
	KeyHelp     string   `json:"key_help,omitempty"`
	Connected   bool     `json:"connected"`
	Bounty      bool     `json:"bounty"`
	SeverityRef string   `json:"severity_scale"`
}

// platforms is the capability matrix (GAP-050). Where a platform publishes
// no interface for researchers to send a report, Kestiro prepares the text
// and the person submits it on the platform's own page.
var platforms = []PlatformInfo{
	{ID: HackerOne, Name: "HackerOne", Import: ImportAPI, ImportNote: "Read with your HackerOne API token, or from the scope file you download on the programme page.",
		Channel: ChannelAPI, SubmitNote: "Sent with your own HackerOne account when you confirm.", Outcomes: true, NeedsKey: true,
		KeyHelp: "Your HackerOne API identifier and token, written as identifier:token.", Bounty: true, SeverityRef: "none, low, medium, high, critical"},
	{ID: Bugcrowd, Name: "Bugcrowd", Import: ImportFile, ImportNote: "Read from the programme brief you save from its page.",
		Channel: ChannelForm, SubmitNote: "Bugcrowd has no interface for researchers to send reports. Kestiro prepares every field and you submit it on the programme page.", Bounty: true, SeverityRef: "P1 to P5"},
	{ID: Intigriti, Name: "Intigriti", Import: ImportAPI, ImportNote: "Read with your Intigriti researcher token.",
		Channel: ChannelForm, SubmitNote: "Intigriti's researcher interface is read-only. Kestiro prepares every field and you submit it on the programme page.", NeedsKey: true,
		KeyHelp: "A personal access token from your Intigriti profile.", Bounty: true, SeverityRef: "low to exceptional"},
	{ID: YesWeHack, Name: "YesWeHack", Import: ImportAPI, ImportNote: "Public programmes are read without an account; private ones with your token.",
		Channel: ChannelForm, SubmitNote: "Kestiro prepares every field and you submit it on the programme page.", KeyHelp: "A personal access token from your YesWeHack account.", Bounty: true, SeverityRef: "CVSS"},
	{ID: Huntr, Name: "huntr", Import: ImportFile, ImportNote: "Write the rules down from the programme page, or import a file.",
		Channel: ChannelForm, SubmitNote: "You submit it on huntr's page.", Bounty: true, SeverityRef: "CVSS"},
	{ID: Immunefi, Name: "Immunefi", Import: ImportFile, ImportNote: "Write the rules down from the programme page, or import a file.",
		Channel: ChannelForm, SubmitNote: "You submit it on Immunefi's page.", Bounty: true, SeverityRef: "low to critical"},
	{ID: HackenProof, Name: "HackenProof", Import: ImportFile, ImportNote: "Write the rules down from the programme page, or import a file.",
		Channel: ChannelForm, SubmitNote: "You submit it on HackenProof's page.", Bounty: true, SeverityRef: "low to critical"},
	{ID: GitHub, Name: "GitHub maintainers", Import: ImportPage, ImportNote: "Read from the repository's security policy.",
		Channel: ChannelAdvisory, SubmitNote: "Sent as a private vulnerability report with your own GitHub account when you confirm.", Outcomes: true, NeedsKey: true,
		KeyHelp: "A GitHub token that may write repository security advisories.", SeverityRef: "CVSS 4.0"},
	{ID: Vendor, Name: "Vendors and maintainers by mail", Import: ImportPage, ImportNote: "Read from the vendor's security.txt or their written policy.",
		Channel: ChannelEmail, SubmitNote: "Sent from your own mail account when you confirm, or saved as a message you send yourself.", SeverityRef: "CVSS 4.0"},
}

// platformInfo returns the entry of p.
func platformInfo(p Platform) (PlatformInfo, bool) {
	for _, i := range platforms {
		if i.ID == p {
			return i, true
		}
	}
	return PlatformInfo{}, false
}

// ParsePlatform reads a platform name typed by a person.
func ParsePlatform(v string) (Platform, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "h1":
		v = "hackerone"
	case "ywh":
		v = "yeswehack"
	case "email", "mail", "own":
		v = "vendor"
	}
	_, ok := platformInfo(Platform(v))
	return Platform(v), ok
}

// PlatformName is the name a person reads.
func PlatformName(p Platform) string {
	if i, ok := platformInfo(p); ok {
		return i.Name
	}
	return string(p)
}

// Platforms lists what each platform supports and whether a key is stored.
func (s *Service) Platforms() []PlatformInfo {
	out := append([]PlatformInfo(nil), platforms...)
	for i := range out {
		if _, err := s.key(out[i].ID); err == nil {
			out[i].Connected = true
		}
	}
	return out
}

// keyEnv are the environment variables read before the key store.
var keyEnv = map[Platform][]string{
	HackerOne: {"KESTIRO_HACKERONE_TOKEN"}, Intigriti: {"KESTIRO_INTIGRITI_TOKEN"}, YesWeHack: {"KESTIRO_YESWEHACK_TOKEN"},
	GitHub: {"KESTIRO_DISCLOSURE_GITHUB_TOKEN"},
}
