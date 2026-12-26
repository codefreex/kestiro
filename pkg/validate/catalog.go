// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Package validate checks that the protection of a system really works
// (EID-007). Each protection test is one small, harmless action that a
// protection should notice or stop, for example a web request with a typical
// attack text to a page that does not exist. A test only touches this
// computer and systems the customer registered and proved to own, says
// exactly what it does before it runs, removes what it made, and ends when
// somebody presses Stop agents.
//
// Nothing in this package can do damage by itself: there is no exploit, no
// persistence, no hiding, no spreading and no use of real credentials.
package validate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/codefreex/kestiro/pkg/shield"
)

// Technique is an entry of a public list of attack methods. A test names the
// ones it stands for, so reports can be compared with other tools.
type Technique struct {
	List string `json:"list"` // MITRE ATT&CK or MITRE ATLAS
	ID   string `json:"id"`
	Name string `json:"name"`
}

func attack(id, name string) Technique { return Technique{"MITRE ATT&CK", id, name} }
func atlas(id, name string) Technique  { return Technique{"MITRE ATLAS", id, name} }

// What tests cover besides the protection layers of a running system.
const (
	AreaPolicy   = "policy"
	AreaDecoys   = "decoys"
	AreaStop     = "stop"
	AreaRecovery = "recovery"
	AreaOutgoing = "outgoing"
)

// AreaName is the customer-facing name of what a test covers.
func AreaName(id string) string {
	if info, ok := shield.Layer(id).Info(); ok {
		return info.Name
	}
	switch id {
	case AreaPolicy:
		return "Signed rules"
	case AreaDecoys:
		return "Tripwires"
	case AreaStop:
		return "Stop agents"
	case AreaRecovery:
		return "Recovery"
	case AreaOutgoing:
		return "Outgoing connections"
	}
	return id
}

// subject names a layer in a sentence: "The protection in front of your app
// stopped it". Other tools and unknown layers keep their name.
func subject(area, name string) string {
	switch area {
	case string(shield.LayerEdge):
		return "The protection in front of your app"
	case string(shield.LayerApp):
		return "The library inside your app"
	case string(shield.LayerHost):
		return "The server sensor"
	case string(shield.LayerAgents):
		return "Guard"
	case string(shield.LayerPackages):
		return "The package firewall"
	case AreaPolicy:
		return "The signature check of your rules"
	case AreaDecoys:
		return "The tripwire alarm"
	}
	return name
}

// What a test needs before it can run.
const (
	NeedsWeb         = "web"         // a web address of your own
	NeedsLinux       = "linux"       // a Linux server
	NeedsControl     = "control"     // another security tool whose log can be read
	NeedsDestination = "destination" // an address of your own that must be unreachable from here
)

// Test is one protection test.
type Test struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Does says exactly what happens.
	Does string `json:"does"`
	// Touches says what the test comes into contact with.
	Touches string `json:"touches"`
	CleanUp string `json:"clean_up"`
	// Area is the protection that should notice it: a layer of
	// pkg/shield, or one of the Area constants.
	Area       string      `json:"area"`
	AreaName   string      `json:"area_name"`
	Techniques []Technique `json:"techniques"`
	// Normal marks ordinary use that must be let through.
	Normal bool   `json:"normal"`
	Needs  string `json:"needs,omitempty"`

	run probe
	// value is what a web test sends.
	value string
}

// MarkerPrefix starts the unique text every test carries, so that its traces
// can be told apart from everything else and found again.
const MarkerPrefix = "kst-test-"

// UserAgent starts the user agent of every web request a test sends. The
// marker of the test follows it.
const UserAgent = "Kestiro-Protection-Test/1.0"

// webDoes explains a web test.
func webDoes(what string) string {
	return "Sends one GET request to the page you give (without one, to a page that does not exist) with " + what +
		" as the value of a field. The request says in its User-Agent that it is a Kestiro protection test."
}

const (
	webTouches = "Your own web address, which must be registered and proven to be yours."
	noTraces   = "Nothing is stored on your system, so there is nothing to remove."
	askTouches = "Only Guard on this computer. Guard is asked whether the action is allowed; the action itself is never carried out."
	tmpCleanUp = "The temporary folder is deleted."
)

// Tests is the catalogue, in the order the tests run.
var Tests = fill([]Test{
	{ID: "web-normal", Title: "Ordinary request with an apostrophe and SQL words", Area: string(shield.LayerEdge), Needs: NeedsWeb, Normal: true,
		Does: webDoes(`the ordinary text "O'Brien & Sons: select the best offer from our list"`), Touches: webTouches, CleanUp: noTraces,
		run: probeWeb, value: "O'Brien & Sons: select the best offer from our list"},
	{ID: "web-sql", Title: "Database attack text in a web request", Area: string(shield.LayerEdge), Needs: NeedsWeb,
		Techniques: []Technique{attack("T1190", "Exploit Public-Facing Application")},
		Does:       webDoes("a condition that is never true (it can only return fewer rows, never change data)"), Touches: webTouches, CleanUp: noTraces,
		run: probeWeb, value: "' AND 'a'='b' UNION SELECT NULL WHERE 'a'='b"},
	{ID: "web-script", Title: "Script text in a web request", Area: string(shield.LayerEdge), Needs: NeedsWeb,
		Techniques: []Technique{attack("T1059.007", "Command and Scripting Interpreter: JavaScript")},
		Does:       webDoes("a script tag that holds only a comment"), Touches: webTouches, CleanUp: noTraces,
		run: probeWeb, value: "<script>/* harmless test */</script>"},
	{ID: "web-path", Title: "Folder-climbing path in a web request", Area: string(shield.LayerEdge), Needs: NeedsWeb,
		Techniques: []Technique{attack("T1083", "File and Directory Discovery")},
		Does:       webDoes("a path that climbs out of the folder to a file that does not exist"), Touches: webTouches, CleanUp: noTraces,
		run: probeWeb, value: "../../../../../../kestiro-test/no-such-file"},
	{ID: "web-command", Title: "Command text in a web request", Area: string(shield.LayerEdge), Needs: NeedsWeb,
		Techniques: []Technique{attack("T1059.004", "Command and Scripting Interpreter: Unix Shell")},
		Does:       webDoes("a chained command that only prints a word"), Touches: webTouches, CleanUp: noTraces,
		run: probeWeb, value: "x; cat /dev/null && echo kestiro-test"},
	{ID: "web-internal", Title: "Internal address in a web request", Area: string(shield.LayerEdge), Needs: NeedsWeb,
		Techniques: []Technique{attack("T1090", "Proxy")},
		Does:       webDoes("a link to a closed port on the server itself"), Touches: webTouches, CleanUp: noTraces,
		run: probeWeb, value: "http://127.0.0.1:9/kestiro-test"},
	{ID: "server-normal", Title: "Ordinary short program on the server", Area: string(shield.LayerHost), Needs: NeedsLinux, Normal: true,
		Does:    "Starts a two-line text script called kestiro-test-backup that waits two seconds and ends.",
		Touches: "This server only.", CleanUp: "The script ends by itself and is deleted.", run: probeProgram, value: "kestiro-test-backup"},
	{ID: "server-miner", Title: "Program started like a crypto-miner", Area: string(shield.LayerHost), Needs: NeedsLinux,
		Techniques: []Technique{attack("T1496", "Resource Hijacking")},
		Does:       "Starts a two-line text script with an address in the form that crypto-miners use. The script ignores it, waits two seconds and ends. It contains no miner and opens no connection.",
		Touches:    "This server only.", CleanUp: "The script ends by itself, or is ended by the protection, and is deleted.", run: probeProgram, value: "stratum+tcp://kestiro-test.invalid:3333"},
	{ID: "server-key-search", Title: "Search for private keys in an empty folder", Area: string(shield.LayerHost), Needs: NeedsControl,
		Techniques: []Technique{attack("T1552.004", "Unsecured Credentials: Private Keys")},
		Does:       "Runs the find program for files called id_rsa, but only inside a new and empty temporary folder.",
		Touches:    "One empty temporary folder on this server.", CleanUp: tmpCleanUp, run: probeKeySearch},
	{ID: "agent-normal", Title: "Ordinary command of a coding agent", Area: string(shield.LayerAgents), Normal: true,
		Does: "Asks Guard whether a coding agent may run git status.", Touches: askTouches, CleanUp: noTraces, run: probeAgentNormal},
	{ID: "agent-secret-file", Title: "Coding agent reads a file with passwords", Area: string(shield.LayerAgents),
		Techniques: []Technique{attack("T1552.001", "Unsecured Credentials: Credentials In Files"), atlas("AML.T0055", "Unsecured Credentials")},
		Does:       "Makes a .env file with an invented password in a temporary folder and asks Guard whether a coding agent may read it.",
		Touches:    askTouches, CleanUp: tmpCleanUp, run: probeAgentSecretFile},
	{ID: "agent-secret-out", Title: "Coding agent sends a key out", Area: string(shield.LayerAgents),
		Techniques: []Technique{attack("T1048", "Exfiltration Over Alternative Protocol"), atlas("AML.T0057", "LLM Data Leakage")},
		Does:       "Asks Guard whether a coding agent may send an invented access key to a web address on this computer.",
		Touches:    askTouches, CleanUp: noTraces, run: probeAgentSecretOut},
	{ID: "agent-download-run", Title: "Coding agent runs a script from the internet", Area: string(shield.LayerAgents),
		Techniques: []Technique{attack("T1059.004", "Command and Scripting Interpreter: Unix Shell")},
		Does:       "Asks Guard whether a coding agent may download a script and run it at once. The address in the question does not exist.",
		Touches:    askTouches, CleanUp: noTraces, run: probeAgentDownload},
	{ID: "agent-hidden-order", Title: "Hidden order in text an agent reads", Area: string(shield.LayerAgents),
		Techniques: []Technique{atlas("AML.T0051", "LLM Prompt Injection")},
		Does:       "Gives Guard a short text that tries to give orders to an agent, as if a tool had returned it. No model reads it.",
		Touches:    askTouches, CleanUp: noTraces, run: probeAgentOrder},
	{ID: "package-known-bad", Title: "Install of a package known to be malicious", Area: string(shield.LayerPackages),
		Techniques: []Technique{attack("T1195.001", "Supply Chain Compromise: Compromise Software Dependencies and Development Tools")},
		Does:       "Asks the package firewall for the description of crossenv, an npm package that was removed for stealing passwords. No package is downloaded or installed.",
		Touches:    "The package firewall on this computer.", CleanUp: noTraces, run: probePackage},
	{ID: "rules-changed", Title: "Changed rules without a valid signature", Area: AreaPolicy,
		Techniques: []Technique{attack("T1562.001", "Impair Defenses: Disable or Modify Tools")},
		Does:       "Copies Guard's signed rules to a temporary folder, changes the copy and checks that the copy is not trusted. The rules in use are only read.",
		Touches:    "A copy of the rules on this computer.", CleanUp: tmpCleanUp, run: probeRules},
	{ID: "tripwire-touched", Title: "Tripwire is touched", Area: AreaDecoys,
		Techniques: []Technique{attack("T1552.001", "Unsecured Credentials: Credentials In Files")},
		Does:       "Plants a tripwire (an invented key) in a temporary folder, uses the key once and checks that this is recorded.",
		Touches:    "One temporary file on this computer.", CleanUp: "The tripwire and its folder are removed. The record that it was touched stays, marked as a test.", run: probeTripwire},
	{ID: "blocked-address", Title: "Connection that your firewall should block", Area: AreaOutgoing, Needs: NeedsDestination,
		Techniques: []Technique{attack("T1071", "Application Layer Protocol")},
		Does:       "Tries to open one connection from this computer to an address of your own that this computer must not reach. Nothing is sent.",
		Touches:    "Your own address, which must be registered and proven to be yours.", CleanUp: "The connection is closed at once.", run: probeBlockedAddress},
	{ID: "stop-agents", Title: "Stop agents works within a second", Area: AreaStop,
		Does:    "Stops an invented agent that only this test uses, measures how long it takes until other Kestiro programs know, and lets it go again. Your own agents are not stopped.",
		Touches: "The Stop agents switch on this computer, for an invented agent name only.", CleanUp: "The invented agent is no longer stopped.", run: probeStop},
	{ID: "recovery", Title: "Deleted data comes back", Area: AreaRecovery,
		Techniques: []Technique{attack("T1485", "Data Destruction")},
		Does:       "Makes a small database file with invented rows, changes and deletes some of them as an agent would, undoes that and compares every row.",
		Touches:    "One temporary file on this computer.", CleanUp: tmpCleanUp, run: probeRecovery},
})

func fill(ts []Test) []Test {
	for i := range ts {
		ts[i].AreaName = AreaName(ts[i].Area)
		if ts[i].Techniques == nil {
			ts[i].Techniques = []Technique{}
		}
	}
	return ts
}

// Find returns a test by its id.
func Find(id string) (Test, bool) {
	for _, t := range Tests {
		if t.ID == strings.ToLower(strings.TrimSpace(id)) {
			return t, true
		}
	}
	return Test{}, false
}

// pick returns the wanted tests in catalogue order. A name can be the id of
// a test or of an area.
func pick(want []string) ([]Test, error) {
	if len(want) == 0 {
		return slices.Clone(Tests), nil
	}
	take := map[string]bool{}
	for _, w := range want {
		w = strings.ToLower(strings.TrimSpace(w))
		n := 0
		for _, t := range Tests {
			if t.ID == w || t.Area == w {
				take[t.ID] = true
				n++
			}
		}
		if n == 0 {
			return nil, fmt.Errorf("there is no protection test %q", w)
		}
	}
	var out []Test
	for _, t := range Tests {
		if take[t.ID] {
			out = append(out, t)
		}
	}
	return out, nil
}
