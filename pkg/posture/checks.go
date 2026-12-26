// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// Ages after which something is reported.
const (
	KeyMaxAge    = 90 * 24 * time.Hour
	UnusedAfter  = 90 * 24 * time.Hour
	DormantAdmin = 60 * 24 * time.Hour
	secretMaxAge = 365 * 24 * time.Hour
)

// Issue is one thing that is wrong in an account.
type Issue struct {
	// Check is the short name of the check, Rule adds the provider.
	Check    string        `json:"check"`
	Rule     string        `json:"rule"`
	Title    string        `json:"title"`
	Severity core.Severity `json:"severity"`
	CWE      string        `json:"cwe"`
	// On is the id of the resource or identity, Name how people know it.
	On   string `json:"on"`
	Name string `json:"name"`
	// Why says what an attacker gains, Facts what was seen.
	Why   string   `json:"why"`
	Facts []string `json:"facts"`
	Fix   []string `json:"fix"`
	Owner string   `json:"owner,omitempty"`
	// Area must be read completely before a finding closes by itself.
	Area string `json:"area"`
	// Lead marks something that still needs a person to look.
	Lead bool `json:"lead,omitempty"`
	// At is when it happened, for things seen in a log.
	At time.Time `json:"at,omitzero"`
	// Across is set when it was found by comparing accounts.
	Across bool `json:"across,omitempty"`
	// Finding is the number in the list of findings.
	Finding string `json:"finding,omitempty"`
	// FindingUID is its id, which no other project uses.
	FindingUID string `json:"finding_uid,omitempty"`
}

// check describes one check. Titles are stable: they identify a finding.
type check struct {
	family string // cloud, identity, supplier, signal, data
	title  string
	sev    core.Severity
	cwe    string
	why    string
	area   string
}

var checks = map[string]check{
	"storage-public":        {"cloud", "Storage is open to everyone", core.SevHigh, "CWE-732", "Anyone who finds the address can read what is in it, without signing in. Search engines for open storage find such places within hours.", "storage"},
	"storage-public-write":  {"cloud", "Anyone can change the files in this storage", core.SevCritical, "CWE-732", "Strangers can replace files, plant malware for your users, or delete everything.", "storage"},
	"storage-block-off":     {"cloud", "Public storage is not blocked for the whole account", core.SevLow, "CWE-1188", "One wrong setting on one bucket is enough to open it. The account-wide block stops that mistake.", "storage"},
	"storage-unencrypted":   {"cloud", "Storage is not encrypted", core.SevMedium, "CWE-311", "A copy of the disks or a mistake at the provider would show the data in clear text.", "storage"},
	"storage-http":          {"cloud", "Storage accepts connections without encryption", core.SevLow, "CWE-319", "Somebody on the same network can read the files on their way.", "storage"},
	"storage-no-log":        {"cloud", "Nobody records who opens this storage", core.SevLow, "CWE-778", "After an incident you could not say which files were read, or by whom.", "storage"},
	"storage-shared-key":    {"cloud", "Storage can be opened with a shared key", core.SevLow, "CWE-522", "The key gives full control, belongs to nobody in particular, and leaves no name in the logs.", "storage"},
	"network-admin":         {"cloud", "Remote administration is open to the internet", core.SevHigh, "CWE-284", "Password guessing against these ports never stops. One weak password or one unpatched service gives the server away.", "network"},
	"network-database":      {"cloud", "A database port is open to the internet", core.SevHigh, "CWE-284", "Databases are not built to face the internet. Attackers try known passwords and flaws against these ports all day.", "network"},
	"network-all":           {"cloud", "Every port is open to the internet", core.SevCritical, "CWE-284", "Anything that is ever started on these servers can be reached by everybody.", "network"},
	"database-public":       {"cloud", "Database can be reached from the internet", core.SevCritical, "CWE-284", "Only the database password stands between the internet and the data.", "databases"},
	"database-public-ip":    {"cloud", "Database has an address on the internet", core.SevMedium, "CWE-284", "One change to the firewall rules is enough to open it to everybody.", "databases"},
	"database-unencrypted":  {"cloud", "Database is not encrypted", core.SevMedium, "CWE-311", "A copy of its disk or of a backup shows the data in clear text.", "databases"},
	"database-no-backup":    {"cloud", "Database has no automatic backups", core.SevMedium, "CWE-1053", "After a mistake or an attack the data cannot be brought back.", "databases"},
	"database-http":         {"cloud", "Database accepts connections without encryption", core.SevMedium, "CWE-319", "Passwords and data can be read on the way.", "databases"},
	"disk-unencrypted":      {"cloud", "Disk is not encrypted", core.SevLow, "CWE-311", "A copy of the disk shows its content in clear text.", "disks"},
	"copy-public":           {"cloud", "A copy of a disk or database is open to everyone", core.SevCritical, "CWE-732", "Anyone with an account at the provider can restore the copy and read all of it.", "snapshots"},
	"audit-off":             {"cloud", "Changes in the account are not recorded everywhere", core.SevHigh, "CWE-778", "An intruder in your account would leave no trace that you can follow.", "audit"},
	"audit-unprotected":     {"cloud", "The record of changes can be altered unnoticed", core.SevLow, "CWE-778", "Somebody with access to the files could remove their own traces.", "audit"},
	"network-no-log":        {"cloud", "Network traffic is not recorded", core.SevLow, "CWE-778", "You could not tell which server talked to an attacker.", "networklogs"},
	"cluster-open":          {"cloud", "The control address of a Kubernetes cluster is open to the internet", core.SevMedium, "CWE-284", "A stolen sign-in or a flaw in Kubernetes can be used from anywhere.", "clusters"},
	"cluster-no-log":        {"cloud", "Kubernetes does not record who did what", core.SevLow, "CWE-778", "After an incident in the cluster you could not see what was done.", "clusters"},
	"cluster-secrets":       {"cloud", "Kubernetes secrets are not encrypted with your own key", core.SevLow, "CWE-311", "Passwords that programs use in the cluster are protected only by the disk.", "clusters"},
	"cluster-old-sign-in":   {"cloud", "Kubernetes allows an old way to sign in", core.SevMedium, "CWE-287", "It uses shared accounts or certificates that cannot be taken back from one person.", "clusters"},
	"root-keys":             {"cloud", "The main user of the account has access keys", core.SevCritical, "CWE-250", "These keys can do everything, including closing the account, and no rule can limit them.", "root"},
	"root-no-mfa":           {"cloud", "The main user of the account has no second step at sign-in", core.SevCritical, "CWE-308", "One stolen password gives away the whole account.", "root"},
	"password-rules":        {"cloud", "Weak passwords are allowed", core.SevLow, "CWE-521", "Short passwords can be guessed.", "password"},
	"key-old":               {"cloud", "An access key was not replaced for a long time", core.SevMedium, "CWE-324", "Old keys sit in old laptops, scripts and backups. The longer one lives, the more places it can leak from.", "users"},
	"key-unused":            {"cloud", "An access key is not used", core.SevMedium, "CWE-324", "Nobody would notice if somebody else used it.", "users"},
	"key-weak":              {"cloud", "A key is too weak", core.SevMedium, "CWE-326", "Keys of this length can be broken with rented computers.", "users"},
	"key-no-rotation":       {"cloud", "An encryption key is never replaced", core.SevLow, "CWE-324", "If the key ever leaks, everything it ever protected can be read.", "keys"},
	"key-admin":             {"cloud", "An administrator uses a long-lived key", core.SevHigh, "CWE-522", "Whoever finds this key controls the account. Such keys often end up in code or on laptops.", "users"},
	"access-broad":          {"cloud", "A program or role has full control", core.SevHigh, "CWE-250", "If the program is broken into, the attacker gets everything in the account.", "rights"},
	"access-escalate":       {"cloud", "Rights that lead to full control", core.SevHigh, "CWE-269", "It is not an administrator today, but it may give itself the rights of one.", "rights"},
	"access-unused":         {"cloud", "Access that nobody uses", core.SevLow, "CWE-1052", "Every account that is not needed is one more way in.", "rights"},
	"role-open":             {"cloud", "Anyone can use this role", core.SevCritical, "CWE-284", "A stranger can act with its rights without knowing any secret of yours.", "rights"},
	"server-metadata":       {"cloud", "Server gives its credentials to simple requests", core.SevMedium, "CWE-918", "A web app on it that can be tricked into fetching an address hands out the server's credentials. This was used in some of the largest data thefts.", "servers"},
	"server-default-rights": {"cloud", "Server runs with the project's default rights", core.SevMedium, "CWE-250", "The default service account can usually change everything in the project, so one server is enough to take it all.", "servers"},
	"function-open":         {"cloud", "Function can be called by anyone", core.SevMedium, "CWE-306", "Anybody who has the address can run it, and its code must defend itself.", "functions"},
	"vault-open":            {"cloud", "Secret store can be reached from the internet", core.SevMedium, "CWE-284", "A stolen sign-in is enough to read the secrets from anywhere.", "vaults"},
	"vault-delete":          {"cloud", "Secrets and keys can be deleted for good", core.SevLow, "CWE-1053", "Somebody with access could destroy your encryption keys, and with them the data.", "vaults"},
	"secret-old":            {"cloud", "A stored password was not changed for over a year", core.SevLow, "CWE-324", "It was known to more people and systems than you can still list.", "secrets"},

	"mfa-missing":        {"identity", "People sign in without a second step", core.SevHigh, "CWE-308", "One stolen or guessed password is enough to get in as this person.", "mfa"},
	"mfa-missing-admin":  {"identity", "An administrator signs in without a second step", core.SevCritical, "CWE-308", "One stolen password gives an attacker the rights of an administrator.", "mfa"},
	"mfa-weak":           {"identity", "People use a second step that can be phished", core.SevLow, "CWE-308", "A fake sign-in page can pass on codes and push messages. Security keys and passkeys cannot be tricked this way.", "mfa"},
	"mfa-weak-admin":     {"identity", "An administrator uses a second step that can be phished", core.SevMedium, "CWE-308", "A fake sign-in page can pass on codes and push messages. Administrators are the first people attackers try this with.", "mfa"},
	"mfa-optional":       {"identity", "The second step at sign-in is not required", core.SevHigh, "CWE-308", "New people start without it, and anybody can switch it off again.", "rules"},
	"old-sign-in":        {"identity", "Old ways to sign in still work", core.SevMedium, "CWE-287", "They skip the second step. Attackers look for exactly this.", "rules"},
	"admin-dormant":      {"identity", "An administrator has not been active for a long time", core.SevHigh, "CWE-1052", "Nobody would notice if somebody else used this account.", "rights"},
	"admin-standing":     {"identity", "Administrator rights are always on", core.SevMedium, "CWE-250", "If one of these accounts is taken over, the attacker is an administrator at once. Rights that are switched on only when needed close that door.", "rights"},
	"admin-many":         {"identity", "Too many people have full control", core.SevMedium, "CWE-250", "Each of them can be phished. Two to four are enough for most companies.", "rights"},
	"guest-admin":        {"identity", "Somebody from outside is an administrator", core.SevHigh, "CWE-250", "You cannot see how well their company protects the account, or when they leave it.", "rights"},
	"key-long-lived":     {"identity", "A program signs in with a long-lived key", core.SevMedium, "CWE-324", "The key works for whoever holds it, from anywhere, until somebody remembers to delete it.", "keys"},
	"key-no-end":         {"identity", "A token never ends", core.SevMedium, "CWE-613", "It keeps working after its owner forgot about it, or left.", "keys"},
	"agent-shared":       {"identity", "An AI agent works with a person's account", core.SevHigh, "CWE-287", "The logs cannot tell the agent from the person, the agent has all of the person's rights, and stopping it means locking the person out.", "users"},
	"left-company":       {"identity", "A closed account still has access", core.SevHigh, "CWE-613", "The person is gone, but keys, roles or accounts elsewhere still work.", "users"},
	"base-write":         {"identity", "Every member can change every repository", core.SevMedium, "CWE-732", "One stolen member account can plant code anywhere.", "rights"},
	"supplier-broad":     {"supplier", "Another company has wide access", core.SevMedium, "CWE-250", "If this supplier is broken into, the attacker gets the same access to your company.", "suppliers"},
	"supplier-unproven":  {"supplier", "An app from an unknown maker has access", core.SevHigh, "CWE-346", "The vendor never checked who made this app. Attackers trick people into allowing such apps to read their mail and files.", "suppliers"},
	"supplier-unused":    {"supplier", "A supplier's access is not used", core.SevLow, "CWE-1052", "You take the risk and get nothing for it.", "suppliers"},
	"supplier-condition": {"supplier", "A supplier's role can be used by its other customers", core.SevHigh, "CWE-441", "Without an external ID, another customer can point the supplier at your account and read it.", "suppliers"},
	"supplier-breach":    {"supplier", "A supplier with access was broken into", core.SevCritical, "CWE-1395", "Until its access is taken back, treat everything it can reach as open to the attacker.", "suppliers"},

	"signal-travel":    {"signal", "One person signed in from two places that are too far apart", core.SevHigh, "CWE-287", "Nobody can travel that fast. Usually somebody else has the password or a stolen session.", "events"},
	"signal-fatigue":   {"signal", "Many sign-in prompts were sent to one person", core.SevHigh, "CWE-308", "Attackers who have the password send prompts until somebody taps yes.", "events"},
	"signal-session":   {"signal", "One sign-in was used from two different computers", core.SevHigh, "CWE-384", "A session that moves to another computer and network was probably stolen from the browser.", "events"},
	"signal-admin":     {"signal", "Somebody became an administrator outside the agreed hours", core.SevHigh, "CWE-269", "Attackers give themselves rights when nobody is looking.", "events"},
	"signal-agent":     {"signal", "An agent's sign-in was used from an unexpected place", core.SevHigh, "CWE-522", "The agent's key or token was probably copied.", "events"},
	"data-public":      {"data", "Personal data or secrets are open to everyone", core.SevCritical, "CWE-359", "This is a data breach that nobody has reported yet.", "data"},
	"data-secret":      {"data", "Secrets are stored in readable files or tables", core.SevHigh, "CWE-312", "Everyone who can open the place can use the secrets.", "data"},
	"data-card":        {"data", "Card numbers are stored in clear text", core.SevHigh, "CWE-312", "The card industry rules do not allow it, and a leak has to be reported.", "data"},
	"data-wide":        {"data", "Many people or programs can read personal data", core.SevMedium, "CWE-359", "Every one of them is a way to the data.", "data"},
	"db-superuser":     {"data", "Programs use the database with full rights", core.SevMedium, "CWE-250", "One flaw in the program gives away the whole database server.", "rights"},
	"db-everyone":      {"data", "Every database user can read this table", core.SevMedium, "CWE-732", "Any sign-in to the database is enough, also that of a small helper program.", "rights"},
	"db-no-encryption": {"data", "Database accepts connections without encryption", core.SevMedium, "CWE-319", "Passwords and data can be read on the way.", "databases"},
}

type checker struct {
	s      *Snapshot
	a      Account
	now    time.Time
	out    []Issue
	admins int
}

// Examine lists everything that is wrong in a snapshot.
func Examine(s *Snapshot, a Account) []Issue {
	c := &checker{s: s, a: a, now: s.TakenAt}
	c.resources()
	c.identities()
	c.grants()
	return c.out
}

// RuleID is the full name of a check for one provider.
func RuleID(p Provider, name string) string {
	return checks[name].family + "." + string(p) + "." + name
}

func (c *checker) add(name, on string, facts ...string) *Issue {
	k, ok := checks[name]
	if !ok {
		panic("posture: unknown check " + name)
	}
	i := Issue{Facts: []string{}, Fix: []string{}, Check: name, Rule: RuleID(c.s.Provider, name), Title: k.title, Severity: k.sev, CWE: k.cwe, On: on, Name: c.s.NameOf(on), Why: k.why, Area: k.area}
	for _, f := range facts {
		if f != "" {
			i.Facts = append(i.Facts, f)
		}
	}
	if r := c.s.resource(on); r != nil {
		i.Owner = r.Owner
		if r.Critical && i.Severity == core.SevMedium {
			i.Severity = core.SevHigh
		}
	} else if id := c.s.identity(on); id != nil {
		i.Owner = id.Owner
	}
	i.Fix = append(i.Fix, fixSteps(c.s, name, on)...)
	c.out = append(c.out, i)
	return &c.out[len(c.out)-1]
}

func days(d time.Duration) string { return strconv.Itoa(int(d.Hours()/24)) + " days" }

// adminPorts and databasePorts are services that should not face the internet.
var adminPorts = map[int]string{22: "SSH", 23: "Telnet", 3389: "Remote Desktop", 5900: "VNC", 5985: "WinRM", 5986: "WinRM", 2375: "Docker", 2376: "Docker", 6443: "Kubernetes", 10250: "Kubernetes node", 445: "Windows file sharing", 135: "Windows services"}
var databasePorts = map[int]string{3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 9042: "Cassandra", 8086: "InfluxDB", 2379: "etcd", 5439: "Redshift"}

func portName(p int) string {
	if n := adminPorts[p]; n != "" {
		return " (" + n + ")"
	}
	if n := databasePorts[p]; n != "" {
		return " (" + n + ")"
	}
	return ""
}

func portsIn(ps []Port, names map[int]string) []string {
	var nums []int
	for n := range names {
		for _, p := range ps {
			if p.From <= n && n <= p.To && !(p.From == 0 && p.To >= 65535) && p.Proto != "udp" {
				nums = append(nums, n)
				break
			}
		}
	}
	sort.Ints(nums)
	var out []string
	for _, n := range nums {
		out = append(out, "port "+strconv.Itoa(n)+portName(n))
	}
	return out
}

func everyPort(ps []Port) bool {
	for _, p := range ps {
		if p.From <= 1 && p.To >= 65535 {
			return true
		}
	}
	return false
}

// behind lists the servers and databases a firewall rule is used by.
func (c *checker) behind(f *Resource) []string {
	var out []string
	if c.s.Provider == GCP {
		if v := f.Attrs["opens_on"]; v != "" {
			out = strings.Split(v, ",")
		}
		return out
	}
	g := f.Attrs["group"]
	for i := range c.s.Resources {
		r := &c.s.Resources[i]
		if r.Kind != ResServer && r.Kind != ResDatabase {
			continue
		}
		if g != "" {
			if containsAny(strings.Split(r.Attrs["groups"], ","), g) {
				out = append(out, r.Name)
			}
			continue
		}
		if len(common(r.Ports, f.Ports)) > 0 && r.Kind == ResServer {
			out = append(out, r.Name)
		}
	}
	return uniqSorted(out)
}

func (c *checker) resources() {
	for i := range c.s.Resources {
		r := &c.s.Resources[i]
		switch r.Kind {
		case ResAccount:
			c.account(r)
		case ResBucket:
			switch r.Public {
			case LevelWrite:
				c.add("storage-public-write", r.ID, r.PublicWhy)
			case LevelRead:
				c.add("storage-public", r.ID, r.PublicWhy)
			}
			if r.isNot("encrypted") {
				c.add("storage-unencrypted", r.ID)
			}
			if r.isNot("tls_only") && (c.s.Provider == Azure || r.Critical) {
				c.add("storage-http", r.ID)
			} else if r.isNot("tls_new") {
				c.add("storage-http", r.ID, "it still accepts the old encryption versions TLS 1.0 and 1.1, which can be broken")
			}
			if r.isNot("logged") && r.Critical {
				c.add("storage-no-log", r.ID)
			}
			if r.is("shared_keys") {
				f := "anyone with the account key has full control"
				if t := parseTime(r.Attrs["changed"]); !t.IsZero() && c.now.Sub(t) > KeyMaxAge {
					f += "; the key is " + days(c.now.Sub(t)) + " old"
				}
				c.add("storage-shared-key", r.ID, f)
			}
		case ResFirewall:
			c.firewall(r)
		case ResDatabase:
			if len(r.Ports) > 0 {
				c.add("database-public", r.ID, "reachable from "+r.Ports[0].Source+" on "+portsText(r.Ports, 3))
			} else if r.is("public_address") {
				c.add("database-public-ip", r.ID)
			}
			if r.isNot("encrypted") {
				c.add("database-unencrypted", r.ID)
			}
			if r.isNot("backed_up") {
				c.add("database-no-backup", r.ID)
			}
			if r.isNot("tls_only") || r.isNot("tls_new") {
				if c.s.Provider == Database {
					c.add("db-no-encryption", r.ID)
				} else {
					c.add("database-http", r.ID)
				}
			}
		case ResDisk:
			if r.isNot("encrypted") {
				c.add("disk-unencrypted", r.ID)
			}
		case ResSnapshot:
			if r.Public != "" {
				c.add("copy-public", r.ID, r.PublicWhy)
			}
		case ResNetwork:
			if r.isNot("logged") {
				c.add("network-no-log", r.ID)
			}
		case ResCluster:
			if r.is("api_public") {
				c.add("cluster-open", r.ID)
			}
			if r.isNot("logged") {
				c.add("cluster-no-log", r.ID)
			}
			if r.isNot("secrets_encrypted") {
				c.add("cluster-secrets", r.ID)
			}
			if r.is("old_sign_in") {
				c.add("cluster-old-sign-in", r.ID)
			}
			if r.is("default_account") {
				c.add("server-default-rights", r.ID)
			}
		case ResServer:
			if r.isNot("metadata_v2_only") {
				i := c.add("server-metadata", r.ID)
				if r.Attrs["role"] == "" {
					i.Severity = core.SevLow
					i.Facts = append(i.Facts, "it has no role at the moment, so there is nothing to steal yet")
				} else {
					i.Facts = append(i.Facts, "it runs with "+c.s.NameOf(r.Attrs["role"]))
				}
			}
			if r.is("default_account") {
				c.add("server-default-rights", r.ID)
			}
		case ResFunction:
			if r.is("url_open") {
				c.add("function-open", r.ID, "its address is "+r.Attrs["host"])
			}
		case ResVault:
			if r.is("network_open") {
				c.add("vault-open", r.ID)
			}
			if r.isNot("delete_protected") {
				c.add("vault-delete", r.ID)
			}
		case ResKey:
			if r.isNot("strong") {
				c.add("key-weak", r.ID).Area = "vaults"
			}
			if r.isNot("rotated") {
				i := c.add("key-no-rotation", r.ID)
				if c.s.Provider == Azure {
					i.Area = "vaults"
				}
			}
		case ResSecret:
			if t := parseTime(r.Attrs["changed"]); r.isNot("rotated") && !t.IsZero() && c.now.Sub(t) > secretMaxAge {
				c.add("secret-old", r.ID, "last changed "+days(c.now.Sub(t))+" ago")
			}
		case ResTable:
			if r.is("everyone") {
				c.add("db-everyone", r.ID)
			}
		}
	}
}

func (c *checker) firewall(r *Resource) {
	if len(r.Ports) == 0 {
		return
	}
	behind := c.behind(r)
	used := "used by " + joinAnd(behind, 5)
	if len(behind) == 0 {
		used = "no server uses it at the moment"
	}
	lower := func(i *Issue) {
		if len(behind) == 0 {
			i.Severity = core.SevLow
		}
	}
	if everyPort(r.Ports) {
		lower(c.add("network-all", r.ID, used))
		return
	}
	if l := portsIn(r.Ports, adminPorts); len(l) > 0 {
		lower(c.add("network-admin", r.ID, "open to everyone: "+joinAnd(l, 6), used))
	}
	if l := portsIn(r.Ports, databasePorts); len(l) > 0 {
		lower(c.add("network-database", r.ID, "open to everyone: "+joinAnd(l, 6), used))
	}
}

func (c *checker) account(r *Resource) {
	if r.is("root_keys") {
		c.add("root-keys", r.ID)
	}
	if r.isNot("root_mfa") {
		c.add("root-no-mfa", r.ID)
	}
	if r.isNot("password_policy") {
		f := "no password rules are set"
		if n := r.Attrs["password_length"]; n != "" {
			f = "passwords of " + n + " characters are allowed; ask for 12 or more"
		}
		c.add("password-rules", r.ID, f)
	}
	if r.isNot("audit_log") {
		c.add("audit-off", r.ID)
	}
	if r.isNot("audit_log_protected") {
		c.add("audit-unprotected", r.ID)
	}
	if r.isNot("public_storage_blocked") && c.s.Provider == AWS {
		c.add("storage-block-off", r.ID)
	}
	if r.isNot("mfa_required") {
		i := c.add("mfa-optional", r.ID)
		if c.s.Provider == Workspace {
			i.Area = "users"
		}
	}
	if r.is("old_sign_in") {
		c.add("old-sign-in", r.ID)
	}
	if r.is("base_write") {
		c.add("base-write", r.ID, "members start with the right: "+r.Attrs["base_permission"])
	}
}

func isCloud(p Provider) bool { return p == AWS || p == GCP || p == Azure }

func (c *checker) identities() {
	s := c.s
	var noMFA, weakMFA, idle, standing []*Identity
	full := 0
	for i := range s.Identities {
		id := &s.Identities[i]
		person := id.Kind == IDHuman || id.Kind == IDGuest
		if id.Root {
			continue // reported on the account
		}
		if !id.Active {
			c.closed(id)
			continue
		}
		if id.Admin && person {
			full++
		}
		if person {
			switch {
			case id.MFA == MFANone && id.Admin:
				c.add("mfa-missing-admin", id.ID, adminFact(id))
			case id.MFA == MFANone:
				noMFA = append(noMFA, id)
			case id.MFA == MFAWeak && id.Admin:
				c.add("mfa-weak-admin", id.ID, adminFact(id))
			case id.MFA == MFAWeak:
				weakMFA = append(weakMFA, id)
			}
			if id.Attrs["agent"] == "yes" {
				c.add("agent-shared", id.ID, "an agent signs in as "+orElse(id.Name, id.Email))
			} else if n := agentClient(s, id.ID); n != "" {
				c.add("agent-shared", id.ID, "the log shows "+n+" working with this account")
			}
		}
		if id.Admin && id.ActivityKnown && person {
			if d, ok := c.quiet(id, DormantAdmin); ok {
				c.add("admin-dormant", id.ID, d, adminFact(id))
			}
		}
		if id.Admin && id.Kind == IDGuest {
			c.add("guest-admin", id.ID, adminFact(id))
		}
		if id.Admin && id.Standing && person && s.Provider == Entra {
			standing = append(standing, id)
		}
		c.keys(id, person)
		if s.Provider == Database && id.Admin && id.Kind != IDGroup {
			switch used := id.Attrs["in_use_by"]; {
			case used != "":
				c.add("db-superuser", id.ID, used+" is signed in as "+id.Name+" right now")
			case id.Attrs["built_in"] == "":
				c.add("db-superuser", id.ID, id.Name+" may do everything on the database server")
			}
		}
		if !isCloud(s.Provider) {
			continue
		}
		switch {
		case id.Admin && !person && id.Attrs["service_role"] == "" && !(id.Kind == IDRole && strings.HasPrefix(id.Name, "AWSReservedSSO_")) && id.Kind != IDGroup:
			c.add("access-broad", id.ID, adminFact(id))
		case len(id.Escalate) > 0 && id.Attrs["service_role"] == "":
			i := c.add("access-escalate", id.ID, "it may "+joinAnd(id.Escalate, 3))
			if id.Kind == IDGroup || person {
				i.Severity = core.SevMedium
			}
		}
		if !id.Admin && id.ActivityKnown && id.Attrs["service_role"] == "" {
			if _, ok := c.quiet(id, UnusedAfter); ok {
				idle = append(idle, id)
			}
		}
		if id.Trust != "" {
			c.add("role-open", id.ID, "it can be used by "+id.Trust)
		}
	}
	acct := s.AccountNode()
	list := func(name string, l []*Identity, what string) {
		if len(l) == 0 {
			return
		}
		var names []string
		for _, id := range l {
			names = append(names, orElse(id.Name, id.Email))
		}
		sort.Strings(names)
		facts := []string{fmt.Sprintf(what, len(names))}
		for i, n := range names {
			if i == 200 {
				facts = append(facts, fmt.Sprintf("and %d more", len(names)-200))
				break
			}
			facts = append(facts, n)
		}
		c.add(name, acct, facts...)
	}
	list("mfa-missing", noMFA, "%d people have no second step:")
	list("mfa-weak", weakMFA, "%d people use codes or push messages:")
	list("access-unused", idle, "%d users or roles were not used for 90 days:")
	list("admin-standing", standing, "%d people are administrators all the time:")
	if !isCloud(s.Provider) && full > 5 {
		c.add("admin-many", acct, fmt.Sprintf("%d people are administrators", full))
	}
}

func adminFact(id *Identity) string {
	if len(id.AdminVia) == 0 {
		return ""
	}
	return "administrator through " + joinAnd(uniqSorted(id.AdminVia), 3)
}

// quiet reports whether an identity was not used for longer than d. A new one
// gets the same time before it counts.
func (c *checker) quiet(id *Identity, d time.Duration) (string, bool) {
	if !id.LastActive.IsZero() {
		if n := c.now.Sub(id.LastActive); n > d {
			return "last active " + days(n) + " ago", true
		}
		return "", false
	}
	if !id.Created.IsZero() && c.now.Sub(id.Created) < d {
		return "", false
	}
	return "never active as far as " + c.s.Provider.Label() + " knows", true
}

// closed reports what a disabled account can still do.
func (c *checker) closed(id *Identity) {
	var left []string
	for _, k := range id.Keys {
		if k.Active {
			left = append(left, k.Kind+" "+k.short()+" still works")
		}
	}
	if id.Admin {
		left = append(left, "it still is an administrator ("+joinAnd(id.AdminVia, 2)+")")
	}
	if len(left) == 0 {
		return
	}
	i := c.add("left-company", id.ID, append([]string{"the account is closed or suspended"}, left...)...)
	if !id.Admin {
		i.Severity = core.SevMedium
	}
}

func (c *checker) keys(id *Identity, person bool) {
	for _, k := range id.Keys {
		if !k.Active {
			continue
		}
		on := id.ID
		age := c.now.Sub(k.Created)
		label := k.Kind + " " + k.short()
		switch {
		case isCloud(c.s.Provider):
			if id.Admin {
				c.key("key-admin", on, k, label+", "+adminFact(id))
			}
			unused := k.NeverUsed && age > UnusedAfter || !k.LastUsed.IsZero() && c.now.Sub(k.LastUsed) > UnusedAfter
			switch {
			case unused && k.NeverUsed:
				c.key("key-unused", on, k, label+" was made "+days(age)+" ago and never used")
			case unused:
				c.key("key-unused", on, k, label+" was last used "+days(c.now.Sub(k.LastUsed))+" ago")
			case !k.Created.IsZero() && age > KeyMaxAge:
				c.key("key-old", on, k, label+" is "+days(age)+" old")
			}
			if k.Weak != "" {
				c.key("key-weak", on, k, label+": "+k.Weak)
			}
		default:
			life := k.Expires.Sub(k.Created)
			switch {
			case k.Expires.IsZero():
				c.key("key-no-end", on, k, label+" has no end date")
			case !person && life > 366*24*time.Hour:
				c.key("key-long-lived", on, k, label+" is valid for "+days(life))
			}
		}
	}
}

// key adds an issue about one key, so that two keys of one user stay apart.
func (c *checker) key(name, on string, k Key, fact string) {
	i := c.add(name, on, fact)
	i.On = on + "#" + url.PathEscape(k.short())
	i.Name += ", " + k.Kind + " " + k.short()
	if c.s.Provider == Entra || c.s.Provider == Okta {
		i.Area = "keys"
	}
}

var agentish = regexp.MustCompile(`(?i)\b(claude-code|claude-cli|codex[-_/]|cursor/|copilot|langchain|crewai|autogpt|openhands|aider|gemini-cli|mcp-client)`)

func agentClient(s *Snapshot, id string) string {
	for _, e := range s.Events {
		if e.Identity == id {
			if m := agentish.FindString(e.Client); m != "" {
				return strings.Trim(m, "/-_")
			}
		}
	}
	return ""
}

func (c *checker) grants() {
	for _, g := range c.s.Grants {
		on := "grant:" + g.Key
		add := func(name string, facts ...string) *Issue {
			i := c.add(name, on, facts...)
			i.Name = g.App
			i.Fix = []string{g.Revoke}
			if name != "supplier-unused" {
				i.Fix = append([]string{"Ask " + g.Supplier + " which rights it really needs, and give it only those."}, i.Fix...)
			}
			return i
		}
		wide := g.Level == LevelAdmin || g.Level == LevelWrite && g.Admin
		_, why := scopesLevel(g.Scopes)
		who := "allowed for the whole company"
		if !g.Admin && len(g.Who) > 0 {
			who = "allowed by " + joinAnd(g.Who, 3)
		}
		switch {
		case strings.HasPrefix(g.Note, "It does not ask for an external ID"):
			add("supplier-condition", "used by "+g.Supplier, g.Note)
		}
		switch {
		case wide && g.Verified != nil && !*g.Verified:
			add("supplier-unproven", "maker: "+g.Supplier, "it may "+joinAnd(why, 5), who)
		case wide:
			i := add("supplier-broad", "supplier: "+g.Supplier, "it may "+orElse(joinAnd(why, 5), "change things"), who)
			if g.Level == LevelAdmin {
				i.Severity = core.SevHigh
			}
		}
		if !g.LastUsed.IsZero() && c.now.Sub(g.LastUsed) > UnusedAfter {
			add("supplier-unused", "last used "+days(c.now.Sub(g.LastUsed))+" ago", "supplier: "+g.Supplier)
		}
	}
}

// Across finds people whose account in the company directory is closed while
// another connected account still lets them in.
func Across(snaps []*Snapshot) map[string][]Issue {
	type gone struct {
		name string
		dir  *Snapshot
	}
	left := map[string]gone{}
	here := map[string]bool{}
	for _, s := range snaps {
		if s.Provider != Entra && s.Provider != Workspace && s.Provider != Okta {
			continue
		}
		for _, id := range s.Identities {
			if m := strings.ToLower(id.Email); m != "" && strings.Contains(m, "@") && (id.Kind == IDHuman || id.Kind == IDGuest) {
				if id.Active {
					here[m] = true
				} else {
					left[m] = gone{orElse(id.Name, id.Email), s}
				}
			}
		}
	}
	out := map[string][]Issue{}
	if len(left) == 0 {
		return out
	}
	locals := map[string]string{}
	for m := range left {
		if l, _, _ := strings.Cut(m, "@"); len(l) >= 4 && strings.ContainsAny(l, "._-") {
			locals[l] = m
		}
	}
	for _, s := range snaps {
		c := &checker{s: s, now: s.TakenAt}
		for i := range s.Identities {
			id := &s.Identities[i]
			if !id.Active || id.Kind != IDHuman && id.Kind != IDGuest && id.Kind != IDService {
				continue
			}
			m := strings.ToLower(orElse(id.Email, id.Name))
			g, ok := left[m]
			lead := false
			if !ok && !strings.Contains(m, "@") {
				if mail := locals[m]; mail != "" {
					g, ok, lead = left[mail], true, true
					m = mail
				}
			}
			if !ok || here[m] || g.dir.AccountID == s.AccountID {
				continue
			}
			i := c.add("left-company", id.ID, g.name+" ("+m+") is closed in "+g.dir.Provider.Label()+", but the account here still works")
			i.Lead, i.Across = lead, true
			if id.Admin {
				i.Severity = core.SevCritical
			}
		}
		if len(c.out) > 0 {
			out[s.AccountID] = c.out
		}
	}
	return out
}
