// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/findings"
)

// AttackAll is the attack type of a temporary rule that refuses every
// request to its route.
const AttackAll Category = "all_requests"

// Sources of temporary rules.
const (
	SourceManual  = "manual"
	SourceFinding = "finding"
)

// TempRule is a temporary block rule ("virtual patch" in the PRD): a request
// rule that stands in for a code fix until the fix ships (MON-004).
type TempRule struct {
	ID            string     `json:"id"`
	Source        string     `json:"source"`
	FindingUID    string     `json:"finding_uid,omitempty"`
	FindingRef    string     `json:"finding,omitempty"`
	ProjectID     string     `json:"project_id,omitempty"`
	Title         string     `json:"title"`
	Attack        Category   `json:"attack"`
	Method        string     `json:"method,omitempty"`
	Path          string     `json:"path"`
	PathMatch     string     `json:"path_match"` // prefix or exact
	Param         string     `json:"param,omitempty"`
	AllowPattern  string     `json:"allow_pattern,omitempty"`
	Mode          Mode       `json:"mode"`
	CreatedAt     time.Time  `json:"created_at"`
	CreatedBy     string     `json:"created_by,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	RemovedAt     *time.Time `json:"removed_at,omitempty"`
	RemovedReason string     `json:"removed_reason,omitempty"`
}

// Active reports whether the rule applies at t.
func (r TempRule) Active(t time.Time) bool {
	return r.RemovedAt == nil && (r.ExpiresAt == nil || t.Before(*r.ExpiresAt))
}

// AttackLabel is the customer-facing attack name.
func (r TempRule) AttackLabel() string {
	if r.Attack == AttackAll {
		return "Every request"
	}
	return r.Attack.Label()
}

// Validate checks a rule before it is saved.
func (r *TempRule) Validate() error {
	var errs []string
	if !strings.HasPrefix(r.Path, "/") {
		errs = append(errs, "the route must start with /")
	}
	if r.PathMatch == "" {
		r.PathMatch = "prefix"
	}
	if r.PathMatch != "prefix" && r.PathMatch != "exact" {
		errs = append(errs, "path match must be prefix or exact")
	}
	switch r.Attack {
	case CatSQLi, CatXSS, CatTraversal, CatCmdi, CatSSRF, AttackAll:
	default:
		errs = append(errs, fmt.Sprintf("a temporary rule can stop SQL injection, cross-site scripting, path traversal, command injection, server-side request forgery or every request, not %q", r.Attack))
	}
	if r.Mode != ModeMonitor && r.Mode != ModeBlock {
		errs = append(errs, "mode must be monitor or block")
	}
	if r.AllowPattern != "" {
		if r.Param == "" {
			errs = append(errs, "an allowed pattern needs a parameter name")
		}
		if _, err := regexp.Compile("^(?:" + r.AllowPattern + ")$"); err != nil {
			errs = append(errs, "the allowed pattern is not a valid regular expression")
		}
	}
	if r.Method != "" {
		r.Method = strings.ToUpper(r.Method)
	}
	if strings.TrimSpace(r.Title) == "" {
		r.Title = fmt.Sprintf("Temporary block: %s on %s", r.AttackLabel(), r.Path)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ---------------------------------------------------------------------------
// Matching

type compiledRule struct {
	TempRule
	allow *regexp.Regexp
}

func compileRules(rs []TempRule) []*compiledRule {
	out := make([]*compiledRule, 0, len(rs))
	for _, r := range rs {
		c := &compiledRule{TempRule: r}
		if r.AllowPattern != "" {
			if re, err := regexp.Compile("^(?:" + r.AllowPattern + ")$"); err == nil {
				c.allow = re
			}
		}
		out = append(out, c)
	}
	return out
}

func (c *compiledRule) covers(method, path string) bool {
	if c.Method != "" && !strings.EqualFold(c.Method, method) {
		return false
	}
	if c.PathMatch == "exact" {
		return path == c.Path || path == strings.TrimSuffix(c.Path, "/")
	}
	return routeCovers(c.Path, path)
}

var paramWheres = map[string]bool{"query": true, "form": true, "json": true, "multipart": true, "cookie": true}

var (
	reStrictSQL = regexp.MustCompile(`['"\x60;#]|--|/\*|\|\||&&|\b(?:union|select|insert|update|delete|drop|sleep|benchmark|waitfor|exec|execute|declare|cast|convert|char|chr|concat|having|substring|ascii|extractvalue|updatexml)\b|\border\s+by\b|\bgroup\s+by\b|\b(?:or|and|xor)\b\s*\S+\s*(?:=|<|>|\blike\b)`)
	reStrictXSS = regexp.MustCompile(`[<>"\x60]|javascript:|vbscript:|data:|\bon[a-z]+\s*=|&#|\\u00|\\x[0-9a-f]{2}`)
	reStrictCmd = regexp.MustCompile("[;&|`$<>(){}\\n\\r\\\\]")
	reStrictDir = regexp.MustCompile(`\.\.|^[/\\~]|^[a-z]:|[\\:]`)
)

func strictMatch(attack Category, in Input, n norm) (string, bool) {
	switch attack {
	case CatSQLi:
		if m := reStrictSQL.FindString(n.sql); m != "" {
			return m, true
		}
	case CatXSS:
		if m := reStrictXSS.FindString(n.compact); m != "" {
			return m, true
		}
	case CatCmdi:
		if m := reStrictCmd.FindString(n.decoded); m != "" {
			return m, true
		}
	case CatTraversal:
		if n.hadNUL {
			return "%00", true
		}
		if m := reStrictDir.FindString(strings.ToLower(n.decoded)); m != "" {
			return m, true
		}
	case CatSSRF:
		if frag, ok := matchSSRF(in, n); ok {
			return frag, true
		}
		v := strings.ToLower(strings.TrimSpace(n.decoded))
		if strings.Contains(v, "://") || strings.HasPrefix(v, "//") {
			u, err := url.Parse(strings.ReplaceAll(v, `\`, "/"))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "") || u.User != nil {
				return truncate(v, 80), true
			}
			h := u.Hostname()
			if h == "" || !strings.Contains(h, ".") || hostClass(h) != "" {
				return truncate(v, 80), true
			}
		}
	}
	return "", false
}

// check returns a hit when the request matches the rule.
func (c *compiledRule) check(inputs []Input) (Hit, bool) {
	hit := Hit{RuleID: "temporary:" + c.ID, Category: CatTempRule, Severity: core.SevHigh,
		Title: c.Title, TempRuleID: c.ID}
	if c.Attack == AttackAll {
		hit.Where = "path"
		return hit, true
	}
	if c.Param == "" {
		// No parameter known: use the normal rules of the attack type,
		// whatever the policy says about them.
		for _, h := range Scan(inputs, nil) {
			if h.Category == c.Attack {
				hit.Where, hit.Name, hit.Sample = h.Where, h.Name, h.Sample
				return hit, true
			}
		}
		return Hit{}, false
	}
	for _, in := range inputs {
		if !paramWheres[in.Where] || !(in.Name == c.Param || strings.EqualFold(in.Name, c.Param)) {
			continue
		}
		hit.Where, hit.Name = in.Where, in.Name
		if c.allow != nil && !c.allow.MatchString(in.Value) {
			hit.Sample = sample(in.Value)
			return hit, true
		}
		if frag, ok := strictMatch(c.Attack, in, normalize(in.Value)); ok {
			hit.Sample = sample(frag)
			return hit, true
		}
	}
	return Hit{}, false
}

// ---------------------------------------------------------------------------
// Storage

// RuleStore keeps temporary block rules in the local database.
type RuleStore struct {
	DB  *sql.DB
	Now func() time.Time
}

func (s *RuleStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

const ruleCols = `id, source, finding_uid, finding_ref, project_id, title, category, method, path, path_match,
	param, allow_pattern, mode, created_at, created_by, expires_at, removed_at, removed_reason`

func scanRule(r interface{ Scan(...any) error }) (TempRule, error) {
	var t TempRule
	var cat, mode, created, expires, removed string
	if err := r.Scan(&t.ID, &t.Source, &t.FindingUID, &t.FindingRef, &t.ProjectID, &t.Title, &cat, &t.Method,
		&t.Path, &t.PathMatch, &t.Param, &t.AllowPattern, &mode, &created, &t.CreatedBy, &expires, &removed,
		&t.RemovedReason); err != nil {
		return t, err
	}
	t.Attack, t.Mode = Category(cat), Mode(mode)
	t.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if expires != "" {
		if x, err := time.Parse(time.RFC3339Nano, expires); err == nil {
			t.ExpiresAt = &x
		}
	}
	if removed != "" {
		if x, err := time.Parse(time.RFC3339Nano, removed); err == nil {
			t.RemovedAt = &x
		}
	}
	return t, nil
}

func fmtTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func bumpRules(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE shield_meta SET value = value + 1 WHERE key='rules_version'`)
	return err
}

// Add validates and stores a new rule.
func (s *RuleStore) Add(ctx context.Context, r TempRule) (TempRule, error) {
	if err := r.Validate(); err != nil {
		return TempRule{}, err
	}
	if r.ID == "" {
		r.ID = core.NewID("tbr")
	}
	if r.Source == "" {
		r.Source = SourceManual
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = s.now()
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return TempRule{}, fmt.Errorf("save temporary rule: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO shield_rules(`+ruleCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.Source, r.FindingUID, r.FindingRef, r.ProjectID, r.Title, string(r.Attack), r.Method, r.Path,
		r.PathMatch, r.Param, r.AllowPattern, string(r.Mode), r.CreatedAt.Format(time.RFC3339Nano), r.CreatedBy,
		fmtTime(r.ExpiresAt), "", ""); err != nil {
		return TempRule{}, fmt.Errorf("save temporary rule: %w", err)
	}
	if err := bumpRules(ctx, tx); err != nil {
		return TempRule{}, fmt.Errorf("save temporary rule: %w", err)
	}
	return r, tx.Commit()
}

// Get returns one rule by ID (a unique prefix of at least 6 characters works).
func (s *RuleStore) Get(ctx context.Context, id string) (TempRule, error) {
	id = strings.TrimSpace(id)
	if len(id) < 6 {
		return TempRule{}, fmt.Errorf("rule %q not found", id)
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ruleCols+` FROM shield_rules WHERE id = ? OR id LIKE ? ESCAPE '\' LIMIT 2`, id, likePrefix(id))
	if err != nil {
		return TempRule{}, fmt.Errorf("read temporary rule: %w", err)
	}
	defer rows.Close()
	var out []TempRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return TempRule{}, fmt.Errorf("read temporary rule: %w", err)
		}
		if r.ID == id {
			return r, nil
		}
		out = append(out, r)
	}
	if len(out) == 1 {
		return out[0], nil
	}
	if len(out) > 1 {
		return TempRule{}, fmt.Errorf("more than one rule starts with %q; give more of the ID", id)
	}
	return TempRule{}, fmt.Errorf("rule %q not found", id)
}

// likePrefix turns an ID prefix into a LIKE pattern, with % and _ in the
// prefix matched literally (otherwise "%%%%%%" would match any rule).
func likePrefix(s string) string {
	return strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s) + "%"
}

// List returns rules, newest first. With all, removed and expired rules are
// included.
func (s *RuleStore) List(ctx context.Context, all bool) ([]TempRule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ruleCols+` FROM shield_rules ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("list temporary rules: %w", err)
	}
	defer rows.Close()
	now := s.now()
	var out []TempRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, fmt.Errorf("list temporary rules: %w", err)
		}
		if all || r.Active(now) {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// Active returns the rules in force now.
func (s *RuleStore) Active(ctx context.Context) ([]TempRule, error) { return s.List(ctx, false) }

// Version changes whenever a rule is added or removed.
func (s *RuleStore) Version(ctx context.Context) (int64, error) {
	var v int64
	if err := s.DB.QueryRowContext(ctx, `SELECT value FROM shield_meta WHERE key='rules_version'`).Scan(&v); err != nil {
		return 0, fmt.Errorf("read rule version: %w", err)
	}
	return v, nil
}

// Remove retires a rule. The row is kept for the history.
func (s *RuleStore) Remove(ctx context.Context, id, reason string) (TempRule, error) {
	r, err := s.Get(ctx, id)
	if err != nil {
		return TempRule{}, err
	}
	if r.RemovedAt != nil {
		return r, nil
	}
	now := s.now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return TempRule{}, fmt.Errorf("remove temporary rule: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE shield_rules SET removed_at=?, removed_reason=? WHERE id=?`,
		now.Format(time.RFC3339Nano), reason, r.ID); err != nil {
		return TempRule{}, fmt.Errorf("remove temporary rule: %w", err)
	}
	if err := bumpRules(ctx, tx); err != nil {
		return TempRule{}, fmt.Errorf("remove temporary rule: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return TempRule{}, fmt.Errorf("remove temporary rule: %w", err)
	}
	r.RemovedAt, r.RemovedReason = &now, reason
	return r, nil
}

// SetMode changes a rule between monitor and block.
func (s *RuleStore) SetMode(ctx context.Context, id string, m Mode) (TempRule, error) {
	if m != ModeMonitor && m != ModeBlock {
		return TempRule{}, errors.New("mode must be monitor or block")
	}
	r, err := s.Get(ctx, id)
	if err != nil {
		return TempRule{}, err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return TempRule{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE shield_rules SET mode=? WHERE id=?`, string(m), r.ID); err != nil {
		return TempRule{}, fmt.Errorf("update temporary rule: %w", err)
	}
	if err := bumpRules(ctx, tx); err != nil {
		return TempRule{}, err
	}
	r.Mode = m
	return r, tx.Commit()
}

func (s *RuleStore) byFinding(ctx context.Context, uid string) ([]TempRule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ruleCols+` FROM shield_rules WHERE finding_uid=? ORDER BY created_at`, uid)
	if err != nil {
		return nil, fmt.Errorf("read temporary rules: %w", err)
	}
	defer rows.Close()
	var out []TempRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Rules from confirmed findings

// AttackForFinding maps a finding's weakness (CWE) or rule ID to the attack
// type a temporary rule can stop. ok is false when no rule type fits.
func AttackForFinding(cwe, ruleID string) (Category, bool) {
	switch findings.NormalizeCWE(cwe) {
	case "CWE-89", "CWE-564", "CWE-943":
		return CatSQLi, true
	case "CWE-79", "CWE-80", "CWE-83", "CWE-87":
		return CatXSS, true
	case "CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-73", "CWE-98":
		return CatTraversal, true
	case "CWE-77", "CWE-78", "CWE-88":
		return CatCmdi, true
	case "CWE-918":
		return CatSSRF, true
	}
	r := strings.ToLower(ruleID)
	switch {
	case strings.Contains(r, "sqli") || strings.Contains(r, "sql-injection") || strings.Contains(r, "sql_injection"):
		return CatSQLi, true
	case strings.Contains(r, "xss") || strings.Contains(r, "cross-site-scripting"):
		return CatXSS, true
	case strings.Contains(r, "traversal") || strings.Contains(r, "lfi"):
		return CatTraversal, true
	case strings.Contains(r, "command-injection") || strings.Contains(r, "cmdi") || strings.Contains(r, "command_injection"):
		return CatCmdi, true
	case strings.Contains(r, "ssrf"):
		return CatSSRF, true
	}
	return "", false
}

var (
	reURLIn      = regexp.MustCompile(`https?://[^\s"'<>\x60)]+`)
	reMethodPath = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\x60)]*)`)
	reParamName  = regexp.MustCompile("(?i)\\bparam(?:eter)?\\s+[\"'\\x60]?([A-Za-z0-9_\\-\\[\\].]{1,64})[\"'\\x60]?|[\"'\\x60]([A-Za-z0-9_\\-\\[\\].]{1,64})[\"'\\x60]\\s+param(?:eter)?\\b")
)

// RouteHint is what can be read from a finding about the vulnerable route.
type RouteHint struct {
	Method string
	Path   string
	Param  string
}

// docHosts are reference sites, never the vulnerable app.
var docHosts = []string{"cwe.mitre.org", "owasp.org", "nvd.nist.gov", "cve.org", "cve.mitre.org", "osv.dev",
	"github.com", "developer.mozilla.org", "portswigger.net", "learn.microsoft.com", "docs.", "kestiro.io"}

func isDocHost(h string) bool {
	h = strings.ToLower(h)
	for _, d := range docHosts {
		if h == d || strings.HasSuffix(h, "."+d) || strings.HasSuffix(d, ".") && strings.HasPrefix(h, d) {
			return true
		}
	}
	return false
}

// InferRoute reads the method, path and parameter from a finding: the
// location when it is a web address (findings from live tests), or a
// "METHOD /path" in the location, title or description. Reference links
// are never used, and code findings without a route give an empty hint.
func InferRoute(f *findings.Finding) RouteHint {
	var h RouteHint
	texts := []string{f.Location.File, f.Location.Snippet, f.Title, f.Description}
	for _, t := range texts {
		if m := reMethodPath.FindStringSubmatch(t); m != nil {
			h.Method = m[1]
			if u, err := url.Parse(m[2]); err == nil {
				h.Path = u.Path
				h.Param = pickParam(u.Query())
			}
			break
		}
	}
	if h.Path == "" {
		for _, t := range texts {
			m := reURLIn.FindString(t)
			if m == "" {
				continue
			}
			u, err := url.Parse(m)
			if err != nil || u.Path == "" || isDocHost(u.Hostname()) {
				continue
			}
			h.Path = u.Path
			h.Param = pickParam(u.Query())
			break
		}
	}
	if h.Param == "" && h.Path != "" {
		for _, t := range []string{f.Title, f.Description} {
			if m := reParamName.FindStringSubmatch(t); m != nil {
				h.Param = m[1]
				if h.Param == "" {
					h.Param = m[2]
				}
				break
			}
		}
	}
	return h
}

// pickParam chooses the parameter most likely to carry the exploit: the
// one whose value looks like an attack, else the only one.
func pickParam(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	var only string
	for k, vs := range q {
		only = k
		for _, v := range vs {
			if strings.ContainsAny(v, "'\"<>;|`$") || strings.Contains(v, "../") ||
				len(Scan([]Input{{Where: "query", Name: k, Value: v}}, nil)) > 0 {
				return k
			}
		}
	}
	if len(q) == 1 {
		return only
	}
	return ""
}

// FromFinding holds overrides for a rule built from a finding.
type FromFinding struct {
	Method   string
	Path     string
	Param    string
	Allow    string
	Mode     Mode
	BlockAll bool // refuse every request to the route when no attack type fits
	Actor    string
	TTL      time.Duration
}

// RuleFromFinding builds a temporary rule for a confirmed, open finding.
func RuleFromFinding(f *findings.Finding, o FromFinding, now time.Time) (TempRule, error) {
	ref := f.ID
	if f.Label != core.LabelVerified {
		return TempRule{}, fmt.Errorf("%s is not confirmed yet. A temporary block rule is made from a confirmed finding (with signed proof); add a rule by route instead with --route", ref)
	}
	switch f.Status {
	case core.StatusOpen, core.StatusFixing:
	default:
		return TempRule{}, fmt.Errorf("%s is %s, so it needs no temporary block rule", ref, strings.ToLower(findings.StatusText(f.Status)))
	}
	attack, ok := AttackForFinding(f.CWE, f.RuleID)
	if !ok {
		if !o.BlockAll {
			return TempRule{}, fmt.Errorf("%s is not a kind of flaw a request rule can stop (SQL injection, cross-site scripting, path traversal, command injection or server-side request forgery); use --block-all to refuse every request to the route until it is fixed", ref)
		}
		attack = AttackAll
	}
	h := InferRoute(f)
	if o.Path != "" {
		h.Path = o.Path
	}
	if o.Method != "" {
		h.Method = o.Method
	}
	if o.Param != "" {
		h.Param = o.Param
	}
	if h.Path == "" {
		return TempRule{}, fmt.Errorf("could not tell which route %s is on; give it with --route /path", ref)
	}
	mode := o.Mode
	if mode == "" {
		mode = ModeBlock
	}
	title := cutRunes(fmt.Sprintf("Temporary block for %s: %s", ref, f.Title), 160)
	r := TempRule{Source: SourceFinding, FindingUID: f.UID, FindingRef: ref, ProjectID: f.ProjectID,
		Title: title, Attack: attack, Method: h.Method, Path: h.Path, PathMatch: "prefix", Param: h.Param,
		AllowPattern: o.Allow, Mode: mode, CreatedAt: now, CreatedBy: o.Actor}
	if o.TTL > 0 {
		x := now.Add(o.TTL)
		r.ExpiresAt = &x
	}
	return r, r.Validate()
}

// SyncSkip explains why a confirmed finding got no rule.
type SyncSkip struct {
	Finding string `json:"finding"`
	Reason  string `json:"reason"`
}

// SyncResult reports what SyncFindings changed.
type SyncResult struct {
	Created []TempRule `json:"created"`
	Removed []TempRule `json:"removed"`
	Kept    int        `json:"kept"`
	Skipped []SyncSkip `json:"skipped,omitempty"`
}

// SyncFindings keeps temporary rules in step with the finding store: every
// confirmed open finding that a request rule can stop gets one, and the
// rule is retired when the finding is fixed, accepted or not reproduced
// (MON-004: until the code fix is merged). A rule removed by hand is not
// created again.
func (s *RuleStore) SyncFindings(ctx context.Context, fs *findings.Store, projectID string, mode Mode, actor string) (*SyncResult, error) {
	res := &SyncResult{}
	active, err := s.Active(ctx)
	if err != nil {
		return nil, err
	}
	// A finding can have more than one rule (rules add --finding run twice,
	// or with different routes); every one of them is retired with it.
	byFinding := map[string][]TempRule{}
	for _, r := range active {
		if r.Source == SourceFinding && r.FindingUID != "" {
			byFinding[r.FindingUID] = append(byFinding[r.FindingUID], r)
		}
	}
	// Retire rules whose finding no longer needs them.
	for uid, rs := range byFinding {
		r := rs[0]
		f, err := fs.Get(ctx, r.ProjectID, uid)
		reason := ""
		switch {
		case err != nil && findings.IsNotFound(err):
			reason = r.FindingRef + " no longer exists"
		case err != nil:
			return nil, err
		case f.Status == core.StatusFixed:
			reason = r.FindingRef + " is fixed"
		case f.Status == core.StatusAccepted:
			reason = r.FindingRef + " was accepted as a known risk"
		case f.Status == core.StatusNotReproduced:
			reason = r.FindingRef + " was not reproduced"
		case f.Label != core.LabelVerified:
			reason = r.FindingRef + " is no longer confirmed"
		}
		if reason != "" {
			for _, x := range rs {
				rr, err := s.Remove(ctx, x.ID, "auto: "+reason)
				if err != nil {
					return nil, err
				}
				res.Removed = append(res.Removed, rr)
			}
			delete(byFinding, uid)
		}
	}
	list, err := fs.List(ctx, findings.Filter{ProjectID: projectID, Labels: []core.ProofLabel{core.LabelVerified},
		Statuses: []core.FindingStatus{core.StatusOpen, core.StatusFixing}, Limit: 5000})
	if err != nil {
		return nil, err
	}
	now := s.now()
	for i := range list {
		f := &list[i]
		if _, ok := byFinding[f.UID]; ok {
			res.Kept++
			continue
		}
		past, err := s.byFinding(ctx, f.UID)
		if err != nil {
			return nil, err
		}
		manual := false
		for _, p := range past {
			if p.RemovedAt != nil && !strings.HasPrefix(p.RemovedReason, "auto: ") {
				manual = true
			}
		}
		if manual {
			res.Skipped = append(res.Skipped, SyncSkip{Finding: f.ID, Reason: "its temporary rule was removed by hand"})
			continue
		}
		r, err := RuleFromFinding(f, FromFinding{Mode: mode, Actor: actor}, now)
		if err != nil {
			res.Skipped = append(res.Skipped, SyncSkip{Finding: f.ID, Reason: err.Error()})
			continue
		}
		r, err = s.Add(ctx, r)
		if err != nil {
			return nil, err
		}
		res.Created = append(res.Created, r)
	}
	return res, nil
}
