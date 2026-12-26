// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rotate

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Access is one thing a credential opens.
type Access struct {
	// Kind is what it is, in plain words: "repository", "database",
	// "payment account", "permission".
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Level is read, write or admin when it is known.
	Level string `json:"level,omitempty"`
	// Private marks things that are not public anyway.
	Private bool `json:"private,omitempty"`
}

// Reach is what a leaked credential can open (DET-035).
type Reach struct {
	Provider   string `json:"provider"`
	Kind       string `json:"kind"`
	Credential string `json:"credential"`
	Live       bool   `json:"live"`
	Account    string `json:"account,omitempty"`
	// Summary says in one sentence what a finder of the key could do.
	Summary string `json:"summary"`
	// Data is the class of what is at stake ("source code", "payments").
	Data string `json:"data,omitempty"`
	// Level is the highest level found.
	Level  string   `json:"level,omitempty"`
	Access []Access `json:"access"`
	// Total counts everything found, also what Access leaves out.
	Total int `json:"total"`
	// Limits says what could not be looked up, and why.
	Limits []string `json:"limits,omitempty"`
	// Calls lists the requests that were made: only ones that read.
	Calls     []string  `json:"calls"`
	CheckedAt time.Time `json:"checked_at"`
}

// maxAccess bounds the list that is kept.
const maxAccess = 200

// reacher is a provider that can list what a credential opens.
type reacher interface {
	reach(ctx context.Context, c Credential, r *Reach) error
}

// FindReach lists what a credential opens. It first asks whether the
// credential works at all, and makes no further call when it does not. Every
// request goes through a filter that lets only reading requests out.
func FindReach(ctx context.Context, c Credential, o Options) (*Reach, error) {
	guard := &readOnly{next: o.client().Transport}
	hc := *o.client()
	hc.Transport = guard
	o.HTTPClient = &hc
	p, err := NewProvider(c.Provider, o)
	if err != nil {
		return nil, err
	}
	r := &Reach{Provider: p.Label(), Kind: c.Kind, Credential: c.Masked(), Access: []Access{}, CheckedAt: o.now()}
	st, err := p.Check(ctx, c)
	r.Calls = guard.calls
	if err != nil {
		return nil, fmt.Errorf("ask %s about the credential: %w", p.Label(), err)
	}
	r.Live, r.Account = st.Live, st.Account
	if !st.Live {
		r.Summary = "It opens nothing any more: " + st.Detail + "."
		return r, nil
	}
	if q, ok := p.(reacher); ok {
		if err := q.reach(ctx, c, r); err != nil {
			r.Limits = append(r.Limits, redact.String(err.Error()))
		}
	}
	if len(guard.calls) > 0 {
		r.Calls = guard.calls
	}
	r.finish()
	return r, nil
}

func (r *Reach) add(a Access) {
	r.Total++
	if levelRank(a.Level) > levelRank(r.Level) {
		r.Level = a.Level
	}
	if len(r.Access) < maxAccess {
		a.Name = clip(a.Name, 160)
		r.Access = append(r.Access, a)
	}
}

func (r *Reach) limit(format string, a ...any) {
	r.Limits = append(r.Limits, fmt.Sprintf(format, a...))
}

func (r *Reach) finish() {
	slices.SortStableFunc(r.Access, func(a, b Access) int { return levelRank(b.Level) - levelRank(a.Level) })
	n := map[string]int{}
	var kinds []string
	for _, a := range r.Access {
		if n[a.Kind]++; n[a.Kind] == 1 {
			kinds = append(kinds, a.Kind)
		}
	}
	var parts []string
	for _, k := range kinds {
		if k == "permission" {
			continue
		}
		word := k
		if n[k] > 1 {
			word = plural(k)
		}
		parts = append(parts, strconv.Itoa(n[k])+" "+word)
	}
	if len(parts) == 0 {
		return
	}
	s := "It opens " + strings.Join(parts, ", ")
	if r.Total > len(r.Access) {
		s += " and more"
	}
	if r.Summary = strings.TrimSpace(strings.TrimSuffix(r.Summary, ".")); r.Summary != "" {
		s = r.Summary + ". " + s
	}
	r.Summary = s + "."
}

func plural(s string) string {
	if strings.HasSuffix(s, "y") && !strings.HasSuffix(s, "ay") {
		return s[:len(s)-1] + "ies"
	}
	return s + "s"
}

func levelRank(l string) int {
	switch l {
	case "admin":
		return 3
	case "write":
		return 2
	case "read":
		return 1
	}
	return 0
}

// readOnly refuses every request that could change something. The few POST
// requests let through are ones that services define as questions.
type readOnly struct {
	next  http.RoundTripper
	calls []string
}

func (g *readOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	what, ok := reads(req)
	if !ok {
		return nil, core.Refused("Kestiro does not send %s %s while it looks up what a key can open", req.Method, req.URL.Path)
	}
	g.calls = append(g.calls, what)
	next := g.next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(req)
}

// reads reports whether a request only reads, and names it without its
// query, which may hold ids.
func reads(req *http.Request) (string, bool) {
	name := req.Method + " " + req.URL.Host + req.URL.Path
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		return name, true
	}
	if req.Method != http.MethodPost || req.GetBody == nil {
		return name, false
	}
	rc, err := req.GetBody()
	if err != nil {
		return name, false
	}
	defer rc.Close()
	buf := make([]byte, 64<<10)
	n := 0
	for n < len(buf) {
		k, err := rc.Read(buf[n:])
		n += k
		if err != nil {
			break
		}
	}
	body := string(buf[:n])
	p := req.URL.Path
	switch {
	case strings.HasSuffix(p, "/auth.test"): // Slack
		return name, true
	case strings.HasSuffix(p, "/token") && strings.Contains(body, "grant_type="): // sign-in of a service account
		return name, true
	case strings.HasSuffix(p, ":testIamPermissions"):
		return name, true
	case strings.HasSuffix(p, "/graphql"):
		var q struct{ Query string }
		return name, json.Unmarshal([]byte(body), &q) == nil && strings.HasPrefix(q.Query, "{")
	case p == "/" || p == "": // AWS query API
		v, err := url.ParseQuery(body)
		a := v.Get("Action")
		return name + " " + a, err == nil && (strings.HasPrefix(a, "Get") || strings.HasPrefix(a, "List"))
	}
	return name, false
}

// ---------------------------------------------------------------------------
// Services described in tokenAPIs

func (t *Token) reach(ctx context.Context, c Credential, r *Reach) error {
	a := t.api
	r.Summary, r.Data = a.gives, a.data
	_, first, _, err := t.who(ctx, c)
	if err != nil {
		return err
	}
	scopes := jsonTexts(first, a.scopes)
	for _, s := range scopes {
		r.add(Access{Kind: "permission", Name: s, Level: scopeLevel(s)})
	}
	for _, l := range a.lists {
		v := first
		if l.path != "" && l.path != a.path {
			path := strings.ReplaceAll(l.path, "{account}", url.PathEscape(r.Account))
			code, b, err := httpJSON(ctx, t.opts.client(), http.MethodGet, t.base(c)+path, a.header(c.Value), nil)
			if err != nil {
				return err
			}
			if code != http.StatusOK {
				r.limit("%s did not list any %s (%d); the token may not see them.", a.label, l.kind, code)
				continue
			}
			v = nil
			_ = json.Unmarshal(b, &v)
		}
		l.each(v, func(name, level string) {
			r.add(Access{Kind: l.kind, Name: name, Level: level, Private: true})
		})
	}
	return nil
}

func (l listCall) each(v any, f func(name, level string)) {
	if l.items == "*" { // {"name": "level"}
		m, _ := v.(map[string]any)
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, k := range names {
			lv, _ := m[k].(string)
			f(k, scopeLevel(lv))
		}
		return
	}
	list, _ := jsonAt(v, l.items).([]any)
	for _, e := range list {
		if name := jsonText(e, l.name); name != "" {
			f(name, scopeLevel(jsonText(e, l.level)))
		}
	}
}

// scopeLevel reads the level out of a permission name or number.
func scopeLevel(s string) string {
	s = strings.ToLower(s)
	switch s {
	case "":
		return ""
	case "10", "20", "read-only", "pull", "reader", "viewer":
		return "read"
	case "30", "push", "editor", "create", "api", "repo", "comment":
		return "write"
	case "40", "50", "60", "owner", "sudo", "full":
		return "admin"
	}
	switch {
	case strings.Contains(s, "admin"), strings.Contains(s, "owner"), strings.HasSuffix(s, ":*"), s == "*":
		return "admin"
	case strings.Contains(s, "write"), strings.Contains(s, "delete"), strings.Contains(s, "update"), strings.Contains(s, "send"), strings.Contains(s, "publish"), strings.Contains(s, "manage"), strings.Contains(s, "create"):
		return "write"
	case strings.Contains(s, "read"), strings.Contains(s, "list"), strings.Contains(s, "view"):
		return "read"
	}
	return ""
}

// ---------------------------------------------------------------------------
// GitHub

func (g *GitHub) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data = dataCode
	h := map[string]string{"Authorization": "Bearer " + c.Value, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.api()+"/user", nil)
	if err != nil {
		return err
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := g.opts.client().Do(req)
	if err != nil {
		return fmt.Errorf("could not reach GitHub")
	}
	resp.Body.Close()
	for _, s := range strings.Split(resp.Header.Get("X-OAuth-Scopes"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			r.add(Access{Kind: "permission", Name: s, Level: scopeLevel(s)})
		}
	}
	if exp := resp.Header.Get("GitHub-Authentication-Token-Expiration"); exp != "" {
		r.limit("The token ends by itself on %s.", clip(exp, 40))
	}
	path, items := "/user/repos?per_page=100&sort=pushed", ""
	if strings.HasPrefix(c.Value, "ghs_") {
		path, items = "/installation/repositories?per_page=100", "repositories"
	}
	for page := 1; page <= 10; page++ {
		code, b, err := httpJSON(ctx, g.opts.client(), http.MethodGet, g.api()+path+"&page="+strconv.Itoa(page), h, nil)
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			r.limit("GitHub did not list repositories (%d).", code)
			break
		}
		var v any
		_ = json.Unmarshal(b, &v)
		list, _ := jsonAt(v, items).([]any)
		for _, e := range list {
			level := ""
			for _, p := range [][2]string{{"admin", "admin"}, {"push", "write"}, {"pull", "read"}} {
				if on, _ := jsonAt(e, "permissions."+p[0]).(bool); on {
					level = p[1]
					break
				}
			}
			private, _ := jsonAt(e, "private").(bool)
			r.add(Access{Kind: "repository", Name: jsonText(e, "full_name"), Level: level, Private: private})
		}
		if len(list) < 100 {
			break
		}
		if page == 10 {
			r.limit("Only the 1,000 most recently used repositories were listed.")
		}
	}
	if code, b, err := httpJSON(ctx, g.opts.client(), http.MethodGet, g.api()+"/user/orgs?per_page=100", h, nil); err == nil && code == http.StatusOK {
		var orgs []struct{ Login string }
		_ = json.Unmarshal(b, &orgs)
		for _, o := range orgs {
			r.add(Access{Kind: "organization", Name: o.Login})
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// AWS

func (a *AWS) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data = dataInfra
	switch {
	case strings.HasSuffix(r.Account, ":root"):
		r.add(Access{Kind: "cloud account", Name: r.Account, Level: "admin", Private: true})
		r.Summary = "This is the root key of the account: it can do everything, and nothing can limit it"
		return nil
	case !strings.Contains(r.Account, ":user/"):
		r.add(Access{Kind: "role", Name: r.Account, Private: true})
		return nil
	}
	user, err := a.userName(ctx, Credential{ID: c.ID, Value: c.Value})
	if err != nil {
		return err
	}
	type members struct {
		Policies []struct {
			Name string `xml:"PolicyName"`
		} `xml:"ListAttachedUserPoliciesResult>AttachedPolicies>member"`
		GroupPolicies []struct {
			Name string `xml:"PolicyName"`
		} `xml:"ListAttachedGroupPoliciesResult>AttachedPolicies>member"`
		Inline []string `xml:"ListUserPoliciesResult>PolicyNames>member"`
		Groups []struct {
			Name string `xml:"GroupName"`
		} `xml:"ListGroupsForUserResult>Groups>member"`
		Aliases  []string `xml:"ListAccountAliasesResult>AccountAliases>member"`
		Document string   `xml:"GetUserPolicyResult>PolicyDocument"`
	}
	ask := func(action string, params ...string) (members, bool) {
		v := url.Values{"Action": {action}, "Version": {"2010-05-08"}}
		for i := 0; i+1 < len(params); i += 2 {
			v.Set(params[i], params[i+1])
		}
		code, b, err := a.query(ctx, a.iam(), "iam", c, v)
		var m members
		if err != nil || code != http.StatusOK {
			why := "no answer"
			if err == nil {
				why = strconv.Itoa(code) + " " + clip(awsErr(b).Code, 60)
			}
			r.limit("AWS did not answer %s (%s), so the list may be short.", action, strings.TrimSpace(why))
			return m, false
		}
		_ = xml.Unmarshal(b, &m)
		return m, true
	}
	policy := func(name, via string) {
		label := name
		if via != "" {
			label += " (group " + via + ")"
		}
		r.add(Access{Kind: "permission", Name: label, Level: awsLevel(name), Private: true})
	}
	m, attached := ask("ListAttachedUserPolicies", "UserName", user)
	for _, p := range m.Policies {
		policy(p.Name, "")
	}
	m, inline := ask("ListUserPolicies", "UserName", user)
	for _, p := range m.Inline {
		level, what := "", ""
		if d, ok := ask("GetUserPolicy", "UserName", user, "PolicyName", p); ok {
			level, what = awsDocument(d.Document)
		}
		r.add(Access{Kind: "permission", Name: p + what, Level: level, Private: true})
	}
	m, grouped := ask("ListGroupsForUser", "UserName", user)
	for _, g := range m.Groups {
		gm, _ := ask("ListAttachedGroupPolicies", "GroupName", g.Name)
		for _, p := range gm.GroupPolicies {
			policy(p.Name, g.Name)
		}
	}
	if m, ok := ask("ListAccountAliases"); ok {
		for _, n := range m.Aliases {
			r.add(Access{Kind: "cloud account", Name: n, Private: true})
		}
	}
	switch {
	case r.Level == "admin":
		r.Summary = "It can do everything in the AWS account"
	case attached || inline || grouped:
		r.Summary = "It acts as the user " + user + " with the permissions below"
	default:
		r.Summary = "It acts as the user " + user + "; the key may not look up its own permissions"
	}
	return nil
}

// awsDocument reads what a policy allows: the highest level, and the services
// it opens.
func awsDocument(doc string) (level, what string) {
	if d, err := url.QueryUnescape(doc); err == nil {
		doc = d
	}
	var p struct{ Statement json.RawMessage }
	if json.Unmarshal([]byte(doc), &p) != nil {
		return "", ""
	}
	type stmt struct {
		Effect           string
		Action, Resource any
	}
	var ss []stmt
	if json.Unmarshal(p.Statement, &ss) != nil {
		var one stmt
		if json.Unmarshal(p.Statement, &one) != nil {
			return "", ""
		}
		ss = []stmt{one}
	}
	rank := map[string]int{"": 0, "read": 1, "write": 2, "admin": 3}
	services := map[string]bool{}
	for _, s := range ss {
		if s.Effect != "Allow" {
			continue
		}
		var acts []string
		switch v := s.Action.(type) {
		case string:
			acts = []string{v}
		case []any:
			for _, a := range v {
				if t, ok := a.(string); ok {
					acts = append(acts, t)
				}
			}
		}
		for _, a := range acts {
			svc, verb, _ := strings.Cut(a, ":")
			l := "write"
			switch {
			case a == "*", a == "*:*", a == "iam:*":
				l = "admin"
			case strings.HasPrefix(verb, "Get"), strings.HasPrefix(verb, "List"), strings.HasPrefix(verb, "Describe"), strings.HasPrefix(verb, "Head"):
				l = "read"
			}
			if rank[l] > rank[level] {
				level = l
			}
			if svc != "*" {
				services[clip(svc, 30)] = true
			}
		}
	}
	if len(services) > 0 {
		names := make([]string, 0, len(services))
		for s := range services {
			names = append(names, s)
		}
		sort.Strings(names)
		if len(names) > 6 {
			names = append(names[:6], "and more")
		}
		what = " (" + strings.Join(names, ", ") + ")"
	}
	return level, what
}

func awsLevel(policy string) string {
	switch {
	case policy == "AdministratorAccess", policy == "IAMFullAccess":
		return "admin"
	case strings.Contains(policy, "ReadOnly"), policy == "ViewOnlyAccess", policy == "SecurityAudit":
		return "read"
	case strings.Contains(policy, "FullAccess"), strings.Contains(policy, "PowerUser"):
		return "write"
	}
	return ""
}

// ---------------------------------------------------------------------------
// Stripe

func (s *Stripe) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data = dataMoney
	h := map[string]string{"Authorization": "Bearer " + c.Value}
	test := strings.Contains(c.Value, "_test_")
	if code, b, err := httpJSON(ctx, s.opts.client(), http.MethodGet, s.api()+"/v1/account", h, nil); err != nil {
		return err
	} else if code == http.StatusOK {
		var v any
		_ = json.Unmarshal(b, &v)
		name := jsonText(v, "settings.dashboard.display_name|business_profile.name|id")
		r.Account = name
		r.add(Access{Kind: "payment account", Name: name, Private: true})
	}
	if strings.HasPrefix(c.Value, "sk_") {
		r.Level = "admin"
		r.Summary = "It can take, refund and pay out money and read every customer"
	} else {
		r.Summary = "It can use the parts of the payment account listed below"
		// Only the status is looked at; the answer is thrown away.
		for _, p := range []string{"charges", "customers", "payment_intents", "refunds", "payouts", "subscriptions", "invoices", "balance_transactions"} {
			code, _, err := httpJSON(ctx, s.opts.client(), http.MethodGet, s.api()+"/v1/"+p+"?limit=1", h, nil)
			if err != nil {
				return err
			}
			if code == http.StatusOK {
				r.add(Access{Kind: "permission", Name: "read " + strings.ReplaceAll(p, "_", " "), Level: "read", Private: true})
			}
		}
		r.limit("Whether the key may also change these was not tried, because trying would change something.")
	}
	if test {
		r.Summary = "Test data only: " + strings.ToLower(r.Summary[:1]) + r.Summary[1:]
	}
	return nil
}

// ---------------------------------------------------------------------------
// Slack

func (s *Slack) reach(ctx context.Context, c Credential, r *Reach) error {
	r.Data = dataWork
	r.Summary = "It reads and writes in the Slack workspace as far as its permissions allow"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.api()+"/auth.test", strings.NewReader(""))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Value)
	resp, err := s.opts.client().Do(req)
	if err != nil {
		return fmt.Errorf("could not reach Slack")
	}
	defer resp.Body.Close()
	var a slackAnswer
	_ = json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&a)
	if a.Team != "" {
		r.add(Access{Kind: "workspace", Name: a.Team, Private: true})
	}
	for _, sc := range strings.Split(resp.Header.Get("X-OAuth-Scopes"), ",") {
		if sc = strings.TrimSpace(sc); sc != "" {
			r.add(Access{Kind: "permission", Name: sc, Level: scopeLevel(sc)})
		}
	}
	return nil
}
