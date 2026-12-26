// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package desk

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/assets"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Reading programmes (DSK-003). Requests go only to a platform's published
// interface with the person's own account, or to a vendor's security.txt.
// They read; nothing here can send a report.

// errNoKey means no token is stored for a platform.
var errNoKey = errors.New("no account is connected")

// KeyName is the name a platform's key is stored under, or empty when
// Kestiro uses no interface of it.
func KeyName(p Platform) string {
	switch p {
	case HackerOne, Intigriti, YesWeHack, GitHub:
		return KeyPrefix + string(p)
	}
	return ""
}

// key returns the person's token for a platform.
func (s *Service) key(p Platform) (string, error) {
	env := keyEnv[p]
	for _, e := range env {
		if v := strings.TrimSpace(s.o.Getenv(e)); v != "" {
			return v, nil
		}
	}
	if s.o.Keys == nil {
		return "", errNoKey
	}
	v, _, err := s.o.Keys.Lookup(KeyPrefix + string(p))
	if err != nil || strings.TrimSpace(v) == "" {
		return "", errNoKey
	}
	return strings.TrimSpace(v), nil
}

// apiError is a platform's answer that was not a success.
type apiError struct {
	Platform string
	Status   int
	Message  string
}

func (e *apiError) Error() string {
	switch e.Status {
	case http.StatusUnauthorized:
		return e.Platform + " did not accept the stored account. Connect it again"
	case http.StatusForbidden:
		return e.Platform + " does not allow this for the stored account" + e.tail()
	case http.StatusNotFound:
		return e.Platform + " does not know this, or your account cannot see it"
	case http.StatusTooManyRequests:
		return e.Platform + " asks to wait before the next request"
	}
	return fmt.Sprintf("%s answered with error %d%s", e.Platform, e.Status, e.tail())
}

// reachError means that no answer came.
type reachError struct{ platform, why string }

func (e *reachError) Error() string { return "reach " + e.platform + ": " + e.why }

// OutsideError says in words what went wrong at a platform or on the way to
// it. ok is false for every other error.
func OutsideError(err error) (text string, ok bool) {
	var se *sendError
	if errors.As(err, &se) {
		return se.note, true
	}
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Error(), true
	}
	var re *reachError
	if errors.As(err, &re) {
		return re.platform + " did not answer", true
	}
	return "", false
}

func (e *apiError) tail() string {
	if e.Message == "" {
		return ""
	}
	return ": " + e.Message
}

// call makes one request to a platform's interface. Tokens never appear in
// an error, and redirects are not followed, so a token stays with the
// address it was meant for.
func (s *Service) call(ctx context.Context, p Platform, method, addr string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("prepare the request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	ctx, left := watchLeaving(ctx)
	req, err := http.NewRequestWithContext(ctx, method, addr, body)
	if err != nil {
		return fmt.Errorf("prepare the request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Kestiro/"+core.Version)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	token, kerr := s.key(p)
	switch p {
	case HackerOne:
		if kerr != nil {
			return core.Refused("connect your HackerOne account first")
		}
		if !strings.Contains(token, ":") {
			return core.Refused("the stored HackerOne token has to be written as identifier:token")
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(token)))
	case GitHub:
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if kerr == nil {
			req.Header.Set("Authorization", "Bearer "+token)
		} else if method != http.MethodGet {
			return core.Refused("connect a GitHub account for disclosure first")
		}
	case Intigriti:
		if kerr != nil {
			return core.Refused("connect your Intigriti account first")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	default:
		if kerr == nil {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}
	hc := *s.o.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		msg := err.Error()
		if token != "" {
			msg = strings.ReplaceAll(msg, token, "[removed]")
		}
		if err = (&reachError{PlatformName(p), redact.String(msg)}); left() {
			err = MaybeSent(err)
		}
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxImport))
	if err != nil {
		return MaybeSent(fmt.Errorf("read the answer of %s: %w", PlatformName(p), err))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &apiError{Platform: PlatformName(p), Status: resp.StatusCode}
		var doc struct {
			Message string `json:"message"`
			Errors  []struct {
				Title  string `json:"title"`
				Detail string `json:"detail"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(raw, &doc)
		e.Message = doc.Message
		for _, x := range doc.Errors {
			e.Message = strings.TrimSpace(strings.TrimSpace(e.Message+" "+x.Title) + " " + x.Detail)
		}
		e.Message = oneLine(redact.String(e.Message), 300)
		return e
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return MaybeSent(fmt.Errorf("%s answered with something Kestiro cannot read", PlatformName(p)))
		}
	}
	return nil
}

// ImportFromPlatform reads one programme through the platform's interface.
func (s *Service) ImportFromPlatform(ctx context.Context, p Platform, handle, by string) (*Program, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	prog, err := s.fetchProgram(ctx, p, strings.TrimSpace(handle))
	if err != nil {
		return nil, err
	}
	return s.upsertProgram(ctx, *prog, by)
}

func (s *Service) fetchProgram(ctx context.Context, p Platform, handle string) (*Program, error) {
	if !handleRe.MatchString(handle) {
		return nil, core.Usage("%q is not a programme name", clip(handle, 80))
	}
	switch p {
	case HackerOne:
		return s.fetchHackerOne(ctx, handle)
	case Intigriti:
		return s.fetchIntigriti(ctx, handle)
	case YesWeHack:
		return s.fetchYesWeHack(ctx, handle)
	}
	return nil, core.Usage("%s cannot be read over the network. Import a file, or write the rules down", PlatformName(p))
}

// --- HackerOne ---------------------------------------------------------------

type h1Scope struct {
	ID         string `json:"id"`
	Attributes struct {
		AssetType   string `json:"asset_type"`
		Identifier  string `json:"asset_identifier"`
		Bounty      bool   `json:"eligible_for_bounty"`
		Submission  bool   `json:"eligible_for_submission"`
		Instruction string `json:"instruction"`
		MaxSeverity string `json:"max_severity"`
	} `json:"attributes"`
}

var h1Kinds = map[string]string{"URL": "url", "WILDCARD": "wildcard", "DOMAIN": "host", "API": "url", "CIDR": "cidr", "IP_ADDRESS": "cidr", "SOURCE_CODE": "repo",
	"GOOGLE_PLAY_APP_ID": "app", "APPLE_STORE_APP_ID": "app", "TESTFLIGHT": "app", "OTHER_APK": "app", "OTHER_IPA": "app", "WINDOWS_APP_STORE_APP_ID": "app",
	"DOWNLOADABLE_EXECUTABLES": "app"}

func h1Item(id, kind, value string, submission, bounty bool, sev, note string) ScopeItem {
	k, ok := h1Kinds[strings.ToUpper(kind)]
	if !ok {
		k = "other"
	}
	if k == "url" || k == "host" || k == "wildcard" || k == "repo" {
		// The type is what the programme chose; the value decides how it is read.
		if g := scopeKind(value); g != "other" {
			k = g
		}
	}
	return ScopeItem{Kind: k, Value: value, InScope: submission, Bounty: bounty, MaxSeverity: sev, Note: note, Ref: id}
}

func (s *Service) fetchHackerOne(ctx context.Context, handle string) (*Program, error) {
	base := s.o.Endpoints.HackerOne + "/v1/hackers/programs/" + url.PathEscape(handle)
	var doc struct {
		Attributes struct {
			Handle          string `json:"handle"`
			Name            string `json:"name"`
			Policy          string `json:"policy"`
			SubmissionState string `json:"submission_state"`
			GoldHarbour     bool   `json:"gold_standard_safe_harbor"`
		} `json:"attributes"`
	}
	if err := s.call(ctx, HackerOne, http.MethodGet, base, nil, &doc); err != nil {
		return nil, err
	}
	p := &Program{Platform: HackerOne, Handle: handle, Name: doc.Attributes.Name, URL: "https://hackerone.com/" + handle, SubmitURL: "https://hackerone.com/" + handle + "/reports/new",
		Source: ImportAPI, State: ProgramActive, Rules: Rules{Policy: doc.Attributes.Policy, PolicyURL: "https://hackerone.com/" + handle}}
	if st := doc.Attributes.SubmissionState; st != "" && st != "open" {
		p.State, p.StateNote = ProgramClosed, "HackerOne says: "+oneLine(st, 60)
	}
	if doc.Attributes.GoldHarbour {
		p.Rules.SafeHarbour, p.Rules.SafeHarbourQuote, p.Rules.SafeHarbourBy = HarbourFull, "Gold Standard Safe Harbor (marked on the HackerOne programme)", "HackerOne"
	}
	next := base + "/structured_scopes?page%5Bnumber%5D=1&page%5Bsize%5D=100"
	for page := 1; next != ""; page++ {
		if page > 50 {
			return nil, fmt.Errorf("the scope of %s has too many pages", handle)
		}
		var sc struct {
			Data  []h1Scope `json:"data"`
			Links struct {
				Next string `json:"next"`
			} `json:"links"`
		}
		if err := s.call(ctx, HackerOne, http.MethodGet, next, nil, &sc); err != nil {
			return nil, err
		}
		for _, d := range sc.Data {
			a := d.Attributes
			p.Scope = append(p.Scope, h1Item(d.ID, a.AssetType, a.Identifier, a.Submission, a.Bounty, a.MaxSeverity, a.Instruction))
		}
		next = ""
		if sc.Links.Next != "" && len(sc.Data) > 0 {
			// Only the page is taken from the answer, never the address.
			next = fmt.Sprintf("%s/structured_scopes?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=100", base, page+1)
		}
	}
	return p, nil
}

// --- Intigriti ----------------------------------------------------------------

type igValue struct {
	ID    int    `json:"id"`
	Value string `json:"value"`
}

type igProgram struct {
	ID       string  `json:"id"`
	Handle   string  `json:"handle"`
	Name     string  `json:"name"`
	Status   igValue `json:"status"`
	WebLinks struct {
		Detail string `json:"detail"`
	} `json:"webLinks"`
	Domains struct {
		Content []struct {
			ID          string  `json:"id"`
			Type        igValue `json:"type"`
			Endpoint    string  `json:"endpoint"`
			Tier        igValue `json:"tier"`
			Description string  `json:"description"`
		} `json:"content"`
	} `json:"domains"`
	Rules struct {
		Content struct {
			Description string `json:"description"`
			Testing     struct {
				Automated *float64 `json:"automatedTooling"`
				UserAgent string   `json:"userAgent"`
				Header    string   `json:"requestHeader"`
			} `json:"testingRequirements"`
			SafeHarbour bool `json:"safeHarbour"`
		} `json:"content"`
	} `json:"rulesOfEngagement"`
}

func (s *Service) fetchIntigriti(ctx context.Context, handle string) (*Program, error) {
	base := s.o.Endpoints.Intigriti + "/v1/programs"
	id := ""
	const size = 500
	for off := 0; id == ""; off += size {
		var list struct {
			MaxCount int         `json:"maxCount"`
			Records  []igProgram `json:"records"`
		}
		if err := s.call(ctx, Intigriti, http.MethodGet, fmt.Sprintf("%s?limit=%d&offset=%d", base, size, off), nil, &list); err != nil {
			return nil, err
		}
		for _, r := range list.Records {
			if strings.EqualFold(r.Handle, handle) || r.ID == handle {
				id = r.ID
			}
		}
		if id == "" && (len(list.Records) < size || off > 20*size) {
			return nil, core.Usage("your Intigriti account sees no programme named %s", handle)
		}
	}
	var d igProgram
	if err := s.call(ctx, Intigriti, http.MethodGet, base+"/"+url.PathEscape(id), nil, &d); err != nil {
		return nil, err
	}
	p := &Program{Platform: Intigriti, Handle: d.Handle, Name: d.Name, URL: d.WebLinks.Detail, SubmitURL: d.WebLinks.Detail, Source: ImportAPI, SourceRef: d.ID, State: ProgramActive}
	if p.Handle == "" {
		p.Handle = handle
	}
	if st := strings.ToLower(d.Status.Value); st != "" && st != "open" {
		p.State, p.StateNote = ProgramClosed, "Intigriti says: "+oneLine(d.Status.Value, 60)
	}
	c := d.Rules.Content
	p.Rules.Policy, p.Rules.PolicyURL, p.Rules.UserAgent = c.Description, p.URL, c.Testing.UserAgent
	if k, v, ok := strings.Cut(c.Testing.Header, ":"); ok && headerRe.MatchString(strings.TrimSpace(k)) {
		p.Rules.Headers = map[string]string{strings.TrimSpace(k): strings.TrimSpace(v)}
	}
	if a := c.Testing.Automated; a != nil {
		if *a <= 0 {
			p.Rules.Automation = Rule{Answer: No, Quote: "The programme's testing requirements allow no automated tooling.", By: readerName}
		} else {
			p.Rules.RatePerSecond = min(*a, 50)
		}
	}
	if c.SafeHarbour {
		p.Rules.SafeHarbour, p.Rules.SafeHarbourQuote, p.Rules.SafeHarbourBy = HarbourFull, "Safe harbour applies (marked in the programme's rules of engagement)", "Intigriti"
	}
	for _, x := range d.Domains.Content {
		in := !strings.Contains(strings.ToLower(x.Tier.Value), "out of scope")
		p.Scope = append(p.Scope, ScopeItem{Kind: scopeKind(x.Endpoint), Value: x.Endpoint, InScope: in, Bounty: in && !strings.Contains(strings.ToLower(x.Tier.Value), "no bounty"),
			Note: x.Description, Ref: x.ID})
	}
	return p, nil
}

// --- YesWeHack ------------------------------------------------------------------

func (s *Service) fetchYesWeHack(ctx context.Context, slug string) (*Program, error) {
	var d struct {
		Title    string `json:"title"`
		Slug     string `json:"slug"`
		Rules    string `json:"rules"`
		Bounty   bool   `json:"bounty"`
		Disabled bool   `json:"disabled"`
		Scopes   []struct {
			Scope string `json:"scope"`
			Type  string `json:"scope_type"`
			Value string `json:"asset_value"`
		} `json:"scopes"`
		OutOfScope    []string `json:"out_of_scope"`
		NonQualifying []string `json:"non_qualifying_vulnerability"`
		UserAgent     string   `json:"user_agent"`
	}
	if err := s.call(ctx, YesWeHack, http.MethodGet, s.o.Endpoints.YesWeHack+"/programs/"+url.PathEscape(slug), nil, &d); err != nil {
		return nil, err
	}
	page := "https://yeswehack.com/programs/" + url.PathEscape(slug)
	p := &Program{Platform: YesWeHack, Handle: slug, Name: d.Title, URL: page, SubmitURL: page + "/create-report", Source: ImportAPI, State: ProgramActive,
		Rules: Rules{Policy: d.Rules, PolicyURL: page, UserAgent: d.UserAgent, NotAccepted: d.NonQualifying}}
	if d.Disabled {
		p.State, p.StateNote = ProgramClosed, "YesWeHack says the programme is closed"
	}
	for _, x := range d.Scopes {
		p.Scope = append(p.Scope, ScopeItem{Kind: scopeKind(x.Scope), Value: x.Scope, InScope: true, Bounty: d.Bounty, Note: x.Type})
	}
	for _, x := range d.OutOfScope {
		if x = oneLine(x, 500); x != "" {
			p.Scope = append(p.Scope, ScopeItem{Kind: scopeKind(x), Value: x})
		}
	}
	return p, nil
}

// --- Files ----------------------------------------------------------------------

// ImportFromFile reads a programme from a file the person saved: the scope
// file (CSV) HackerOne offers, a Bugcrowd brief (JSON), or Kestiro's own
// form in YAML or JSON.
func (s *Service) ImportFromFile(ctx context.Context, platform Platform, handle string, data []byte, by string) (*Program, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	if err := s.requireOn(ctx); err != nil {
		return nil, err
	}
	if len(data) > maxImport {
		return nil, core.Usage("the file is larger than 4 MB")
	}
	p, err := parseProgramFile(platform, strings.TrimSpace(handle), data)
	if err != nil {
		return nil, err
	}
	p.Source, p.Authorization, p.Change, p.ID = ImportFile, nil, nil, ""
	// A file can say no. It cannot say yes in a person's place.
	for _, r := range []*Rule{&p.Rules.Automation, &p.Rules.AIReports, &p.Rules.Publish} {
		r.By = readerName
		if r.Answer == Yes {
			*r = Rule{Answer: Unknown, Quote: r.Quote}
		}
	}
	return s.upsertProgram(ctx, *p, by)
}

func parseProgramFile(platform Platform, handle string, data []byte) (*Program, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	first := strings.ToLower(oneLine(string(data[:min(len(data), 400)]), 400))
	switch {
	case len(bytes.TrimSpace(data)) == 0:
		return nil, core.Usage("the file is empty")
	case strings.HasPrefix(first, "identifier,asset_type"):
		return parseHackerOneCSV(handle, data)
	case platform == Bugcrowd && strings.HasPrefix(first, "{"):
		return parseBugcrowd(handle, data)
	}
	return parseOwnForm(platform, handle, data)
}

func parseHackerOneCSV(handle string, data []byte) (*Program, error) {
	if handle == "" {
		return nil, core.Usage("say which HackerOne programme the scope file belongs to")
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		return nil, core.Usage("the scope file cannot be read")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, name string) string {
		if i, ok := col[name]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	p := &Program{Platform: HackerOne, Handle: handle, Name: handle, URL: "https://hackerone.com/" + handle, SubmitURL: "https://hackerone.com/" + handle + "/reports/new"}
	for _, row := range rows[1:] {
		v := get(row, "identifier")
		if v == "" {
			continue
		}
		sub, serr := strconv.ParseBool(strings.ToLower(get(row, "eligible_for_submission")))
		bounty, _ := strconv.ParseBool(strings.ToLower(get(row, "eligible_for_bounty")))
		// A line that does not clearly say yes is out of scope.
		p.Scope = append(p.Scope, h1Item("", get(row, "asset_type"), v, serr == nil && sub, bounty, get(row, "max_severity"), get(row, "instruction")))
	}
	if len(p.Scope) == 0 {
		return nil, core.Usage("the scope file names nothing")
	}
	return p, nil
}

// parseBugcrowd reads the brief of a programme as its page saves it: the
// target groups with their in-scope mark, and the text of the brief.
func parseBugcrowd(handle string, data []byte) (*Program, error) {
	var d struct {
		Data struct {
			Brief struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Targets     string `json:"targetsOverview"`
				SafeHarbor  struct {
					Status string `json:"status"`
				} `json:"safeHarborStatus"`
			} `json:"brief"`
			Scope []struct {
				Name        string `json:"name"`
				InScope     bool   `json:"inScope"`
				Description string `json:"description"`
				Targets     []struct {
					ID       string `json:"id"`
					Name     string `json:"name"`
					URI      string `json:"uri"`
					Category string `json:"category"`
				} `json:"targets"`
			} `json:"scope"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &d); err != nil || len(d.Data.Scope) == 0 {
		return nil, core.Usage("this is not a Bugcrowd brief Kestiro can read")
	}
	if handle == "" {
		return nil, core.Usage("say which Bugcrowd programme the brief belongs to")
	}
	page := "https://bugcrowd.com/engagements/" + url.PathEscape(handle)
	p := &Program{Platform: Bugcrowd, Handle: handle, Name: d.Data.Brief.Name, URL: page, SubmitURL: page + "/submissions/new",
		Rules: Rules{Policy: stripTags(d.Data.Brief.Description + "\n" + d.Data.Brief.Targets), PolicyURL: page}}
	switch strings.ToLower(d.Data.Brief.SafeHarbor.Status) {
	case "full":
		p.Rules.SafeHarbour, p.Rules.SafeHarbourQuote, p.Rules.SafeHarbourBy = HarbourFull, "Safe harbour (marked on the Bugcrowd brief)", "Bugcrowd"
	case "partial":
		p.Rules.SafeHarbour, p.Rules.SafeHarbourQuote, p.Rules.SafeHarbourBy = HarbourPartial, "Partial safe harbour (marked on the Bugcrowd brief)", "Bugcrowd"
	}
	for _, g := range d.Data.Scope {
		p.Rules.Policy += "\n" + stripTags(g.Description)
		for _, t := range g.Targets {
			v := t.URI
			if v == "" {
				v = t.Name
			}
			p.Scope = append(p.Scope, ScopeItem{Kind: scopeKind(v), Value: v, InScope: g.InScope, Note: oneLine(g.Name, 200), Ref: t.ID})
		}
	}
	return p, nil
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

func stripTags(v string) string {
	v = strings.NewReplacer("</p>", "\n", "</li>", "\n", "<br>", "\n", "<br/>", "\n", "<br />", "\n").Replace(v)
	return strings.NewReplacer("&nbsp;", " ", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&amp;", "&").Replace(tagRe.ReplaceAllString(v, ""))
}

// ownForm is Kestiro's own programme file.
type ownForm struct {
	Platform    string   `yaml:"platform"`
	Handle      string   `yaml:"handle"`
	Name        string   `yaml:"name"`
	URL         string   `yaml:"url"`
	SubmitURL   string   `yaml:"submit_url"`
	PolicyURL   string   `yaml:"policy_url"`
	Policy      string   `yaml:"policy"`
	SafeHarbour string   `yaml:"safe_harbour"`
	HarbourText string   `yaml:"safe_harbour_quote"`
	Automation  string   `yaml:"automation"`
	AutoQuote   string   `yaml:"automation_quote"`
	Rate        float64  `yaml:"rate_per_second"`
	UserAgent   string   `yaml:"user_agent"`
	Contacts    []string `yaml:"contacts"`
	InScope     []string `yaml:"in_scope"`
	OutOfScope  []string `yaml:"out_of_scope"`
}

func parseOwnForm(platform Platform, handle string, data []byte) (*Program, error) {
	var f ownForm
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, core.Usage("the programme file cannot be read: %s", oneLine(strings.TrimPrefix(err.Error(), "yaml: "), 300))
	}
	if f.Platform != "" {
		pl, ok := ParsePlatform(f.Platform)
		if !ok {
			return nil, core.Usage("%q is not a platform Kestiro knows", clip(f.Platform, 60))
		}
		platform = pl
	}
	if platform == "" {
		platform = Vendor
	}
	if f.Handle != "" {
		handle = f.Handle
	}
	p := &Program{Platform: platform, Handle: handle, Name: f.Name, URL: f.URL, SubmitURL: f.SubmitURL,
		Rules: Rules{Policy: f.Policy, PolicyURL: f.PolicyURL, SafeHarbour: strings.ToLower(f.SafeHarbour), SafeHarbourQuote: f.HarbourText, RatePerSecond: f.Rate, UserAgent: f.UserAgent,
			Automation: Rule{Answer: Answer(strings.ToLower(f.Automation)), Quote: f.AutoQuote}}}
	if f.HarbourText == "" {
		p.Rules.SafeHarbour = HarbourUnknown
	}
	for _, c := range f.Contacts {
		if x, ok := parseContact(c, "file"); ok {
			p.Contacts = append(p.Contacts, x)
		}
	}
	for _, v := range f.InScope {
		p.Scope = append(p.Scope, ScopeItem{Value: v, InScope: true})
	}
	for _, v := range f.OutOfScope {
		p.Scope = append(p.Scope, ScopeItem{Value: v})
	}
	return p, nil
}

func parseContact(v, source string) (Contact, bool) {
	v = strings.TrimSpace(v)
	low := strings.ToLower(v)
	switch {
	case strings.HasPrefix(low, "https://"):
		if u, err := url.Parse(v); err != nil || u.Host == "" || u.User != nil {
			return Contact{}, false
		}
		return Contact{Kind: "url", Value: v, Source: source}, true
	case strings.HasPrefix(low, "mailto:"):
		v = v[7:]
		v, _, _ = strings.Cut(v, "?")
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != strings.Trim(v, " <>") || strings.ContainsAny(a.Address, "\r\n ,;") {
		return Contact{}, false
	}
	return Contact{Kind: "email", Value: a.Address, Source: source}, true
}

// --- security.txt -----------------------------------------------------------------

// securityTxt is what RFC 9116 lets a file say.
type securityTxt struct {
	Contacts []Contact
	Policy   string
	Expires  time.Time
}

func parseSecurityTxt(body string) (*securityTxt, error) {
	t := &securityTxt{}
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "-----BEGIN PGP SIGNATURE-----") {
			break
		}
		name, v, ok := strings.Cut(strings.TrimPrefix(line, "- "), ":")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "contact":
			if c, ok := parseContact(v, "security.txt"); ok && len(t.Contacts) < 20 {
				t.Contacts = append(t.Contacts, c)
			}
		case "policy":
			if strings.HasPrefix(strings.ToLower(v), "https://") && t.Policy == "" {
				t.Policy = v
			}
		case "expires":
			if at, err := time.Parse(time.RFC3339, v); err == nil && t.Expires.IsZero() {
				t.Expires = at.UTC()
			}
		}
	}
	if len(t.Contacts) == 0 {
		return nil, core.Refused("the security.txt file names no contact")
	}
	return t, nil
}

// ImportSecurityTxt reads https://<host>/.well-known/security.txt, the file
// a vendor publishes for people who found a flaw. A person asks for it; the
// host has to have a public address.
func (s *Service) ImportSecurityTxt(ctx context.Context, host, by string) (*Program, error) {
	by, err := person(by)
	if err != nil {
		return nil, err
	}
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	p, err := s.fetchSecurityTxt(ctx, host)
	if err != nil {
		return nil, err
	}
	return s.upsertProgram(ctx, *p, by)
}

func (s *Service) fetchSecurityTxt(ctx context.Context, host string) (*Program, error) {
	t, err := assets.ParseTarget(host)
	if err != nil {
		return nil, core.Usage("%v", err)
	}
	name := strings.TrimSuffix(strings.ToLower(t.Host), ".")
	if name == "" || net.ParseIP(strings.Trim(name, "[]")) != nil || !strings.Contains(name, ".") {
		return nil, core.Usage("give the name of the vendor's website, for example example.com")
	}
	body, err := s.fetchPage(ctx, "https://"+name+"/.well-known/security.txt")
	if err != nil {
		return nil, err
	}
	st, err := parseSecurityTxt(body)
	if err != nil {
		return nil, err
	}
	p := &Program{Platform: Vendor, Handle: name, Name: name, URL: "https://" + name, Contacts: st.Contacts, Source: ImportPage, SourceRef: "https://" + name + "/.well-known/security.txt",
		State: ProgramActive, Rules: Rules{PolicyURL: st.Policy}}
	if !st.Expires.IsZero() {
		p.ExpiresAt = timePtr(st.Expires)
		if !s.now().Before(st.Expires) {
			return nil, core.Refused("the security.txt file of %s expired on %s, so its contacts may be wrong", name, st.Expires.Format("2 January 2006"))
		}
	}
	return p, nil
}

// fetchPage reads one public https page of a vendor. The address is looked
// up once, checked and then used, so a name cannot lead inside the network.
func (s *Service) fetchPage(ctx context.Context, addr string) (string, error) {
	hc := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		Proxy: nil, TLSClientConfig: s.tls(), TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, hostport string) (net.Conn, error) {
			h, port, err := net.SplitHostPort(hostport)
			if err != nil {
				return nil, err
			}
			ips, err := s.resolve(ctx, h)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if c := assets.ClassifyIP(ip); c != assets.ClassPublic {
					return nil, core.Refused("%s leads to %s", h, c.Label())
				}
			}
			dial := s.o.Dial
			if dial == nil {
				dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
			}
			return dial(ctx, network, net.JoinHostPort(ips[0].String(), port))
		}},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 || r.URL.Scheme != "https" || r.URL.User != nil {
				return errors.New("the page sends visitors somewhere Kestiro does not follow")
			}
			return nil
		}}
	defer hc.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	if err != nil {
		return "", fmt.Errorf("prepare the request: %w", err)
	}
	req.Header.Set("User-Agent", "Kestiro/"+core.Version+" (+https://kestiro.io/research)")
	resp, err := hc.Do(req)
	if err != nil {
		var ee *core.ExitError
		if errors.As(err, &ee) {
			return "", ee
		}
		return "", fmt.Errorf("read %s: %s", addr, redact.String(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", core.Refused("%s is not there (answer %d)", addr, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicy))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", addr, err)
	}
	return strings.ToValidUTF8(string(b), ""), nil
}

func (s *Service) tls() *tls.Config {
	if s.o.TLS != nil {
		return s.o.TLS.Clone()
	}
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// --- Reading again ------------------------------------------------------------------

// Sync reads a programme again. A file or a hand-written programme cannot be
// read again by Kestiro; the person says that it still holds with Recheck.
func (s *Service) Sync(ctx context.Context, id, by string) (*Program, error) {
	if err := s.needOn(ctx); err != nil {
		return nil, err
	}
	old, err := s.Program(ctx, id)
	if err != nil {
		return nil, err
	}
	var cur *Program
	switch old.Source {
	case ImportAPI:
		cur, err = s.fetchProgram(ctx, old.Platform, old.Handle)
	case ImportPage:
		if old.Platform != Vendor {
			return old, nil // a repository's policy is read with each copy
		}
		cur, err = s.fetchSecurityTxt(ctx, old.Handle)
	default:
		return nil, core.Usage("%s was not read over the network. Compare it with the programme page and say that it still holds", old.Name)
	}
	if err != nil {
		old.SyncError = oneLine(redact.String(err.Error()), 300)
		if serr := s.saveProgram(ctx, old); serr != nil {
			return nil, serr
		}
		_ = s.record(ctx, by, "programme_sync_failed", old.ID, map[string]any{"why": old.SyncError})
		return old, err
	}
	return s.upsertProgram(ctx, *cur, by)
}

// Recheck is a person saying that a programme Kestiro cannot read itself is
// still as written down here.
func (s *Service) Recheck(ctx context.Context, id, by string) (*Program, error) {
	return s.editProgram(ctx, id, by, "programme_rechecked", func(p *Program) error {
		if p.Source != ImportHand && p.Source != ImportFile {
			return core.Usage("%s is read over the network, so nobody has to vouch for it", p.Name)
		}
		p.SyncedAt, p.SyncError = timePtr(s.now()), ""
		return nil
	})
}

// SyncDue reads every programme whose scope is older than a day. It runs in
// the background and only reads.
func (s *Service) SyncDue(ctx context.Context) (synced int, err error) {
	if s.needOn(ctx) != nil {
		return 0, nil
	}
	ps, err := s.Programs(ctx)
	if err != nil {
		return 0, err
	}
	for _, p := range ps {
		if p.State == ProgramClosed || p.Source != ImportAPI && !(p.Source == ImportPage && p.Platform == Vendor) {
			continue
		}
		// A little early, so a programme in use does not lapse in between.
		if p.SyncedAt != nil && s.now().Sub(*p.SyncedAt) < SyncEvery-2*time.Hour {
			continue
		}
		if ctx.Err() != nil {
			return synced, ctx.Err()
		}
		if _, err := s.Sync(ctx, p.ID, requester); err != nil {
			s.logf("%s could not be read again: %v", p.Name, err)
			continue
		}
		synced++
	}
	return synced, nil
}
