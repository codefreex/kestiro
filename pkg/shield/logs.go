// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/core"
)

// LogEntry is one request or sign-in from a log, in a common shape.
type LogEntry struct {
	Time      time.Time
	ClientIP  string
	Method    string
	Path      string
	Query     string
	Status    int
	UserAgent string
	User      string
	// Login is true for a sign-in attempt; Success says how it went.
	Login   bool
	Success *bool
	Lat     *float64
	Lon     *float64
	Country string
	Line    int
	// Service and Action name the cloud call of an audit log entry.
	Service string
	Action  string
	// Outgoing is the address a traced program called itself.
	Outgoing string
	// Credential says which credential was used, never the credential.
	Credential *Credential
}

// Log formats.
const (
	FormatAuto       = "auto"
	FormatCombined   = "combined"   // Apache/Nginx combined or common log format
	FormatJSON       = "json"       // one JSON object per line
	FormatOTLP       = "otlp"       // OpenTelemetry logs and traces, OTLP JSON
	FormatCloudTrail = "cloudtrail" // AWS CloudTrail (Records array)
	FormatAWSLB      = "aws-lb"     // AWS Application Load Balancer access log
	FormatAzure      = "azure"      // Azure activity, sign-in and web logs
	FormatGoogle     = "google"     // Google Cloud log entries
)

// LogFormats are the formats a person can choose.
var LogFormats = []string{FormatAuto, FormatCombined, FormatJSON, FormatOTLP, FormatCloudTrail, FormatAWSLB, FormatAzure, FormatGoogle}

var reCombined = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?`)

var reLoginPath = regexp.MustCompile(`(?i)/(?:login|log-in|signin|sign-in|sign_in|session|sessions|auth|authenticate|oauth2?/token|token|wp-login\.php|user/login|users/sign_in|api/login|account/login|j_security_check)(?:$|[/?.])`)

// ParseLogs reads entries in the given format. Lines that cannot be read
// are counted in skipped.
func ParseLogs(r io.Reader, format string) (entries []LogEntry, skipped int, err error) {
	br := bufio.NewReaderSize(r, 1<<20)
	if format == "" || format == FormatAuto {
		peek, _ := br.Peek(4096)
		format = detectFormat(peek)
	}
	switch format {
	case FormatCombined, FormatJSON, FormatAWSLB:
		sc := bufio.NewScanner(br)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		n := 0
		for sc.Scan() {
			n++
			es, bad := parseLine(sc.Text(), format)
			skipped += bad
			for i := range es {
				es[i].Line = n
			}
			entries = append(entries, es...)
		}
		if err := sc.Err(); err != nil {
			return entries, skipped, fmt.Errorf("read log: %w", err)
		}
	case FormatOTLP, FormatCloudTrail, FormatAzure, FormatGoogle:
		dec := json.NewDecoder(br)
		n := 0
		for {
			var doc any
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) && n > 0 {
				break
			}
			if err != nil {
				if n > 0 {
					skipped++
					break
				}
				return nil, 0, fmt.Errorf("read %s log: %w", format, err)
			}
			es, bad := entriesOf(doc)
			skipped += bad
			for i := range es {
				n++
				es[i].Line = n
			}
			entries = append(entries, es...)
			n = max(n, 1)
		}
	default:
		return nil, 0, fmt.Errorf("unknown log format %q (use %s)", format, strings.Join(LogFormats, ", "))
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Time.Before(entries[j].Time) })
	return entries, skipped, nil
}

func detectFormat(peek []byte) string {
	t := bytes.TrimSpace(peek)
	switch {
	case bytes.Contains(t, []byte(`"resourceLogs"`)), bytes.Contains(t, []byte(`"resourceSpans"`)):
		return FormatOTLP
	case bytes.HasPrefix(t, []byte("{")) && bytes.Contains(t[:min(len(t), 200)], []byte(`"Records"`)):
		return FormatCloudTrail
	case bytes.HasPrefix(t, []byte("{")) && bytes.Contains(t[:min(len(t), 200)], []byte(`"records"`)):
		return FormatAzure
	case bytes.HasPrefix(t, []byte("[")):
		return FormatGoogle // an array of entries, as gcloud logging read prints it
	case bytes.HasPrefix(t, []byte("{")):
		line, _, more := bytes.Cut(t, []byte("\n"))
		if more && !json.Valid(line) {
			return FormatGoogle // one entry over many lines
		}
		return FormatJSON
	case reAWSLB.Match(t):
		return FormatAWSLB
	}
	return FormatCombined
}

func parseCombined(line string) (LogEntry, bool) {
	m := reCombined.FindStringSubmatch(line)
	if m == nil {
		return LogEntry{}, false
	}
	ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
	if err != nil {
		return LogEntry{}, false
	}
	e := LogEntry{Time: ts, ClientIP: m[1], Method: m[4], UserAgent: m[9]}
	if m[2] != "-" {
		e.User = m[2]
	}
	e.Status, _ = strconv.Atoi(m[6])
	if u, err := url.ParseRequestURI(m[5]); err == nil {
		e.Path, e.Query = u.Path, u.RawQuery
	} else {
		e.Path = m[5]
	}
	finishEntry(&e)
	return e, true
}

func finishEntry(e *LogEntry) {
	if !e.Login && reLoginPath.MatchString(e.Path) && (e.Method == "POST" || e.Method == "") {
		e.Login = true
	}
	if e.Login && e.Success == nil && e.Status > 0 {
		ok := e.Status < 400
		e.Success = &ok
	}
}

func flatten(m map[string]any, prefix string) map[string]any {
	out := map[string]any{}
	var walk func(v any, p string)
	walk = func(v any, p string) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				key := k
				if p != "" {
					key = p + "." + k
				}
				walk(x, key)
			}
		default:
			out[strings.ToLower(p)] = v
		}
	}
	walk(m, prefix)
	return out
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func pickStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				if t != "" {
					return t
				}
			case float64:
				return strconv.FormatFloat(t, 'f', -1, 64)
			case bool:
				return strconv.FormatBool(t)
			}
		}
	}
	return ""
}

func pickFloat(m map[string]any, keys ...string) *float64 {
	for _, k := range keys {
		switch t := m[k].(type) {
		case float64:
			return &t
		case string:
			if f, err := strconv.ParseFloat(t, 64); err == nil {
				return &f
			}
		}
	}
	return nil
}

func parseAnyTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		switch {
		case n > 1e17:
			return time.Unix(0, n).UTC(), true
		case n > 1e14:
			return time.UnixMicro(n).UTC(), true
		case n > 1e11:
			return time.UnixMilli(n).UTC(), true
		default:
			return time.Unix(n, 0).UTC(), true
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true
	}
	for _, l := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "02/Jan/2006:15:04:05 -0700"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// entryFromFlat reads common field names from JSON logs, OpenTelemetry
// semantic conventions and CloudTrail.
func entryFromFlat(m map[string]any) (LogEntry, bool) {
	var e LogEntry
	ts, ok := parseAnyTime(pickStr(m, "time", "timestamp", "ts", "@timestamp", "timeunixnano", "eventtime", "date", "datetime", "time_local", "createddatetime"))
	if !ok {
		return e, false
	}
	e.Time = ts
	e.ClientIP = pickStr(m, "client.address", "client_ip", "clientip", "remote_addr", "remote_ip", "ip", "src_ip",
		"source.ip", "client.ip", "sourceipaddress", "network.client.ip", "http.client_ip", "x_forwarded_for",
		"properties.ipaddress", "calleripaddress", "properties.clientip", "properties.cip", "httprequest.remoteip", "protopayload.requestmetadata.callerip")
	if e.ClientIP == "" {
		// Many OpenTelemetry libraries report only the direct neighbour. A
		// private one is usually the customer's own load balancer, and
		// everybody's requests would count against it.
		if a, err := netip.ParseAddr(pickStr(m, "network.peer.address", "net.sock.peer.addr", "net.peer.ip")); err == nil && !a.Unmap().IsPrivate() && !a.IsLoopback() {
			e.ClientIP = a.Unmap().String()
		}
	}
	e.Method = strings.ToUpper(pickStr(m, "http.request.method", "http.method", "method", "request_method", "http_method", "verb",
		"httprequest.requestmethod", "properties.httpmethod", "properties.csmethod"))
	rawURL := pickStr(m, "url.path", "http.target", "path", "uri", "request_uri", "url", "url.full", "http.url", "request",
		"httprequest.requesturl", "properties.requesturi", "properties.csuristem")
	if strings.Contains(rawURL, " ") { // "GET /path HTTP/1.1"
		f := strings.Fields(rawURL)
		if len(f) >= 2 {
			if e.Method == "" {
				e.Method = strings.ToUpper(f[0])
			}
			rawURL = f[1]
		}
	}
	if rawURL != "" {
		if u, err := url.Parse(rawURL); err == nil {
			e.Path, e.Query = u.Path, u.RawQuery
		} else {
			e.Path = rawURL
		}
	}
	if q := pickStr(m, "url.query", "query", "query_string", "args", "properties.csuriquery"); q != "" && e.Query == "" {
		e.Query = strings.TrimPrefix(q, "?")
	}
	e.Status, _ = strconv.Atoi(pickStr(m, "http.response.status_code", "http.status_code", "status", "status_code", "response_status", "response.status",
		"httprequest.status", "properties.httpstatuscode", "properties.scstatus"))
	e.UserAgent = pickStr(m, "user_agent.original", "http.user_agent", "user_agent", "useragent", "http_user_agent", "ua",
		"httprequest.useragent", "properties.useragent", "protopayload.requestmetadata.callersupplieduseragent")
	e.User = pickStr(m, "enduser.id", "user.name", "user.id", "user", "username", "user_name", "login", "email",
		"useridentity.username", "useridentity.arn", "actor", "subject",
		"properties.userprincipalname", "protopayload.authenticationinfo.principalemail", "caller", "properties.csusername")
	if e.User == "-" {
		e.User = ""
	}
	e.Country = pickStr(m, "client.geo.country_iso_code", "geo.country_iso_code", "geo.country", "country", "country_code", "properties.location.countryorregion")
	e.Lat = pickFloat(m, "client.geo.location.lat", "geo.location.lat", "geo.lat", "lat", "latitude", "properties.location.geocoordinates.latitude")
	e.Lon = pickFloat(m, "client.geo.location.lon", "geo.location.lon", "geo.lon", "lon", "lng", "longitude", "properties.location.geocoordinates.longitude")

	event := strings.ToLower(pickStr(m, "event", "event.name", "event.action", "eventname", "action", "message_type",
		"protopayload.methodname", "operationname"))
	outcome := strings.ToLower(pickStr(m, "event.outcome", "outcome", "result", "success", "responseelements.consolelogin", "login.result", "auth.result"))
	if strings.Contains(strings.ToLower(pickStr(m, "category")), "signinlogs") {
		// Microsoft Entra ID: result 0 is a sign-in, everything else failed.
		e.Login = true
		outcome = "failure"
		if pickStr(m, "resulttype", "properties.status.errorcode") == "0" {
			outcome = "success"
		}
	}
	if c := pickStr(m, "protopayload.status.code"); c != "" && c != "0" && outcome == "" {
		outcome = "failure"
	}
	e.Service = pickStr(m, "eventsource", "protopayload.servicename", "resourceprovidername")
	e.Action = pickStr(m, "eventname", "protopayload.methodname", "operationname")
	if k := pickStr(m, "useridentity.accesskeyid", "protopayload.authenticationinfo.serviceaccountkeyname"); k != "" {
		e.Credential = &Credential{Kind: "access_key", Fingerprint: fingerprint(k), Subject: e.User}
	}
	if m["kestiro.outgoing"] == true {
		e.Outgoing = pickStr(m, "url.full", "http.url", "server.address", "net.peer.name")
		e.Path, e.Query, e.Login = "", "", false
	}
	if strings.Contains(event, "login") || strings.Contains(event, "signin") || strings.Contains(event, "sign_in") ||
		strings.Contains(event, "authenticat") || event == "consolelogin" {
		e.Login = true
	}
	if outcome != "" {
		ok := outcome == "success" || outcome == "true" || outcome == "succeeded" || outcome == "ok" || outcome == "allowed"
		fail := outcome == "failure" || outcome == "false" || outcome == "failed" || outcome == "denied" || outcome == "error"
		if ok || fail {
			e.Success = &ok
		}
	}
	if code := pickStr(m, "errorcode", "error.code"); code != "" && e.Success == nil {
		f := false
		e.Success = &f
	}
	if e.Path == "" && !e.Login && e.ClientIP == "" && e.Outgoing == "" && e.Action == "" {
		return e, false
	}
	finishEntry(&e)
	return e, true
}

// ---------------------------------------------------------------------------
// Detections

// LogThresholds tune the log detections.
type LogThresholds struct {
	BruteForceFails  int           // failed sign-ins from one address
	BruteForceWindow time.Duration //
	StuffingUsers    int           // distinct accounts failing from one address
	StuffingWindow   time.Duration //
	DistributedUsers int           // distinct accounts failing across addresses
	DistributedIPs   int           //
	ScrapeRequests   int           // requests from one address
	ScrapeWindow     time.Duration //
	ScrapePaths      int           // distinct successful paths from one address
	Enum404s         int           // not-found answers to one address
	EnumIDs          int           // distinct numeric ids on one route from one address
	EnumWindow       time.Duration //
	TravelKmh        float64       // speed above which travel is impossible
	TravelMinKm      float64       // ignore short hops (address geolocation is rough)
}

// DefaultLogThresholds are conservative so normal traffic stays quiet.
func DefaultLogThresholds() LogThresholds {
	return LogThresholds{
		BruteForceFails: 10, BruteForceWindow: 5 * time.Minute,
		StuffingUsers: 5, StuffingWindow: 10 * time.Minute,
		DistributedUsers: 20, DistributedIPs: 10,
		ScrapeRequests: 300, ScrapeWindow: time.Minute, ScrapePaths: 150,
		Enum404s: 30, EnumIDs: 25, EnumWindow: 5 * time.Minute,
		TravelKmh: 1000, TravelMinKm: 500,
	}
}

type window struct {
	times []time.Time
}

func (w *window) add(t time.Time, span time.Duration) int {
	w.times = append(w.times, t)
	if len(w.times) > 10000 {
		w.times = append([]time.Time(nil), w.times[5000:]...)
	}
	cut := 0
	for cut < len(w.times) && t.Sub(w.times[cut]) > span {
		cut++
	}
	w.times = w.times[cut:]
	return len(w.times)
}

type keyedTimes struct {
	at   map[string]time.Time
	last time.Time
}

func (k *keyedTimes) add(key string, t time.Time, span time.Duration) int {
	if k.at == nil {
		k.at = map[string]time.Time{}
	}
	k.last = t
	if _, known := k.at[key]; !known && len(k.at) >= 2000 {
		return len(k.at) // far over every threshold already
	}
	k.at[key] = t
	n := 0
	for kk, v := range k.at {
		if t.Sub(v) > span {
			delete(k.at, kk)
			continue
		}
		n++
	}
	return n
}

// idTemplate replaces the first numeric path segment with {id}.
func idTemplate(path string) (tpl, id string, ok bool) {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if seg == "" || len(seg) > 12 || strings.Trim(seg, "0123456789") != "" {
			continue
		}
		segs[i] = "{id}"
		return strings.Join(segs, "/"), seg, true
	}
	return "", "", false
}

func haversineKm(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371.0
	rad := math.Pi / 180
	dlat, dlon := (lat2-lat1)*rad, (lon2-lon1)*rad
	a := math.Sin(dlat/2)*math.Sin(dlat/2) + math.Cos(lat1*rad)*math.Cos(lat2*rad)*math.Sin(dlon/2)*math.Sin(dlon/2)
	return 2 * r * math.Asin(math.Sqrt(a))
}

// LogAnalyzer looks for abuse in a stream of log entries: brute force,
// credential stuffing, scraping, enumeration, impossible travel, attacks in
// requested addresses and risky cloud changes (MON-006).
type LogAnalyzer struct {
	// Again is how long the same detection stays quiet. Zero reports it once.
	Again time.Duration

	th           LogThresholds
	out          []Event
	once         map[string]time.Time
	fails        map[string]*window
	failUsers    map[string]*keyedTimes
	allFailUsers keyedTimes
	allFailIPs   keyedTimes
	reqs         map[string]*window
	paths        map[string]*keyedTimes
	nf           map[string]*window
	ids          map[string]*keyedTimes
	lastSeen     map[string]seenAt
	added        int
}

type seenAt struct {
	t        time.Time
	lat, lon float64
	country  string
	ip       string
}

// NewLogAnalyzer returns an analyzer with nothing seen yet.
func NewLogAnalyzer(th LogThresholds) *LogAnalyzer {
	return &LogAnalyzer{th: th, once: map[string]time.Time{}, fails: map[string]*window{}, failUsers: map[string]*keyedTimes{},
		reqs: map[string]*window{}, paths: map[string]*keyedTimes{}, nf: map[string]*window{}, ids: map[string]*keyedTimes{}, lastSeen: map[string]seenAt{}}
}

// AnalyzeLogs runs the detections over time-ordered entries and returns one
// alert event per finding.
func AnalyzeLogs(entries []LogEntry, th LogThresholds) []Event {
	a := NewLogAnalyzer(th)
	var out []Event
	for _, e := range entries {
		out = append(out, a.Add(e)...)
	}
	return out
}

func (a *LogAnalyzer) alert(key string, e LogEntry, rule, title string, sev core.Severity, cat Category, detail map[string]any) {
	if t, ok := a.once[key]; ok && (a.Again == 0 || e.Time.Sub(t) < a.Again) {
		return
	}
	a.once[key] = e.Time
	if e.Line > 0 {
		detail["line"] = e.Line
	}
	ev := Event{At: e.Time, Source: SourceLog, Category: cat, RuleID: rule, Title: title,
		Severity: sev, Action: ActionAlert, Method: e.Method, Path: e.Path, ClientIP: e.ClientIP,
		UserAgent: e.UserAgent, Detail: detail}
	id := identify("", e.UserAgent, false, nil, e.Credential)
	if e.User != "" && id.Kind == ActorUnknown && e.Login {
		id.Kind, id.Basis = ActorHuman, "The log names the account that signed in."
	}
	id.apply(&ev)
	if e.User != "" {
		ev.Detail["user"] = account(e.User)
	}
	a.out = append(a.out, ev)
}

// sweepEvery and keepKeys bound what the analyzer remembers: a stream never
// ends, and an attacker can invent any number of addresses and accounts.
const (
	sweepEvery = 20000
	keepKeys   = 50000
)

func (a *LogAnalyzer) sweep(now time.Time) {
	old := now.Add(-15 * time.Minute)
	last := func(ts []time.Time) time.Time {
		if len(ts) == 0 {
			return time.Time{}
		}
		return ts[len(ts)-1]
	}
	for _, m := range []map[string]*window{a.fails, a.reqs, a.nf} {
		for k, w := range m {
			if last(w.times).Before(old) || len(m) > keepKeys {
				delete(m, k)
			}
		}
	}
	for _, m := range []map[string]*keyedTimes{a.failUsers, a.paths, a.ids} {
		for k, w := range m {
			if w.last.Before(old) || len(m) > keepKeys {
				delete(m, k)
			}
		}
	}
	for k, x := range a.lastSeen {
		if now.Sub(x.t) > 48*time.Hour || len(a.lastSeen) > keepKeys {
			delete(a.lastSeen, k)
		}
	}
	for k, t := range a.once {
		if a.Again > 0 && now.Sub(t) > a.Again || len(a.once) > keepKeys {
			delete(a.once, k)
		}
	}
}

// Add looks at one entry and returns what it completes. Entries should
// arrive roughly in time order.
func (a *LogAnalyzer) Add(e LogEntry) []Event {
	a.out = nil
	if a.added++; a.added%sweepEvery == 0 {
		a.sweep(e.Time)
	}
	a.cloud(e)
	ip := e.ClientIP
	// Attack shapes in the logged URL.
	if e.Path != "" || e.Query != "" {
		var ins []Input
		ins = append(ins, Input{Where: "path", Value: e.Path})
		if q, err := url.ParseQuery(e.Query); err == nil {
			for k, vs := range q {
				for _, v := range vs {
					ins = append(ins, Input{Where: "query", Name: k, Value: v})
				}
			}
		}
		if e.UserAgent != "" {
			ins = append(ins, Input{Where: "header", Name: "user-agent", Value: e.UserAgent})
		}
		for _, h := range Scan(ins, nil) {
			key := h.RuleID + "|" + ip + "|" + e.Path
			a.alert(key, e, h.RuleID, h.Title+" (seen in logs)", h.Severity, h.Category,
				map[string]any{"status": e.Status, "param": h.Name, "sample": h.Sample})
		}
	}
	if ip != "" {
		if a.reqs[ip] == nil {
			a.reqs[ip] = &window{}
		}
		if n := a.reqs[ip].add(e.Time, a.th.ScrapeWindow); n >= a.th.ScrapeRequests {
			a.alert("scrape-rate|"+ip, e, "logs.scraping", "Scraping: very high request rate from one address",
				core.SevMedium, CatAbuse, map[string]any{"requests": n, "window_seconds": a.th.ScrapeWindow.Seconds()})
		}
		if e.Status >= 200 && e.Status < 300 {
			if a.paths[ip] == nil {
				a.paths[ip] = &keyedTimes{}
			}
			if n := a.paths[ip].add(e.Path, e.Time, 5*time.Minute); n >= a.th.ScrapePaths {
				a.alert("scrape-a.paths|"+ip, e, "logs.scraping", "Scraping: one address read many different pages",
					core.SevMedium, CatAbuse, map[string]any{"distinct_paths": n})
			}
		}
		if e.Status == 404 {
			if a.nf[ip] == nil {
				a.nf[ip] = &window{}
			}
			if n := a.nf[ip].add(e.Time, a.th.EnumWindow); n >= a.th.Enum404s {
				a.alert("enum-404|"+ip, e, "logs.enumeration", "Enumeration: many not-found pages from one address",
					core.SevMedium, CatAbuse, map[string]any{"not_found": n})
			}
		}
		if tpl, id, ok := idTemplate(e.Path); ok && e.Status > 0 {
			k := ip + "|" + tpl
			if a.ids[k] == nil {
				a.ids[k] = &keyedTimes{}
			}
			if n := a.ids[k].add(id, e.Time, a.th.EnumWindow); n >= a.th.EnumIDs {
				a.alert("enum-id|"+k, e, "logs.id_enumeration", "Enumeration: one address walked through record numbers on "+tpl,
					core.SevHigh, CatAbuse, map[string]any{"distinct_ids": n, "route": tpl})
			}
		}
	}
	if e.Login && e.Success != nil && !*e.Success {
		if ip != "" {
			if a.fails[ip] == nil {
				a.fails[ip] = &window{}
			}
			if n := a.fails[ip].add(e.Time, a.th.BruteForceWindow); n >= a.th.BruteForceFails {
				a.alert("brute|"+ip, e, "logs.brute_force", "Brute force: many failed sign-ins from one address",
					core.SevHigh, CatAbuse, map[string]any{"failed_sign_ins": n})
			}
			if e.User != "" {
				if a.failUsers[ip] == nil {
					a.failUsers[ip] = &keyedTimes{}
				}
				if n := a.failUsers[ip].add(e.User, e.Time, a.th.StuffingWindow); n >= a.th.StuffingUsers {
					a.alert("stuff|"+ip, e, "logs.credential_stuffing", "Credential stuffing: one address tried many accounts",
						core.SevHigh, CatAbuse, map[string]any{"accounts": n})
				}
			}
		}
		if e.User != "" {
			nu := a.allFailUsers.add(e.User, e.Time, a.th.StuffingWindow)
			ni := a.allFailIPs.add(ip, e.Time, a.th.StuffingWindow)
			if nu >= a.th.DistributedUsers && ni >= a.th.DistributedIPs {
				a.alert("stuff-dist|"+e.Time.Truncate(a.th.StuffingWindow).String(), e, "logs.credential_stuffing",
					"Credential stuffing: many accounts failing from many addresses", core.SevHigh, CatAbuse,
					map[string]any{"accounts": nu, "addresses": ni})
			}
		}
	}
	if e.User != "" && (e.Login && e.Success != nil && *e.Success || !e.Login) && (e.Lat != nil && e.Lon != nil || e.Country != "") {
		cur := seenAt{t: e.Time, country: e.Country, ip: ip}
		if e.Lat != nil && e.Lon != nil {
			cur.lat, cur.lon = *e.Lat, *e.Lon
		}
		if prev, ok := a.lastSeen[e.User]; ok {
			hours := e.Time.Sub(prev.t).Hours()
			if e.Lat != nil && e.Lon != nil && (prev.lat != 0 || prev.lon != 0) {
				km := haversineKm(prev.lat, prev.lon, cur.lat, cur.lon)
				if km >= a.th.TravelMinKm && (hours <= 0 || km/hours > a.th.TravelKmh) {
					a.alert("travel|"+e.User+"|"+e.Time.String(), e, "logs.impossible_travel",
						"Impossible travel: the same account signed in from places too far apart",
						core.SevHigh, CatAbuse, map[string]any{"user": account(e.User), "km": math.Round(km),
							"minutes": math.Round(hours * 60), "from_ip": prev.ip})
				}
			} else if e.Country != "" && prev.country != "" && e.Country != prev.country && hours <= 1.0/6 {
				a.alert("travel|"+e.User+"|"+e.Time.String(), e, "logs.impossible_travel",
					"Impossible travel: the same account used from two countries within minutes",
					core.SevHigh, CatAbuse, map[string]any{"user": account(e.User), "from_country": prev.country,
						"to_country": e.Country, "minutes": math.Round(hours * 60)})
			}
		}
		a.lastSeen[e.User] = cur
	}
	return a.out
}

// ErrNoEntries is returned when a log had nothing readable.
var ErrNoEntries = errors.New("no log entries could be read")
