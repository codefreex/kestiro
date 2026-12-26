// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package shield

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
)

// maxUnpacked bounds what one packed upload may grow to.
const maxUnpacked = 64 << 20

func gunzip(b []byte) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer z.Close()
	out, err := io.ReadAll(io.LimitReader(z, maxUnpacked+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxUnpacked {
		return nil, errors.New("the unpacked data is too large")
	}
	return out, nil
}

// An Application Load Balancer line, for example:
// https 2026-12-24T10:00:00.1Z app/x/1 203.0.113.9:4711 10.0.0.1:80 0 0 0 200 200 34 366 "GET https://x:443/ HTTP/1.1" "agent" ...
var reAWSLB = regexp.MustCompile(`^(?:https?|h2|grpcs|wss?) (\S+) \S+ (\S+):\d+ \S+ \S+ \S+ \S+ (\d{3}|-) \S+ \S+ \S+ "(\S+) (\S+)[^"]*" "([^"]*)"`)

func parseAWSLB(line string) (LogEntry, bool) {
	m := reAWSLB.FindStringSubmatch(line)
	if m == nil {
		return LogEntry{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, m[1])
	if err != nil {
		return LogEntry{}, false
	}
	e := LogEntry{Time: t.UTC(), ClientIP: strings.Trim(m[2], "[]"), Method: m[4], UserAgent: m[6]}
	e.Status, _ = strconv.Atoi(m[3])
	if u, err := url.Parse(m[5]); err == nil {
		e.Path, e.Query = u.Path, u.RawQuery
	} else {
		e.Path = m[5]
	}
	finishEntry(&e)
	return e, true
}

// parseLine reads one line of a log file and returns how many records in it
// could not be read.
func parseLine(line, format string) ([]LogEntry, int) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, 0
	}
	var e LogEntry
	var ok bool
	switch {
	case format == FormatCombined:
		e, ok = parseCombined(line)
	case format == FormatAWSLB:
		e, ok = parseAWSLB(line)
	default:
		var v any
		if json.Unmarshal([]byte(line), &v) != nil {
			return nil, 1
		}
		return entriesOf(v)
	}
	if !ok {
		return nil, 1
	}
	return []LogEntry{e}, 0
}

// parseText reads lines whose format is not known, as they arrive inside
// other formats.
func parseText(s string) ([]LogEntry, int) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		var v any
		if json.Unmarshal([]byte(s), &v) == nil {
			return entriesOf(v)
		}
	}
	var out []LogEntry
	bad := 0
	for _, l := range strings.Split(s, "\n") {
		if es, b := parseLine(l, detectFormat([]byte(l))); len(es) > 0 {
			out = append(out, es...)
		} else {
			bad += b
		}
	}
	return out, bad
}

// entriesOf reads any supported JSON document: OpenTelemetry exports, AWS
// CloudTrail files and EventBridge, SNS, Firehose and CloudWatch envelopes,
// Azure records, Google log entries and Pub/Sub messages, and plain objects.
func entriesOf(v any) (out []LogEntry, skipped int) {
	var walk func(v any, depth int)
	one := func(m map[string]any) {
		if e, ok := entryFromFlat(m); ok {
			out = append(out, e)
		} else {
			skipped++
		}
	}
	text := func(s string) {
		es, bad := parseText(s)
		out, skipped = append(out, es...), skipped+bad
	}
	packed := func(x any, depth int) {
		s, _ := x.(string)
		b, err := base64.StdEncoding.DecodeString(s)
		if err == nil && len(b) > 2 && b[0] == 0x1f && b[1] == 0x8b {
			b, err = gunzip(b)
		}
		if err != nil {
			skipped++
			return
		}
		var doc any
		if json.Unmarshal(b, &doc) == nil && depth < 6 {
			walk(doc, depth+1)
			return
		}
		text(string(b))
	}
	list := func(x any, depth int) {
		for _, r := range asSlice(x) {
			walk(r, depth+1)
		}
	}
	walk = func(v any, depth int) {
		if a, ok := v.([]any); ok && depth < 6 {
			list(a, depth)
			return
		}
		m, ok := v.(map[string]any)
		if !ok || depth > 6 {
			skipped++
			return
		}
		msg, _ := m["message"].(map[string]any)
		switch {
		case m["resourceLogs"] != nil || m["resourceSpans"] != nil:
			for _, r := range otlpRecords(m) {
				one(r)
			}
		case asSlice(m["Records"]) != nil: // CloudTrail file, S3 event
			list(m["Records"], depth)
		case m["requestId"] != nil && asSlice(m["records"]) != nil: // Firehose
			for _, r := range asSlice(m["records"]) {
				if rm, ok := r.(map[string]any); ok {
					packed(rm["data"], depth)
				}
			}
		case asSlice(m["records"]) != nil: // Azure
			list(m["records"], depth)
		case asSlice(m["logEvents"]) != nil: // CloudWatch
			for _, r := range asSlice(m["logEvents"]) {
				if rm, ok := r.(map[string]any); ok {
					s, _ := rm["message"].(string)
					text(s)
				}
			}
		case m["Type"] == "Notification" && m["Message"] != nil: // SNS
			s, _ := m["Message"].(string)
			text(s)
		case msg != nil && msg["data"] != nil && m["subscription"] != nil: // Pub/Sub
			packed(msg["data"], depth)
		case m["detail-type"] != nil && m["detail"] != nil: // EventBridge
			walk(m["detail"], depth+1)
		case m["eventType"] != nil && m["data"] != nil && m["topic"] != nil: // Event Grid
			walk(m["data"], depth+1)
		default:
			if s, ok := m["properties"].(string); ok {
				// Azure App Service sends its properties as text.
				var p map[string]any
				if json.Unmarshal([]byte(s), &p) == nil {
					m["properties"] = p
				}
			}
			if s, ok := m["textPayload"].(string); ok && m["httpRequest"] == nil {
				text(s)
				return
			}
			if p, ok := m["jsonPayload"].(map[string]any); ok && m["httpRequest"] == nil {
				if p["timestamp"] == nil && p["time"] == nil {
					p["timestamp"] = m["timestamp"]
				}
				m = p
			}
			one(flatten(m, ""))
		}
	}
	walk(v, 0)
	return out, skipped
}

// ---------------------------------------------------------------------------
// OpenTelemetry

func otlpValue(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	for _, k := range []string{"stringValue", "intValue", "doubleValue", "boolValue"} {
		if x, ok := m[k]; ok {
			return x
		}
	}
	if a, ok := m["arrayValue"].(map[string]any); ok {
		// Header attributes are lists; the first value is the one used.
		if l := asSlice(a["values"]); len(l) > 0 {
			return otlpValue(l[0])
		}
		return nil
	}
	return v
}

func otlpAttributes(into map[string]any, list any) {
	for _, a := range asSlice(list) {
		if am, ok := a.(map[string]any); ok {
			into[strings.ToLower(fmt.Sprint(am["key"]))] = otlpValue(am["value"])
		}
	}
}

// otlpRecords turns the log records and spans of an OTLP export into flat
// maps.
func otlpRecords(doc map[string]any) []map[string]any {
	var out []map[string]any
	each := func(resources, scopes, items string, fn func(rec, item map[string]any) bool) {
		for _, r := range asSlice(doc[resources]) {
			rm, _ := r.(map[string]any)
			res := map[string]any{}
			if x, ok := rm["resource"].(map[string]any); ok {
				otlpAttributes(res, x["attributes"])
			}
			for _, s := range asSlice(rm[scopes]) {
				sm, _ := s.(map[string]any)
				for _, i := range asSlice(sm[items]) {
					im, _ := i.(map[string]any)
					rec := make(map[string]any, len(res)+8)
					for k, v := range res {
						rec[k] = v
					}
					otlpAttributes(rec, im["attributes"])
					if fn(rec, im) {
						out = append(out, rec)
					}
				}
			}
		}
	}
	each("resourceLogs", "scopeLogs", "logRecords", func(rec, item map[string]any) bool {
		if s, ok := otlpValue(item["body"]).(string); ok {
			rec["body"] = s
			inner := map[string]any{}
			if json.Unmarshal([]byte(s), &inner) == nil {
				inner = flatten(inner, "")
			} else if e, ok := parseCombined(strings.TrimSpace(s)); ok {
				inner = map[string]any{"client_ip": e.ClientIP, "method": e.Method, "path": e.Path, "query": e.Query,
					"status": strconv.Itoa(e.Status), "user_agent": e.UserAgent, "user": e.User, "time": e.Time.Format(time.RFC3339Nano)}
			}
			for k, v := range inner {
				if _, exists := rec[k]; !exists {
					rec[k] = v
				}
			}
		}
		if n, ok := item["eventName"].(string); ok && n != "" {
			rec["event.name"] = n
		}
		for _, k := range []string{"timeUnixNano", "observedTimeUnixNano"} {
			if t := item[k]; t != nil && t != "0" && t != "" {
				rec["timeunixnano"] = t
				break
			}
		}
		return true
	})
	each("resourceSpans", "scopeSpans", "spans", func(rec, item map[string]any) bool {
		rec["timeunixnano"] = item["startTimeUnixNano"]
		if x := rec["http.request.header.x-kestiro-agent-id"]; x != nil {
			rec["kestiro.agent"] = x
		}
		switch fmt.Sprint(item["kind"]) {
		case "2", "SPAN_KIND_SERVER":
			return rec["http.request.method"] != nil || rec["http.method"] != nil
		case "3", "SPAN_KIND_CLIENT":
			rec["kestiro.outgoing"] = true
			return rec["url.full"] != nil || rec["http.url"] != nil || rec["server.address"] != nil || rec["net.peer.name"] != nil
		}
		return false // work inside the app is neither a request nor a call
	})
	return out
}

// proto reads protocol buffer messages without generated code. The field
// numbers below come from the OpenTelemetry protocol, whose numbers never
// change.
type proto struct {
	b   []byte
	bad bool
}

func (p *proto) next() (field int, wire byte, n uint64, data []byte, ok bool) {
	if p.bad || len(p.b) == 0 {
		return
	}
	tag, k := binary.Uvarint(p.b)
	if k <= 0 || tag>>3 == 0 || tag>>3 > 1<<29 {
		p.bad = true
		return
	}
	p.b = p.b[k:]
	field, wire = int(tag>>3), byte(tag&7)
	switch wire {
	case 0:
		n, k = binary.Uvarint(p.b)
		if k <= 0 {
			p.bad = true
			return
		}
		p.b = p.b[k:]
	case 1, 5:
		size := 8
		if wire == 5 {
			size = 4
		}
		if len(p.b) < size {
			p.bad = true
			return
		}
		if size == 8 {
			n = binary.LittleEndian.Uint64(p.b)
		} else {
			n = uint64(binary.LittleEndian.Uint32(p.b))
		}
		p.b = p.b[size:]
	case 2:
		size, k := binary.Uvarint(p.b)
		if k <= 0 || size > uint64(len(p.b)-k) {
			p.bad = true
			return
		}
		data, p.b = p.b[k:k+int(size)], p.b[k+int(size):]
	default:
		p.bad = true
		return
	}
	return field, wire, n, data, true
}

func protoValue(b []byte) (v map[string]any, ok bool) {
	p := proto{b: b}
	v = map[string]any{}
	for {
		f, w, n, data, more := p.next()
		if !more {
			return v, !p.bad
		}
		switch {
		case f == 1 && w == 2:
			v["stringValue"] = strings.ToValidUTF8(string(data), string(utf8.RuneError))
		case f == 2 && w == 0:
			v["boolValue"] = n != 0
		case f == 3 && w == 0:
			v["intValue"] = strconv.FormatInt(int64(n), 10)
		case f == 4 && w == 1:
			v["doubleValue"] = math.Float64frombits(n)
		case f == 5 && w == 2:
			q := proto{b: data}
			for {
				f, w, _, data, more := q.next()
				if !more {
					break
				}
				if f == 1 && w == 2 {
					if x, ok := protoValue(data); ok {
						v["arrayValue"] = map[string]any{"values": []any{x}}
					}
					break
				}
			}
		}
	}
}

func protoPair(b []byte) any {
	p := proto{b: b}
	kv := map[string]any{}
	for {
		f, w, _, data, more := p.next()
		if !more {
			return kv
		}
		if w != 2 {
			continue
		}
		if f == 1 {
			kv["key"] = string(data)
		} else if f == 2 {
			kv["value"], _ = protoValue(data)
		}
	}
}

// decodeOTLP turns a protocol buffer export into the JSON form.
func decodeOTLP(b []byte, traces bool) (map[string]any, error) {
	resources, scopes, items := "resourceLogs", "scopeLogs", "logRecords"
	if traces {
		resources, scopes, items = "resourceSpans", "scopeSpans", "spans"
	}
	bad := false
	// message calls fn for the length-delimited and number fields of b.
	message := func(b []byte, fn func(f int, w byte, n uint64, data []byte)) {
		p := proto{b: b}
		for {
			f, w, n, data, more := p.next()
			if !more {
				bad = bad || p.bad
				return
			}
			fn(f, w, n, data)
		}
	}
	item := func(b []byte) map[string]any {
		m := map[string]any{}
		var attrs []any
		message(b, func(f int, w byte, n uint64, data []byte) {
			switch {
			case traces && f == 6 && w == 0:
				m["kind"] = strconv.FormatUint(n, 10)
			case traces && f == 7 && w == 1:
				m["startTimeUnixNano"] = strconv.FormatUint(n, 10)
			case !traces && f == 1 && w == 1:
				m["timeUnixNano"] = strconv.FormatUint(n, 10)
			case !traces && f == 11 && w == 1:
				m["observedTimeUnixNano"] = strconv.FormatUint(n, 10)
			case !traces && f == 5 && w == 2:
				m["body"], _ = protoValue(data)
			case !traces && f == 12 && w == 2:
				m["eventName"] = string(data)
			case (traces && f == 9 || !traces && f == 6) && w == 2:
				attrs = append(attrs, protoPair(data))
			}
		})
		m["attributes"] = attrs
		return m
	}
	var out []any
	message(b, func(f int, w byte, _ uint64, data []byte) {
		if f != 1 || w != 2 {
			return
		}
		r := map[string]any{}
		var ss []any
		message(data, func(f int, w byte, _ uint64, data []byte) {
			switch {
			case f == 1 && w == 2:
				var attrs []any
				message(data, func(f int, w byte, _ uint64, data []byte) {
					if f == 1 && w == 2 {
						attrs = append(attrs, protoPair(data))
					}
				})
				r["resource"] = map[string]any{"attributes": attrs}
			case f == 2 && w == 2:
				var is []any
				message(data, func(f int, w byte, _ uint64, data []byte) {
					if f == 2 && w == 2 {
						is = append(is, item(data))
					}
				})
				ss = append(ss, map[string]any{items: is})
			}
		})
		r[scopes] = ss
		out = append(out, r)
	})
	if bad {
		return nil, errors.New("the message is not a complete OpenTelemetry export")
	}
	return map[string]any{resources: out}, nil
}

// ---------------------------------------------------------------------------
// Risky cloud changes

type cloudRule struct {
	id, title string
	severity  core.Severity
	actions   *regexp.Regexp
}

// cloudRules are changes in AWS, Azure and Google Cloud that intruders make
// to stay hidden or to come back.
var cloudRules = []cloudRule{
	{"cloud.audit_log_off", "Cloud audit log turned off", core.SevCritical, regexp.MustCompile(`(?i)^(StopLogging|DeleteTrail|DeleteFlowLogs|DeleteDetector|DisableSecurityHub|DeleteConfigurationRecorder|StopConfigurationRecorder|microsoft\.insights/(diagnosticSettings|activityLogAlerts)/delete|google\.logging\.v2\.ConfigServiceV2\.DeleteSink)$`)},
	{"cloud.new_key", "New long-lived cloud key", core.SevMedium, regexp.MustCompile(`(?i)^(CreateAccessKey|google\.iam\.admin\.v1\.CreateServiceAccountKey|Microsoft\.Storage/storageAccounts/regenerateKey/action|Add service principal credentials)`)},
	{"cloud.sign_in_protection_off", "Two-step sign-in removed from an account", core.SevHigh, regexp.MustCompile(`(?i)^(DeactivateMFADevice|DeleteVirtualMFADevice|Disable Strong Authentication|User deleted security info)`)},
	{"cloud.recovery_deleted", "Backup or key scheduled for deletion", core.SevHigh, regexp.MustCompile(`(?i)^(ScheduleKeyDeletion|DeleteBackupVault|DeleteRecoveryPoint|DeleteDBSnapshot|DeleteDBClusterSnapshot|Microsoft\.RecoveryServices/vaults/delete|google\.cloud\.kms\.v1\.KeyManagementService\.DestroyCryptoKeyVersion)$`)},
}

// cloud checks the audit log part of an entry.
func (a *LogAnalyzer) cloud(e LogEntry) {
	if e.Outgoing != "" {
		host := e.Outgoing
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Hostname()
		}
		if hostClass(host) == "metadata" {
			a.alert("metadata|"+host, e, "logs.metadata_access", "A program asked the cloud metadata service", core.SevHigh, CatSSRF,
				map[string]any{"address": clip(e.Outgoing, 200)})
		}
		return
	}
	if e.Action == "" || e.Success != nil && !*e.Success {
		return
	}
	for _, r := range cloudRules {
		if r.actions.MatchString(e.Action) {
			a.alert(r.id+"|"+e.User+"|"+e.Action, e, r.id, r.title, r.severity, CatAbuse, map[string]any{"action": e.Action, "service": e.Service})
		}
	}
	if strings.Contains(e.User, ":root") && e.Login {
		a.alert("root|"+e.ClientIP, e, "cloud.root_sign_in", "The cloud account's root user signed in", core.SevHigh, CatAbuse, map[string]any{})
	}
}
