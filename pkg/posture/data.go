// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/redact"
)

// Limits of the search for personal data. It looks at samples: enough to say
// what kind of data a place holds, never a copy of it.
const (
	sampleObjects   = 20        // files per bucket
	sampleAll       = 400       // files per account
	sampleBytes     = 256 << 10 // read from the start of each file
	sampleTotal     = 64 << 20  // read per account
	sampleRows      = 200       // rows per table
	sampleTime      = 10 * time.Minute
	wideAccess      = 10 // more readers than this are reported
	maxDataPerPlace = 40
)

// Kinds of sensitive data, as people name them.
var dataKinds = map[string]string{
	"email": "email addresses", "phone": "phone numbers", "name": "names of people", "national_id": "national identity numbers", "bank_account": "bank accounts",
	"card_number": "card numbers", "birth_date": "dates of birth", "address": "home addresses", "health": "health data", "salary": "pay", "password": "passwords in clear text", "secret": "keys and tokens",
}

// DataLabel is the name of a kind of sensitive data.
func DataLabel(kind string) string {
	return orElse(dataKinds[kind], strings.ReplaceAll(kind, "_", " "))
}

// DataHit says that a place holds a kind of sensitive data. Nothing of the
// data is kept but a masked example.
type DataHit struct {
	Resource string `json:"resource"`
	Kind     string `json:"kind"`
	// Place is a column of a table, or a file.
	Place string `json:"place"`
	// Matches of Sampled rows or files looked at.
	Matches   int       `json:"matches"`
	Sampled   int       `json:"sampled"`
	Example   string    `json:"example"`
	CheckedAt time.Time `json:"checked_at"`
}

// columnKinds tell what a column holds from its name. Values are still looked
// at: an empty column is not reported.
var columnKinds = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`(^|_)(e?mail|email_?address)$`), "email"},
	{regexp.MustCompile(`(^|_)(ssn|social_security(_number)?|national_id(_number)?|passport(_number|_no)?|tax_id|personal_id|cpf|aadhaar|nino|steuer_?id)$`), "national_id"},
	{regexp.MustCompile(`(^|_)(iban|bank_account(_number)?|account_iban|routing_number)$`), "bank_account"},
	{regexp.MustCompile(`(^|_)(card_?number|pan|cc_?number|credit_card)$`), "card_number"},
	{regexp.MustCompile(`(^|_)(phone|mobile|phone_?number|tel|telephone|cell)$`), "phone"},
	{regexp.MustCompile(`^(first_?name|last_?name|full_?name|given_?name|family_?name|surname|customer_name|patient_name|contact_name|birth_name)$`), "name"},
	{regexp.MustCompile(`(^|_)(dob|date_of_birth|birth_?date|birthday|geburtsdatum)$`), "birth_date"},
	{regexp.MustCompile(`(^|_)(street|street_address|home_address|address_line_?1?|postal_address|address1)$`), "address"},
	{regexp.MustCompile(`(^|_)(diagnosis|medical_(history|notes|record)|blood_type|icd_?10|medication|allerg(y|ies)|disability)$`), "health"},
	{regexp.MustCompile(`(^|_)(salary|wage|annual_income|base_pay)$`), "salary"},
	{regexp.MustCompile(`(^|_)(password|passwd|pwd|passphrase)$`), "password"},
	{regexp.MustCompile(`(^|_)(api_?key|access_?token|refresh_?token|secret(_key)?|private_key|client_secret|auth_?token|bearer_?token)$`), "secret"},
}

var camel = regexp.MustCompile(`([a-z0-9])([A-Z])`)

func columnKind(name string) string {
	n := strings.ToLower(camel.ReplaceAllString(strings.TrimSpace(name), "${1}_${2}"))
	n = strings.NewReplacer(" ", "_", "-", "_", ".", "_").Replace(n)
	for _, c := range columnKinds {
		if c.re.MatchString(n) {
			return c.kind
		}
	}
	return ""
}

// hashed finds passwords that were made unreadable, as they should be.
var hashed = regexp.MustCompile(`^(\$(2[abxy]?|argon2(id?|d)|5|6|1|y|scrypt|pbkdf2[^$]*|apr1)\$|pbkdf2[_:]|scrypt[:$]|sha(256|512)[:$]|\{(SSHA|bcrypt|argon2)|SCRAM-SHA|bcrypt|[0-9a-f]{32,128}$|\*[0-9A-F]{40}$)`)

func fits(kind, v string) bool {
	v = strings.TrimSpace(v)
	switch kind {
	case "email":
		return strings.Contains(v, "@")
	case "phone":
		n := 0
		for _, r := range v {
			if r >= '0' && r <= '9' {
				n++
			}
		}
		return n >= 7 && n <= 15
	case "card_number":
		return len(redact.Find(v, redact.Options{})) > 0
	case "national_id", "bank_account":
		return len(v) >= 6 && strings.ContainsAny(v, "0123456789")
	case "password":
		return len(v) >= 4 && !hashed.MatchString(v) && !masked(v)
	case "secret":
		return len(v) >= 12 && !hashed.MatchString(v) && !masked(v) && !strings.Contains(v, " ")
	case "salary":
		return strings.ContainsAny(v, "123456789")
	case "birth_date":
		return strings.Count(v, "-") >= 2 || strings.Count(v, ".") >= 2 || strings.Count(v, "/") >= 2
	}
	return len(v) >= 2
}

func masked(v string) bool {
	return strings.Trim(v, "*xX•.") == "" || strings.HasPrefix(v, "enc:") || strings.HasPrefix(v, "vault:") || strings.HasPrefix(v, "ENC[") || strings.HasPrefix(v, "\\x")
}

// textKinds maps what the redactor finds to a kind of data.
func textKind(k redact.Kind) string {
	if k.Secret() {
		return "secret"
	}
	switch k {
	case redact.KindEmail:
		return "email"
	case redact.KindCard:
		return "card_number"
	case redact.KindPhone:
		return "phone"
	case redact.KindName:
		return "name"
	case redact.KindNationalID:
		return "national_id"
	case redact.KindBank:
		return "bank_account"
	}
	return ""
}

// mask keeps the shape of a value and hides the value.
func mask(kind, v string) string {
	v = strings.Join(strings.Fields(v), " ")
	switch kind {
	case "email":
		l, d, ok := strings.Cut(v, "@")
		if !ok || l == "" || d == "" {
			break
		}
		tld := d[strings.LastIndex(d, ".")+1:]
		return firstRune(l) + "***@" + firstRune(d) + "***." + tld
	case "card_number":
		return "**** **** **** ****"
	case "secret", "password":
		return "****"
	case "health", "salary", "birth_date":
		return "***"
	}
	if utf8.RuneCountInString(v) < 4 {
		return "***"
	}
	return firstRune(v) + "***"
}

func firstRune(s string) string {
	r, _ := utf8.DecodeRuneInString(s)
	return string(r)
}

// tally counts what is found in one place.
type tally struct {
	hits    map[string]*DataHit // place and kind
	seen    map[string]map[string]bool
	sampled map[string]int
}

func newTally() *tally {
	return &tally{hits: map[string]*DataHit{}, seen: map[string]map[string]bool{}, sampled: map[string]int{}}
}

func (t *tally) add(place, kind, value string) {
	k := place + "\x00" + kind
	h := t.hits[k]
	if h == nil {
		h = &DataHit{Place: place, Kind: kind, Example: mask(kind, value)}
		t.hits[k], t.seen[k] = h, map[string]bool{}
	}
	// Counted once per value, so that one address in every row is one.
	if len(t.seen[k]) < 10000 && !t.seen[k][value] {
		t.seen[k][value] = true
		h.Matches++
	}
}

// cell looks at one value of a column.
func (t *tally) cell(place, column, v string) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64<<10 {
		return
	}
	named := columnKind(column)
	if named != "" && fits(named, v) {
		t.add(place, named, v)
		if named != "password" && named != "secret" {
			return
		}
		return
	}
	for _, m := range redact.Find(v, redact.Options{Personal: true}) {
		k := textKind(m.Kind)
		if k == "" || k == "name" { // names need a column that says so
			continue
		}
		t.add(place, k, v[m.Start:m.End])
	}
}

// strong kinds count from the first match; the others can be chance or a
// contact address, and need a few.
func enough(h *DataHit, table bool) bool {
	switch h.Kind {
	case "secret", "password", "national_id", "bank_account", "health":
		return h.Matches >= 1
	case "card_number":
		return h.Matches >= 2 || table && columnKind(h.Place) == "card_number"
	}
	return h.Matches >= 3 || table && h.Sampled > 0 && h.Matches*2 >= h.Sampled
}

func (t *tally) result(resource string, table bool, now time.Time) []DataHit {
	var out []DataHit
	for _, h := range t.hits {
		h.Resource, h.CheckedAt = resource, now
		h.Sampled = t.sampled[h.Place]
		if enough(h, table) {
			out = append(out, *h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Place != out[j].Place {
			return out[i].Place < out[j].Place
		}
		return out[i].Kind < out[j].Kind
	})
	if len(out) > maxDataPerPlace {
		out = out[:maxDataPerPlace]
	}
	return out
}

// file looks at the start of one stored file.
func (t *tally) file(name string, b []byte) {
	if strings.HasSuffix(strings.ToLower(name), ".gz") {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return
		}
		b, _ = io.ReadAll(io.LimitReader(zr, 1<<20)) // the end is cut off, which is an error here
		name = name[:len(name)-3]
	}
	if bytes.IndexByte(b[:min(len(b), 8<<10)], 0) >= 0 {
		return // not text
	}
	text := strings.ToValidUTF8(string(b), "")
	t.sampled[name]++
	switch strings.ToLower(path.Ext(name)) {
	case ".csv", ".tsv":
		if t.csv(name, text) {
			return
		}
	case ".json", ".ndjson", ".jsonl":
		if t.json(name, text) {
			return
		}
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	if strings.Contains(text, "PRIVATE KEY-----") {
		t.cell(name, "", text[max(0, strings.Index(text, "-----BEGIN")):min(len(text), 60<<10)])
	}
	for sc.Scan() {
		t.cell(name, "", sc.Text())
	}
}

func (t *tally) csv(name, text string) bool {
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord, r.LazyQuotes = -1, true
	first, _, _ := strings.Cut(text, "\n")
	for _, c := range []rune{';', '\t', '|'} {
		if strings.Count(first, string(c)) > strings.Count(first, string(r.Comma)) {
			r.Comma = c
		}
	}
	head, err := r.Read()
	if err != nil || len(head) < 2 {
		return false
	}
	for n := 0; n < 5000; n++ {
		row, err := r.Read()
		if err != nil {
			break // the end, or a row that was cut off
		}
		for i, v := range row {
			col := ""
			if i < len(head) {
				col = head[i]
			}
			t.cell(name, col, v)
		}
	}
	return true
}

func (t *tally) json(name, text string) bool {
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	ok := false
	for {
		var v any
		if err := d.Decode(&v); err != nil {
			return ok // a cut-off file gives what came before
		}
		ok = true
		t.walk(name, "", v, 0)
	}
}

func (t *tally) walk(name, key string, v any, depth int) {
	if depth > 12 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			t.walk(name, k, y, depth+1)
		}
	case []any:
		for _, y := range x {
			t.walk(name, key, y, depth+1)
		}
	case string:
		t.cell(name, key, x)
	case json.Number:
		t.cell(name, key, x.String())
	}
}

// readable says which files are worth a look: text, not pictures or programs.
func readable(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(strings.ToLower(name), ".gz"))
	if strings.HasSuffix(n, "/") || strings.Contains(n, "awslogs/") || strings.Contains(n, "node_modules/") {
		return false
	}
	switch path.Ext(n) {
	case ".csv", ".tsv", ".json", ".ndjson", ".jsonl", ".txt", ".log", ".sql", ".xml", ".yml", ".yaml", ".env", ".md", ".conf", ".cfg", ".ini", ".pem", ".key", ".properties", ".toml", ".dump", ".bak", ".eml", ".vcf", ".tfstate", ".tfvars", "":
		return true
	}
	return false
}

type storedFile struct {
	name string
	size int64
}

// pick chooses the files to look at, spread over the folders, with the ones
// that sound interesting first.
func pick(l []storedFile, limit int) []storedFile {
	var ok []storedFile
	for _, f := range l {
		if f.size != 0 && readable(f.name) {
			ok = append(ok, f)
		}
	}
	score := func(n string) int {
		n = strings.ToLower(n)
		for _, w := range []string{"customer", "user", "employee", "patient", "payroll", "payment", "card", "export", "backup", "dump", "secret", "credential", "password", ".env", "private", ".pem", ".key", "tfstate", "personal", "invoice"} {
			if strings.Contains(n, w) {
				return 0
			}
		}
		return 1
	}
	perDir := map[string]int{}
	rank := map[string]int{}
	for _, f := range ok {
		d := path.Dir(f.name)
		rank[f.name] = perDir[d]
		perDir[d]++
	}
	sort.SliceStable(ok, func(i, j int) bool {
		a, b := score(ok[i].name), score(ok[j].name)
		if a != b {
			return a < b
		}
		return rank[ok[i].name] < rank[ok[j].name]
	})
	return ok[:min(len(ok), limit)]
}

// store reads a bucket: its list of files, and the start of one file.
type bucketReader interface {
	files(ctx context.Context, r *Resource) ([]storedFile, error)
	read(ctx context.Context, r *Resource, name string) ([]byte, error)
}

// sample looks for sensitive data in the stored files and tables.
func (o Options) sample(ctx context.Context, a Account, secret string, sn *Snapshot) error {
	ctx, cancel := context.WithTimeoutCause(ctx, sampleTime, errors.New("the time for looking at samples is over"))
	defer cancel()
	var br bucketReader
	switch a.Provider {
	case Database:
		return o.sampleDatabase(ctx, a, secret, sn)
	case AWS:
		x, err := newAWS(a, secret, o)
		if err != nil {
			return err
		}
		br = awsFiles{x}
	case GCP:
		c, base, err := o.gcpClient(a, secret)
		if err != nil {
			return err
		}
		br = gcpFiles{c, orElse(base, "https://storage.googleapis.com")}
	case Azure:
		allow := func(r *http.Request, b []byte) error {
			if !azureStorageHost(r.URL, a.Config.BaseURL) {
				return ErrNotARead
			}
			return azureAllow(r, b)
		}
		c, _, err := o.microsoftClient(a, secret, "https://storage.azure.com", allow)
		if err != nil {
			return err
		}
		br = azureFiles{c}
	default:
		return nil // nothing is stored there that this can read
	}
	total, files := 0, 0
	var firstErr error
	for i := range sn.Resources {
		r := &sn.Resources[i]
		if r.Kind != ResBucket || r.Attrs["account"] == "yes" {
			continue
		}
		if files >= sampleAll || total >= sampleTotal {
			sn.gap("Samples of the stored files", fmt.Errorf("the first %d files were looked at", files))
			sn.Read["data"] = false
			break
		}
		l, err := br.files(ctx, r)
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			firstErr = orErr(firstErr, err)
			continue
		}
		t := newTally()
		for _, f := range pick(l, sampleObjects) {
			b, err := br.read(ctx, r, f.name)
			if err != nil {
				if ctx.Err() != nil {
					return context.Cause(ctx)
				}
				firstErr = orErr(firstErr, err)
				continue
			}
			files++
			total += len(b)
			t.file(f.name, b)
		}
		sn.Data = append(sn.Data, t.result(r.ID, false, sn.TakenAt)...)
	}
	sn.done("data", "Samples of some stored files", firstErr)
	return nil
}

func orErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

var ranged = map[string]string{"Range": fmt.Sprintf("bytes=0-%d", sampleBytes-1)}

func cut(b []byte) []byte { return b[:min(len(b), sampleBytes)] }

type awsFiles struct{ x *awsClient }

func (f awsFiles) files(ctx context.Context, r *Resource) ([]storedFile, error) {
	b, err := f.x.s3(ctx, orElse(r.Region, f.x.home), r.Name, "list-type=2&max-keys=1000")
	if err != nil {
		return nil, err
	}
	n, err := parseXML(b)
	if err != nil {
		return nil, errors.New("the answer from AWS could not be read")
	}
	var out []storedFile
	for _, c := range n.all("Contents") {
		size := int64(1)
		if c.s("Size") == "0" {
			size = 0
		}
		out = append(out, storedFile{c.s("Key"), size})
	}
	return out, nil
}

func (f awsFiles) read(ctx context.Context, r *Resource, name string) ([]byte, error) {
	region := orElse(r.Region, f.x.home)
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = awsEscape(parts[i])
	}
	ctx = context.WithValue(ctx, awsCallKey{}, awsCall{service: "s3", region: region, object: true})
	b, _, err := f.x.Do(ctx, http.MethodGet, f.x.host("s3", region)+"/"+url.PathEscape(r.Name)+"/"+strings.Join(parts, "/"), ranged, nil)
	return cut(b), err
}

// awsEscape escapes everything that AWS escapes in the signed path.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

type gcpFiles struct {
	*Client
	base string
}

func (f gcpFiles) files(ctx context.Context, r *Resource) ([]storedFile, error) {
	v, err := f.Get(ctx, f.base+"/storage/v1/b/"+url.PathEscape(r.Name)+"/o?maxResults=1000&fields=items(name,size)")
	if err != nil {
		return nil, err
	}
	var out []storedFile
	for _, i := range v.list("items") {
		out = append(out, storedFile{i.s("name"), int64(i.n("size"))})
	}
	return out, nil
}

func (f gcpFiles) read(ctx context.Context, r *Resource, name string) ([]byte, error) {
	b, _, err := f.Do(ctx, http.MethodGet, f.base+"/storage/v1/b/"+url.PathEscape(r.Name)+"/o/"+url.PathEscape(name)+"?alt=media", ranged, nil)
	return cut(b), err
}

type azureFiles struct{ *Client }

// azureStorageHost makes sure that the sign-in goes only to Azure's own
// storage service.
func azureStorageHost(u *url.URL, base string) bool {
	h := u.Hostname()
	if u.Scheme == "https" {
		for _, s := range []string{".blob.core.windows.net", ".blob.core.usgovcloudapi.net", ".blob.core.chinacloudapi.cn"} {
			if strings.HasSuffix(h, s) {
				return true
			}
		}
	}
	b, err := url.Parse(base)
	return err == nil && base != "" && b.Hostname() == h && (h == "127.0.0.1" || h == "localhost")
}

func (f azureFiles) addr(r *Resource) string {
	h := r.Attrs["host"]
	if !strings.Contains(h, "://") {
		h = "https://" + h
	}
	return h + "/" + url.PathEscape(r.Attrs["container"])
}

func (f azureFiles) files(ctx context.Context, r *Resource) ([]storedFile, error) {
	b, _, err := f.Do(ctx, http.MethodGet, f.addr(r)+"?restype=container&comp=list&maxresults=1000", map[string]string{"x-ms-version": "2021-08-06"}, nil)
	if err != nil {
		return nil, err
	}
	n, err := parseXML(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
	if err != nil {
		return nil, errors.New("the answer from Azure could not be read")
	}
	var out []storedFile
	for _, x := range n.all("Blobs/Blob") {
		size := int64(1)
		if x.s("Properties/Content-Length") == "0" {
			size = 0
		}
		out = append(out, storedFile{x.s("Name"), size})
	}
	return out, nil
}

func (f azureFiles) read(ctx context.Context, r *Resource, name string) ([]byte, error) {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	h := map[string]string{"x-ms-version": "2021-08-06", "x-ms-range": ranged["Range"]}
	b, _, err := f.Do(ctx, http.MethodGet, f.addr(r)+"/"+strings.Join(parts, "/"), h, nil)
	return cut(b), err
}

// Reader is somebody who can reach a place.
type Reader struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind"` // of the identity, or "internet"
	Level string `json:"level"`
	Agent bool   `json:"agent,omitempty"`
	Via   string `json:"via"`
}

// Readers lists who can reach a resource, directly or through a group, a role
// or a server that uses a role.
func Readers(s *Snapshot, resource string) []Reader {
	into := map[string][]Access{}
	for _, e := range s.Access {
		into[e.To] = append(into[e.To], e)
	}
	rank := map[string]int{LevelRead: 1, LevelWrite: 2, LevelAdmin: 3}
	type step struct {
		id, level, via string
	}
	best := map[string]Reader{}
	queue := []step{{id: resource, level: LevelAdmin}}
	seen := map[string]int{resource: 4}
	for len(queue) > 0 {
		q := queue[0]
		queue = queue[1:]
		for _, e := range into[q.id] {
			level := q.level
			switch e.Level {
			case LevelNetwork:
				continue // reaching the door is not reading what is inside
			case LevelRead, LevelWrite, LevelAdmin:
				if q.id == resource {
					level = e.Level
				}
			}
			if seen[e.From] >= rank[level] {
				continue
			}
			seen[e.From] = rank[level]
			via := e.Why
			if q.id != resource && s.identity(q.id) != nil {
				via = "through " + s.NameOf(q.id)
			} else if q.id != resource {
				via = orElse(q.via, e.Why)
			}
			queue = append(queue, step{e.From, level, via})
			r := Reader{ID: e.From, Level: level, Via: via, Name: s.NameOf(e.From)}
			if e.From == Internet {
				r.Kind = Internet
			} else if id := s.identity(e.From); id != nil {
				if !id.Active {
					continue
				}
				r.Kind, r.Agent = id.Kind, id.Attrs["agent"] == "yes" || id.Kind == IDAgent
			} else {
				continue // a server or the account itself: who is behind it follows
			}
			best[e.From] = r
		}
	}
	out := make([]Reader, 0, len(best))
	for _, r := range best {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Kind == Internet) != (out[j].Kind == Internet) {
			return out[i].Kind == Internet
		}
		if out[i].Agent != out[j].Agent {
			return out[i].Agent
		}
		if rank[out[i].Level] != rank[out[j].Level] {
			return rank[out[i].Level] > rank[out[j].Level]
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func readersText(l []Reader, limit int) string {
	var n []string
	for _, r := range l {
		w := r.Name
		if r.Agent {
			w += " (an agent)"
		}
		n = append(n, w)
	}
	return joinAnd(n, limit)
}

// DataPlace is a bucket or table with everything found in it.
type DataPlace struct {
	AccountID   string    `json:"account_id"`
	AccountName string    `json:"account_name"`
	Provider    Provider  `json:"provider"`
	Resource    string    `json:"resource"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Public      bool      `json:"public"`
	Hits        []DataHit `json:"hits"`
	Readers     []Reader  `json:"readers"`
	Owner       string    `json:"owner"`
}

// Places lists where sensitive data was found and who can reach it.
func Places(s *Snapshot) []DataPlace {
	by := map[string]*DataPlace{}
	var order []string
	for _, h := range s.Data {
		p := by[h.Resource]
		if p == nil {
			p = &DataPlace{AccountID: s.AccountID, AccountName: s.Name, Provider: s.Provider, Resource: h.Resource, Name: s.NameOf(h.Resource), Readers: Readers(s, h.Resource)}
			if r := s.resource(h.Resource); r != nil {
				p.Kind, p.Public, p.Owner = r.Kind, r.Public != "", r.Owner
			}
			by[h.Resource] = p
			order = append(order, h.Resource)
		}
		p.Hits = append(p.Hits, h)
	}
	out := make([]DataPlace, 0, len(order))
	for _, id := range order {
		out = append(out, *by[id])
	}
	return out
}

func dataIssues(s *Snapshot, a Account) []Issue {
	c := &checker{s: s, a: a, now: s.TakenAt}
	for _, p := range Places(s) {
		var secrets, cards, personal []string
		for _, h := range p.Hits {
			t := fmt.Sprintf("%s in %s, for example %s", DataLabel(h.Kind), h.Place, h.Example)
			switch h.Kind {
			case "secret", "password":
				secrets = append(secrets, t)
			case "card_number":
				cards = append(cards, t)
			default:
				personal = append(personal, t)
			}
		}
		readers := "who can reach it: " + orElse(readersText(p.Readers, 12), "nobody was found")
		all := append(append(append([]string{}, secrets...), cards...), personal...)
		steps := func(i *Issue, l ...string) { i.Fix = l }
		if p.Public {
			steps(c.add("data-public", p.Resource, append(clipList(all, 8), readers)...), "Close the place now: "+orElse(first(fixSteps(s, "storage-public", p.Resource)), "take away the public access."),
				"Find out since when it was open and who read it, from the access logs if there are any.", "Replace every key and password that was in it.", "Ask your data protection officer whether the leak has to be reported. In the EU you have 72 hours.")
		}
		if len(secrets) > 0 {
			steps(c.add("data-secret", p.Resource, append(clipList(secrets, 8), readers)...), "Replace these keys and passwords, because others can have read them.", "Keep them in a secret store. For passwords of your users keep only a hash made with Argon2id or bcrypt.")
		}
		if len(cards) > 0 {
			steps(c.add("data-card", p.Resource, append(clipList(cards, 8), readers)...), "Delete the card numbers and keep the token of your payment provider instead.", "If you really have to keep them, encrypt them and follow PCI DSS.")
		}
		people := 0
		for _, r := range p.Readers {
			if r.Kind != Internet {
				people++
			}
		}
		if len(personal) > 0 && people > wideAccess {
			i := c.add("data-wide", p.Resource, append(clipList(personal, 8), fmt.Sprintf("%d people, programs and roles can reach it", people), readers)...)
			i.Fix = []string{"Go through the list and take the access away from everybody who does not need it.", "Give agents and helper programs a copy without the personal data."}
			if p.agents() > 0 {
				i.Severity = core.SevHigh
			}
		}
	}
	return c.out
}

func (p DataPlace) agents() int {
	n := 0
	for _, r := range p.Readers {
		if r.Agent {
			n++
		}
	}
	return n
}

func first(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func clipList(l []string, n int) []string {
	if len(l) <= n {
		return append([]string{}, l...)
	}
	return append(append([]string{}, l[:n]...), fmt.Sprintf("and %d more", len(l)-n))
}
