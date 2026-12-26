// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package posture

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codefreex/kestiro/internal/testdb"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testdb.Stop()
	os.Exit(code)
}

// labFiles are the stored files of the lab: customer data, and files that must
// not be reported.
var labFiles = map[string]map[string]string{
	"lab-orders": {
		"exports/customers 2026.csv": "id;first_name;last_name;email;iban\n1;Ada;Moor;ada.moor@customer-mail.example;DE89370400440532013000\n2;Ben;Lund;ben.lund@customer-mail.example;GB82WEST12345698765432\n3;Cem;Yild;cem.yild@customer-mail.example;FR1420041010050500013M02606\n",
		"readme.txt":                 "Exports are written every night at 02:00.\n",
	},
	"lab-brochures": {"autumn.txt": "Our autumn offers. Questions: sales@lab.example\n"},
	"images":        {"backup/app.json": `{"settings":{"payment_api_key":"` + "sk_" + `live_` + `4eC39HqLyjWDarjtT1zdp7dc","theme":"dark"}}`},
}

func onlyData(t *testing.T, b *bench, r *Result, name string, kinds ...string) DataPlace {
	t.Helper()
	sn, err := b.Store.Snapshot(context.Background(), r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(sn)
	for _, l := range labFiles {
		for _, c := range l {
			for _, v := range strings.FieldsFunc(c, func(r rune) bool { return strings.ContainsRune(";\n\"{}:,", r) }) {
				if (strings.Contains(v, "@customer-mail") || strings.HasPrefix(v, "DE89") || strings.Contains(v, "4eC39Hq")) && bytes.Contains(raw, []byte(v)) {
					t.Errorf("the stored result has a copy of %q", v)
				}
			}
		}
	}
	for _, p := range Places(sn) {
		if p.Name != name {
			t.Errorf("reported without a reason: %s %+v", p.Name, p.Hits)
			continue
		}
		var got []string
		for _, h := range p.Hits {
			got = append(got, h.Kind)
		}
		for _, k := range kinds {
			if !slices.Contains(got, k) {
				t.Errorf("%s: %s was not found, only %v", name, k, got)
			}
		}
		return p
	}
	t.Fatalf("nothing was found in %s: %+v", name, sn.Data)
	return DataPlace{}
}

func (p DataPlace) has(name string) *Reader {
	for i := range p.Readers {
		if p.Readers[i].Name == name {
			return &p.Readers[i]
		}
	}
	return nil
}

// forward sends a request for stored files to a real storage server.
func forward(t *testing.T, w http.ResponseWriter, r *http.Request, to string) {
	req, err := http.NewRequestWithContext(r.Context(), r.Method, to, nil)
	if err != nil {
		t.Error(err)
		return
	}
	for _, h := range []string{"Range", "x-ms-range", "x-ms-version"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return
	}
	defer res.Body.Close()
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}

func mustDo(t *testing.T, req *http.Request, err error, ok ...int) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if !slices.Contains(ok, res.StatusCode) {
		t.Fatalf("%s %s: %d %s", req.Method, req.URL, res.StatusCode, b)
	}
}

// With KESTIRO_TEST_GCS set to a fake-gcs-server, the files come from there.
func TestREQ_EID009_GoogleCloudStorage(t *testing.T) {
	v, secret := gcpLab(t)
	live := os.Getenv("KESTIRO_TEST_GCS")
	if live != "" {
		for b, l := range labFiles {
			req, err := http.NewRequest(http.MethodPost, live+"/storage/v1/b?project=lab-shop", strings.NewReader(`{"name":"`+b+`"}`))
			mustDo(t, req, err, 200, 409)
			for n, c := range l {
				req, err := http.NewRequest(http.MethodPost, live+"/upload/storage/v1/b/"+b+"/o?uploadType=media&name="+url.QueryEscape(n), strings.NewReader(c))
				mustDo(t, req, err, 200)
			}
		}
	}
	v.Files = func(w http.ResponseWriter, r *http.Request) bool {
		rest, ok := strings.CutPrefix(r.URL.Path, "/storage/v1/b/")
		b, name, isFile := strings.Cut(rest, "/o")
		if !ok || !isFile || name != "" && name[0] != '/' {
			return false
		}
		if live != "" {
			forward(t, w, r, live+r.URL.RequestURI())
			return true
		}
		if name == "" {
			items := list{}
			for n, c := range labFiles[b] {
				items = append(items, obj{"name": n, "size": fmt.Sprint(len(c))})
			}
			_ = json.NewEncoder(w).Encode(obj{"items": items})
			return true
		}
		if r.URL.Query().Get("alt") != "media" || r.Header.Get("Range") == "" {
			w.WriteHeader(400)
			return true
		}
		_, _ = io.WriteString(w, labFiles[b][name[1:]])
		return true
	}
	a := gcpAccount(v.URL)
	a.Config.SampleData, a.Config.Agents = true, []string{"deployer@lab-shop.iam.gserviceaccount.com"}
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, a, secret)
	p := onlyData(t, b, r, "lab-orders", "email", "bank_account", "name")
	if x := p.has("deployer@lab-shop.iam.gserviceaccount.com"); x == nil || !x.Agent || x.Level != LevelAdmin && x.Level != LevelWrite {
		t.Errorf("the agent that can reach the orders is missing: %+v", p.Readers)
	}
	if p.has("peter@lab.example") == nil {
		t.Errorf("a person who can read all storage is missing: %+v", p.Readers)
	}
}

// azuriteSign signs a request the way Azure Storage asks for (Shared Key), to
// fill the test server.
func azuriteSign(req *http.Request, account, key string, size int) error {
	req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	req.Header.Set("x-ms-version", "2021-08-06")
	length := ""
	if size > 0 {
		length = fmt.Sprint(size)
	}
	var hs []string
	for k, v := range req.Header {
		if k = strings.ToLower(k); strings.HasPrefix(k, "x-ms-") {
			hs = append(hs, k+":"+v[0])
		}
	}
	slices.Sort(hs)
	res := "/" + account + req.URL.EscapedPath()
	q := req.URL.Query()
	var ks []string
	for k := range q {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	for _, k := range ks {
		res += "\n" + k + ":" + q.Get(k)
	}
	text := strings.Join([]string{req.Method, "", "", length, "", req.Header.Get("Content-Type"), "", "", "", "", "", "", strings.Join(hs, "\n"), res}, "\n")
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return err
	}
	m := hmac.New(sha256.New, raw)
	m.Write([]byte(text))
	req.Header.Set("Authorization", "SharedKey "+account+":"+base64.StdEncoding.EncodeToString(m.Sum(nil)))
	return nil
}

// With KESTIRO_TEST_AZURE_BLOB set to an Azurite server (and its key in
// KESTIRO_TEST_AZURE_KEY), the files come from there.
func TestREQ_EID009_AzureStorage(t *testing.T) {
	v := azureLab(t)
	live, key := os.Getenv("KESTIRO_TEST_AZURE_BLOB"), os.Getenv("KESTIRO_TEST_AZURE_KEY")
	const store = "devstoreaccount1"
	if live != "" {
		req, err := http.NewRequest(http.MethodPut, live+"/"+store+"/images?restype=container", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("x-ms-blob-public-access", "container")
		mustDo(t, req, azuriteSign(req, store, key, 0), 201, 409)
		for n, c := range labFiles["images"] {
			req, err := http.NewRequest(http.MethodPut, live+"/"+store+"/images/"+n, strings.NewReader(c))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("x-ms-blob-type", "BlockBlob")
			mustDo(t, req, azuriteSign(req, store, key, len(c)), 201)
		}
	}
	v.Routes["/subscriptions/"+labSubscription+"/providers/Microsoft.Storage/storageAccounts"] = obj{"value": list{
		obj{"id": "/subscriptions/" + labSubscription + "/resourceGroups/shop/providers/Microsoft.Storage/storageAccounts/labfiles", "name": "labfiles", "location": "westeurope",
			"properties": obj{"allowBlobPublicAccess": true, "supportsHttpsTrafficOnly": true, "minimumTlsVersion": "TLS1_2", "allowSharedKeyAccess": false, "primaryEndpoints": obj{"blob": "BASE/" + store}, "networkAcls": obj{"defaultAction": "Allow"}}}}}
	login := v.Login
	v.Login = func(r *http.Request, body []byte) any {
		if f, _ := url.ParseQuery(string(body)); f.Get("scope") == "https://storage.azure.com/.default" && f.Get("client_secret") == "app-secret" {
			return obj{"expires_in": 3599, "access_token": "azure-token"}
		}
		return login(r, body)
	}
	v.Files = func(w http.ResponseWriter, r *http.Request) bool {
		rest, ok := strings.CutPrefix(r.URL.Path, "/"+store+"/images")
		if !ok {
			return false
		}
		if live != "" {
			forward(t, w, r, live+r.URL.RequestURI())
			return true
		}
		if rest == "" {
			_, _ = io.WriteString(w, "\xef\xbb\xbf"+`<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs>`)
			for n, c := range labFiles["images"] {
				fmt.Fprintf(w, "<Blob><Name>%s</Name><Properties><Content-Length>%d</Content-Length></Properties></Blob>", n, len(c))
			}
			_, _ = io.WriteString(w, `</Blobs><NextMarker /></EnumerationResults>`)
			return true
		}
		if r.Header.Get("x-ms-range") == "" {
			w.WriteHeader(400)
			return true
		}
		_, _ = io.WriteString(w, labFiles["images"][rest[1:]])
		return true
	}
	a := azureAccount(v.URL)
	a.Config.SampleData = true
	b := newBench(t, labOptions())
	r := connectAndCheck(t, b, a, "app-secret")
	p := onlyData(t, b, r, "labfiles/images", "secret")
	if !p.Public || len(p.Readers) == 0 || p.Readers[0].Kind != Internet {
		t.Errorf("that everybody can read it is missing: %+v", p)
	}
	wantIssues(t, r.Issues, [][2]string{{"data-public", "labfiles/images"}, {"data-secret", "labfiles/images"}})
}

func run(t *testing.T, driver, dsn, script string) {
	t.Helper()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range strings.Split(script, ";\n") {
		if q = strings.TrimSuffix(strings.TrimSpace(q), ";"); q == "" {
			continue
		}
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// customers has personal data, payments has card numbers, integrations a key,
// logins a table of properly hashed passwords, and products nothing.
const labTables = `CREATE TABLE customers (id int, first_name varchar(50), last_name varchar(50), email varchar(100), birth_date date, note text);
INSERT INTO customers VALUES (1,'Ada','Moor','ada.moor@customer-mail.example','1990-02-03','likes tea'),(2,'Ben','Lund','ben.lund@customer-mail.example','1985-07-21',NULL),(3,'Cem','Yild','cem.yild@customer-mail.example','1979-11-30','');
CREATE TABLE payments (id int, card_number varchar(40), amount int);
INSERT INTO payments VALUES (1,'4242 4242 4242 4242',1200),(2,'5555 5555 5555 4444',900);
CREATE TABLE integrations (name varchar(50), api_key varchar(100));
INSERT INTO integrations VALUES ('mailer','key-9f8e7d6c5b4a39281706f5e4d3c2b1a0-lab');
CREATE TABLE logins (login varchar(50), password varchar(100));
INSERT INTO logins VALUES ('ada','$2b$12$KIXQ4z6hG7c6cQ9uZbXO4eQe7oYbqS1x1Yl3lY8n1c6Yb9sX0a1bC'),('ben','$2b$12$KIXQ4z6hG7c6cQ9uZbXO4eQe7oYbqS1x1Yl3lY8n1c6Yb9sX0a1bD');
CREATE TABLE products (id int, title varchar(50), price int);
INSERT INTO products VALUES (1,'Teapot',30),(2,'Cup',8);
`

// asSetup runs the copy-paste setup that Kestiro shows, for this database.
func asSetup(t *testing.T, engine, db, user string, samples bool) string {
	t.Helper()
	s := SetupFor(SetupInput{Provider: Database, Engine: engine, Samples: samples}).Steps[0].Copy[0].Text
	s = strings.NewReplacer("CHOOSE-A-PASSWORD", "lab-read-only", "kestiro_read", user, "DATABASE shop", "DATABASE "+db, "ON shop.", "ON "+db+".").Replace(s)
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l, _, _ = strings.Cut(l, " --")
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func databaseChecks(t *testing.T, b *bench, r *Result, name, reader string) {
	t.Helper()
	sn, err := b.Store.Snapshot(context.Background(), r.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string][]string{}
	var customers DataPlace
	for _, p := range Places(sn) {
		_, table, _ := strings.Cut(p.Name, ".")
		for _, h := range p.Hits {
			found[table] = append(found[table], h.Kind)
			if strings.Contains(h.Example, "ada.moor") || strings.Contains(h.Example, "4242 4242") || strings.Contains(h.Example, "9f8e7d") {
				t.Errorf("a value was kept: %+v", h)
			}
		}
		if table == "customers" {
			customers = p
		}
	}
	want := map[string][]string{"customers": {"birth_date", "email", "name", "name"}, "payments": {"card_number"}, "integrations": {"secret"}}
	for _, l := range found {
		slices.Sort(l)
	}
	if fmt.Sprint(found) != fmt.Sprint(want) {
		t.Errorf("found %v, want %v", found, want)
	}
	for who, level := range map[string]string{"shop_app": LevelWrite, "analyst": LevelRead, "support-helper": LevelRead} {
		var x *Reader
		for i := range customers.Readers {
			if n, _, _ := strings.Cut(customers.Readers[i].Name, "@"); n == who || n == name+"_"+who {
				x = &customers.Readers[i]
			}
		}
		if x == nil || x.Level != level || x.Agent != (who == "support-helper") {
			t.Errorf("%s: %+v, want %s", who, x, level)
		}
	}
	for _, x := range customers.Readers {
		if n, _, _ := strings.Cut(x.Name, "@"); n == name+"_printer" {
			t.Errorf("%s cannot read the customers", x.Name)
		}
	}
	wantIssues(t, r.Issues, [][2]string{{"data-secret", "integrations"}, {"data-card", "payments"}})
	// The database itself refuses changes from the connection.
	d, err := openDatabase(context.Background(), b.keys[r.Account.SecretName()])
	if err != nil {
		t.Fatal(err)
	}
	defer d.db.Close()
	if _, err := d.db.Exec("INSERT INTO products VALUES (3,'x',1)"); err == nil {
		t.Error("the connection can change the database")
	}
	if reader == "" {
		return
	}
	// The same as a user who could write: the session is still read-only.
	d, err = openDatabase(context.Background(), reader)
	if err != nil {
		t.Fatal(err)
	}
	defer d.db.Close()
	if _, err := d.db.Exec("INSERT INTO products VALUES (3,'x',1)"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "read") {
		t.Errorf("a user with write rights could write: %v", err)
	}
}

func databaseBench(t *testing.T, server, db, user string) *bench {
	o := labOptions()
	o.AgentLogins = func(context.Context) ([]AgentLogin, error) {
		return []AgentLogin{{Agent: "support-helper", Server: server, Database: db, User: user}, {Agent: "elsewhere", Server: "db.example.com:5432", Database: db, User: user}}, nil
	}
	return newBench(t, o)
}

func TestREQ_EID009_PostgreSQL(t *testing.T) {
	admin := testdb.NewPostgres(t)
	u, _ := url.Parse(admin)
	db := strings.Trim(u.Path, "/")
	run(t, "pgx", admin, labTables)
	run(t, "pgx", admin, strings.NewReplacer("DB_", db+"_").Replace(`CREATE ROLE DB_shop_app LOGIN PASSWORD 'lab-app';
CREATE ROLE DB_readers;
CREATE ROLE DB_analyst LOGIN PASSWORD 'lab-analyst';
CREATE ROLE DB_helper LOGIN PASSWORD 'lab-helper';
CREATE ROLE DB_printer LOGIN PASSWORD 'lab-printer';
CREATE ROLE DB_boss LOGIN SUPERUSER PASSWORD 'lab-boss';
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO DB_shop_app;
GRANT SELECT ON customers, integrations TO DB_readers;
GRANT DB_readers TO DB_analyst;
GRANT SELECT ON customers TO DB_helper;
GRANT SELECT ON products TO DB_printer;
GRANT SELECT ON products TO PUBLIC;
`))
	run(t, "pgx", admin, asSetup(t, "postgres", db, db+"_read", true))
	t.Cleanup(func() {
		if os.Getenv("KESTIRO_TEST_POSTGRES_URL") == "" {
			return // the whole server goes away
		}
		for _, r := range []string{"_shop_app", "_readers", "_analyst", "_helper", "_printer", "_boss", "_read"} {
			run(t, "pgx", admin, "DROP OWNED BY "+db+r+";\nDROP ROLE "+db+r)
		}
	})
	as := func(user, pass string) string {
		x := *u
		x.User = url.UserPassword(db+user, pass)
		return x.String()
	}
	b := databaseBench(t, u.Host, db, db+"_helper")
	r := connectAndCheck(t, b, Account{Provider: Database, Owner: "data-team", Config: Config{SampleData: true}}, as("_read", "lab-read-only"))
	databaseChecks(t, b, r, db, as("_shop_app", "lab-app"))
	wantIssues(t, r.Issues, [][2]string{{"db-everyone", "products"}, {"db-superuser", db + "_boss"}})
	wantNone(t, r.Issues, "db-everyone", "customers")
}

func TestREQ_EID009_MySQL(t *testing.T) {
	admin := testdb.NewMySQL(t)
	u, _ := url.Parse(admin)
	db := strings.Trim(u.Path, "/")
	pass, _ := u.User.Password()
	dsn := u.User.Username() + ":" + pass + "@tcp(" + u.Host + ")/" + db
	run(t, "mysql", dsn, labTables)
	users := []string{"shop_app", "analyst", "helper", "printer", "read", "names"}
	drop := func() {
		for _, x := range users {
			run(t, "mysql", dsn, "DROP USER IF EXISTS '"+db+"_"+x+"'@'%'")
		}
		run(t, "mysql", dsn, "DROP ROLE IF EXISTS '"+db+"_readers'")
	}
	t.Cleanup(drop)
	run(t, "mysql", dsn, strings.NewReplacer("DB_", db+"_", "DB.", db+".").Replace(`CREATE USER 'DB_shop_app'@'%' IDENTIFIED BY 'lab-app';
CREATE ROLE 'DB_readers';
CREATE USER 'DB_analyst'@'%' IDENTIFIED BY 'lab-analyst';
CREATE USER 'DB_helper'@'%' IDENTIFIED BY 'lab-helper';
CREATE USER 'DB_printer'@'%' IDENTIFIED BY 'lab-printer';
GRANT SELECT, INSERT, UPDATE ON DB.* TO 'DB_shop_app'@'%';
GRANT SELECT ON DB.customers TO 'DB_readers';
GRANT 'DB_readers' TO 'DB_analyst'@'%';
GRANT SELECT ON DB.customers TO 'DB_helper'@'%';
GRANT SELECT ON DB.products TO 'DB_printer'@'%'`))
	var version string
	x, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if err := x.QueryRow("SELECT VERSION()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	maria := strings.Contains(strings.ToLower(version), "mariadb")
	setup := func(user string, samples bool) string {
		s := asSetup(t, "mysql", db, user, samples)
		if maria {
			s = strings.Replace(s, "mysql.role_edges", "mysql.roles_mapping", 1)
		}
		return s
	}
	run(t, "mysql", dsn, setup(db+"_read", true))
	run(t, "mysql", dsn, setup(db+"_names", false))
	as := func(user string, pass string) string {
		return "mysql://" + db + "_" + user + ":" + pass + "@" + u.Host + "/" + db
	}
	b := databaseBench(t, u.Host, db, db+"_helper")
	r := connectAndCheck(t, b, Account{Provider: Database, Owner: "data-team", Config: Config{SampleData: true}}, as("read", "lab-read-only"))
	databaseChecks(t, b, r, db, as("shop_app", "lab-app"))
	// Without samples the user sees the names of the tables, and no row.
	b = databaseBench(t, u.Host, db, db+"_helper")
	r = connectAndCheck(t, b, Account{Provider: Database}, as("names", "lab-read-only"))
	sn, _ := b.Store.Snapshot(context.Background(), r.Account.ID)
	if n := len(sn.Resources); n != 6 {
		t.Errorf("%d tables and databases seen, want 6", n)
	}
	d, err := openDatabase(context.Background(), as("names", "lab-read-only"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.db.Close()
	if err := d.db.QueryRow("SELECT count(*) FROM customers").Scan(new(int)); err == nil {
		t.Error("the user without samples can read customer rows")
	}
}
