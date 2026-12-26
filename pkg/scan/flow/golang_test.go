// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const goNetHead = `package web

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/mux"
)

type User struct {
	Name string ` + "`json:\"name\"`" + `
	Age  int
}

var db *sql.DB

var allowed = map[string]bool{"name": true, "price": true}

var validID = regexp.MustCompile(` + "`^[a-z0-9]+$`" + `)

const base = "/srv/data"

func handle(w http.ResponseWriter, r *http.Request) {
`

func goCase(t *testing.T, name string, want Sink, files ...string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		got := run(files...)
		if sinks(got) != want {
			t.Fatalf("sinks %b, want %b: %v", sinks(got), want, got)
		}
	})
}

func TestGoNetHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"sql concat", "\tid := r.URL.Query().Get(\"id\")\n\tdb.Query(\"select * from t where id = \" + id)\n", SQL},
		{"sql placeholder", "\tid := r.URL.Query().Get(\"id\")\n\tdb.Query(\"select * from t where id = ?\", id)\n", 0},
		{"sql sprintf", "\tq := fmt.Sprintf(\"select * from t where name = '%s'\", r.FormValue(\"n\"))\n\tdb.Exec(q)\n", SQL},
		{"sql number", "\tn, err := strconv.Atoi(r.FormValue(\"n\"))\n\tif err != nil {\n\t\treturn\n\t}\n\tdb.Query(fmt.Sprintf(\"select * from t limit %d\", n))\n", 0},
		{"sql context", "\tdb.QueryContext(r.Context(), \"select \"+r.FormValue(\"c\"))\n", SQL},
		{"sql context placeholder", "\tdb.QueryRowContext(r.Context(), \"select * from t where c = $1\", r.FormValue(\"c\"))\n", 0},
		{"sql allowlist map", "\tcol := r.FormValue(\"c\")\n\tif !allowed[col] {\n\t\treturn\n\t}\n\tdb.Query(\"select * from t order by \" + col)\n", 0},
		{"sql allowlist comma ok", "\tcol := r.FormValue(\"c\")\n\tif _, ok := allowed[col]; !ok {\n\t\treturn\n\t}\n\tdb.Query(\"select * from t order by \" + col)\n", 0},
		{"sql pattern check", "\tid := r.FormValue(\"id\")\n\tif !validID.MatchString(id) {\n\t\treturn\n\t}\n\tdb.Query(\"select * from t where id = \" + id)\n", 0},
		{"sql inline pattern", "\tid := r.FormValue(\"id\")\n\tif !regexp.MustCompile(`^[0-9]+$`).MatchString(id) {\n\t\treturn\n\t}\n\tdb.Query(\"select \" + id)\n", 0},
		{"sql loose pattern", "\tid := r.FormValue(\"id\")\n\tif !regexp.MustCompile(`.+`).MatchString(id) {\n\t\treturn\n\t}\n\tdb.Query(\"select \" + id)\n", SQL},
		{"sql compared", "\tmode := r.FormValue(\"m\")\n\tif mode != \"desc\" {\n\t\tmode = \"asc\"\n\t}\n\tdb.Query(\"select * from t order by id \" + mode)\n", 0},
		{"command program", "\texec.Command(r.FormValue(\"prog\")).Run()\n", Command},
		{"command shell", "\texec.Command(\"sh\", \"-c\", \"ls \"+r.FormValue(\"d\")).Run()\n", Command},
		{"command argument", "\texec.Command(\"ls\", \"-l\", r.FormValue(\"d\")).Run()\n", 0},
		{"command context", "\tcmd := exec.CommandContext(r.Context(), \"bash\", \"-c\", r.URL.Query().Get(\"x\"))\n\tcmd.Run()\n", Command},
		{"path join", "\tos.ReadFile(filepath.Join(base, r.URL.Query().Get(\"f\")))\n", Path},
		{"path base", "\tos.ReadFile(filepath.Join(base, filepath.Base(r.URL.Query().Get(\"f\"))))\n", 0},
		{"path clean only", "\tos.Open(filepath.Clean(filepath.Join(base, r.FormValue(\"f\"))))\n", Path},
		{"path clean and prefix", "\tp := filepath.Clean(filepath.Join(base, r.FormValue(\"f\")))\n\tif !strings.HasPrefix(p, base) {\n\t\thttp.Error(w, \"no\", 400)\n\t\treturn\n\t}\n\tos.Open(p)\n", 0},
		{"path rooted clean", "\tos.Open(filepath.Join(base, filepath.Clean(\"/\"+r.FormValue(\"f\"))))\n", 0},
		{"path dot dot check", "\tf := r.FormValue(\"f\")\n\tif strings.Contains(f, \"..\") {\n\t\treturn\n\t}\n\tos.Remove(base + \"/\" + f)\n", 0},
		{"serve file", "\thttp.ServeFile(w, r, base+\"/\"+r.URL.Path)\n", Path},
		{"ssrf", "\thttp.Get(r.FormValue(\"u\"))\n", SSRF},
		{"ssrf fixed host", "\thttp.Get(fmt.Sprintf(\"https://api.example.com/users/%s\", r.FormValue(\"id\")))\n", 0},
		{"ssrf fixed host concat", "\thttp.Get(\"https://api.example.com/users/\" + r.FormValue(\"id\"))\n", 0},
		{"ssrf host checked", "\ttarget := r.FormValue(\"u\")\n\tu, err := url.Parse(target)\n\tif err != nil || u.Host != \"api.example.com\" {\n\t\treturn\n\t}\n\thttp.Get(target)\n", 0},
		{"ssrf new request", "\treq, _ := http.NewRequest(\"GET\", r.FormValue(\"u\"), nil)\n\thttp.DefaultClient.Do(req)\n", SSRF},
		{"ssrf client", "\tc := &http.Client{}\n\tc.Get(r.Header.Get(\"X-Target\"))\n", SSRF},
		{"redirect", "\thttp.Redirect(w, r, r.FormValue(\"next\"), http.StatusFound)\n", Redirect},
		{"redirect fixed", "\thttp.Redirect(w, r, \"/home?u=\"+url.QueryEscape(r.FormValue(\"u\")), http.StatusFound)\n", 0},
		{"redirect header", "\tw.Header().Set(\"Location\", r.FormValue(\"next\"))\n", Redirect},
		{"xss fprintf", "\tfmt.Fprintf(w, \"<h1>%s</h1>\", r.FormValue(\"name\"))\n", XSS},
		{"xss json type", "\tw.Header().Set(\"Content-Type\", \"application/json\")\n\tfmt.Fprintf(w, \"<h1>%s</h1>\", r.FormValue(\"name\"))\n", 0},
		{"xss header map", "\tw.Header()[\"Content-Type\"] = []string{\"text/plain\"}\n\tw.Write([]byte(r.FormValue(\"name\")))\n", 0},
		{"xss write", "\tw.Write([]byte(r.FormValue(\"name\")))\n", XSS},
		{"xss escaped", "\tfmt.Fprintf(w, \"<h1>%s</h1>\", html.EscapeString(r.FormValue(\"name\")))\n", 0},
		{"xss io", "\tio.WriteString(w, r.Referer())\n", XSS},
		{"xss marshal", "\tb, _ := json.Marshal(map[string]string{\"n\": r.FormValue(\"n\")})\n\tw.Write(b)\n", 0},
		{"xss template html", "\tt := template.Must(template.New(\"p\").Parse(\"{{.}}\"))\n\tt.Execute(w, template.HTML(r.FormValue(\"b\")))\n", XSS},
		{"xss template escapes", "\tt := template.Must(template.New(\"p\").Parse(\"<p>{{.}}</p>\"))\n\tt.Execute(w, r.FormValue(\"b\"))\n", 0},
		{"template injection", "\ttemplate.New(\"p\").Parse(r.FormValue(\"tpl\"))\n", Code},
		{"http error is text", "\thttp.Error(w, \"bad \"+r.FormValue(\"x\"), 400)\n", 0},
	} {
		goCase(t, tc.name, tc.want, "web/handle.go", goNetHead+tc.body+"}\n")
	}
}

// Each way of reading the request, through to a query; and the same read
// turned into a number, which is not reported.
func TestGoSources(t *testing.T) {
	for _, tc := range []struct{ name, pre, x string }{
		{"query map", "", "r.URL.Query()[\"id\"][0]"},
		{"form value", "", "r.FormValue(\"id\")"},
		{"post form value", "", "r.PostFormValue(\"id\")"},
		{"form after parse", "\tr.ParseForm()\n", "r.Form.Get(\"id\")"},
		{"post form index", "\tr.ParseForm()\n", "r.PostForm[\"id\"][0]"},
		{"header", "", "r.Header.Get(\"X-Id\")"},
		{"header values", "", "r.Header.Values(\"X-Id\")[0]"},
		{"cookie", "\tck, err := r.Cookie(\"id\")\n\tif err != nil {\n\t\treturn\n\t}\n", "ck.Value"},
		{"path", "", "r.URL.Path"},
		{"raw query", "", "r.URL.RawQuery"},
		{"request uri", "", "r.RequestURI"},
		{"host", "", "r.Host"},
		{"user agent", "", "r.UserAgent()"},
		{"path value", "", "r.PathValue(\"id\")"},
		{"body", "\tb, _ := io.ReadAll(r.Body)\n", "string(b)"},
		{"json body", "\tvar u User\n\tif err := json.NewDecoder(r.Body).Decode(&u); err != nil {\n\t\treturn\n\t}\n", "u.Name"},
		{"json pointer", "\tu := &User{}\n\tjson.NewDecoder(r.Body).Decode(u)\n", "u.Name"},
		{"upload name", "\t_, hdr, err := r.FormFile(\"f\")\n\tif err != nil {\n\t\treturn\n\t}\n", "hdr.Filename"},
		{"gorilla", "", "mux.Vars(r)[\"id\"]"},
		{"chi", "", "chi.URLParam(r, \"id\")"},
	} {
		goCase(t, tc.name, SQL, "web/handle.go", goNetHead+tc.pre+"\tdb.Query(\"select * from t where id = \" + "+tc.x+")\n}\n")
		goCase(t, tc.name+" as number", 0, "web/handle.go", goNetHead+tc.pre+"\tn, _ := strconv.Atoi("+tc.x+")\n\tdb.Query(fmt.Sprintf(\"select * from t where id = %d\", n))\n}\n")
	}
}

func TestGoHttprouter(t *testing.T) {
	src := `package web

import (
	"database/sql"
	"net/http"
	"strconv"

	"github.com/julienschmidt/httprouter"
)

func show(db *sql.DB) httprouter.Handle {
	return func(w http.ResponseWriter, r *http.Request, ps httprouter.Params) {
		%s
	}
}
`
	goCase(t, "by name", SQL, "web/r.go", fmt.Sprintf(src, `db.Query("select * from t where id = " + ps.ByName("id"))`))
	goCase(t, "by name number", 0, "web/r.go", fmt.Sprintf(src, `id, _ := strconv.ParseInt(ps.ByName("id"), 10, 64); db.Query("select * from t where id = " + strconv.FormatInt(id, 10))`))
}

const goGinHead = `package api

import (
	"fmt"
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type H struct {
	db *gorm.DB
}

type Login struct {
	Name string ` + "`json:\"name\" binding:\"required\"`" + `
}

func (h *H) Get(c *gin.Context) {
`

func TestGoGin(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"raw", "\th.db.Raw(\"select * from users where id = \" + c.Query(\"id\")).Scan(nil)\n", SQL},
		{"where placeholder", "\tvar u []Login\n\th.db.Where(\"name = ?\", c.Query(\"n\")).Find(&u)\n", 0},
		{"where concat", "\tvar u []Login\n\th.db.Where(\"name = '\" + c.Query(\"n\") + \"'\").Find(&u)\n", SQL},
		{"where struct", "\tvar u []Login\n\th.db.Where(&Login{Name: c.Query(\"n\")}).Find(&u)\n", 0},
		{"order", "\th.db.Order(c.DefaultQuery(\"sort\", \"id\")).Find(nil)\n", SQL},
		{"param command", "\texec.Command(c.Param(\"tool\")).Run()\n", Command},
		{"bind", "\tvar in Login\n\tif err := c.ShouldBindJSON(&in); err != nil {\n\t\treturn\n\t}\n\th.db.Exec(fmt.Sprintf(\"delete from t where name = '%s'\", in.Name))\n", SQL},
		{"bind placeholder", "\tvar in Login\n\tc.BindJSON(&in)\n\th.db.Exec(\"delete from t where name = ?\", in.Name)\n", 0},
		{"post form", "\th.db.Exec(\"update t set v = \" + c.PostForm(\"v\"))\n", SQL},
		{"header", "\th.db.Exec(\"update t set v = \" + c.GetHeader(\"X-V\"))\n", SQL},
		{"request", "\th.db.Exec(\"update t set v = \" + c.Request.URL.Query().Get(\"v\"))\n", SQL},
		{"redirect", "\tc.Redirect(http.StatusFound, c.Query(\"next\"))\n", Redirect},
		{"redirect fixed", "\tc.Redirect(http.StatusFound, \"/home\")\n", 0},
		{"data html", "\tc.Data(200, \"text/html; charset=utf-8\", []byte(\"<p>\"+c.Query(\"m\")))\n", XSS},
		{"data plain", "\tc.Data(200, \"text/plain\", []byte(c.Query(\"m\")))\n", 0},
		{"writer", "\tc.Writer.WriteString(c.Query(\"m\"))\n", XSS},
		{"string", "\tc.String(200, \"hello %s\", c.Query(\"m\"))\n", 0},
		{"json", "\tc.JSON(200, gin.H{\"m\": c.Query(\"m\")})\n", 0},
		{"file", "\tc.File(\"/srv/\" + c.Query(\"f\"))\n", Path},
	} {
		goCase(t, tc.name, tc.want, "api/h.go", goGinHead+tc.body+"}\n")
	}
}

func TestGoEcho(t *testing.T) {
	head := `package api

import (
	"database/sql"
	"net/http"

	"github.com/labstack/echo/v4"
)

var db *sql.DB

type Form struct{ Q string }

func get(c echo.Context) error {
`
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"query param", "\tdb.Query(\"select \" + c.QueryParam(\"q\"))\n", SQL},
		{"param placeholder", "\tdb.Query(\"select * from t where id = ?\", c.Param(\"id\"))\n", 0},
		{"bind", "\tvar f Form\n\tc.Bind(&f)\n\tdb.Exec(\"delete from t where q = '\" + f.Q + \"'\")\n", SQL},
		{"html", "\treturn c.HTML(http.StatusOK, \"<b>\"+c.FormValue(\"n\")+\"</b>\")\n", XSS},
		{"string", "\treturn c.String(http.StatusOK, c.FormValue(\"n\"))\n", 0},
		{"redirect", "\treturn c.Redirect(http.StatusFound, c.QueryParam(\"to\"))\n", Redirect},
		{"file", "\treturn c.File(\"/srv/\" + c.Param(\"f\"))\n", Path},
		{"request", "\tdb.Query(\"select \" + c.Request().URL.Query().Get(\"q\"))\n", SQL},
	} {
		goCase(t, tc.name, tc.want, "api/e.go", head+tc.body+"\treturn nil\n}\n")
	}
}

func TestGoFiber(t *testing.T) {
	head := `package api

import (
	"database/sql"

	"github.com/gofiber/fiber/v2"
)

var db *sql.DB

type In struct{ Name string }

func get(c *fiber.Ctx) error {
`
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"query", "\tdb.Query(\"select \" + c.Query(\"q\"))\n", SQL},
		{"params placeholder", "\tdb.Query(\"select * from t where id = ?\", c.Params(\"id\"))\n", 0},
		{"body parser", "\tvar in In\n\tc.BodyParser(&in)\n\tdb.Exec(\"delete from t where n = '\" + in.Name + \"'\")\n", SQL},
		{"html", "\tc.Type(\"html\")\n\treturn c.SendString(\"<p>\" + c.Query(\"m\"))\n", XSS},
		{"plain", "\treturn c.SendString(c.Query(\"m\"))\n", 0},
		{"send file", "\treturn c.SendFile(\"./files/\" + c.Params(\"f\"))\n", Path},
		{"redirect", "\treturn c.Redirect(c.Query(\"to\"))\n", Redirect},
	} {
		goCase(t, tc.name, tc.want, "api/f.go", head+tc.body+"\treturn nil\n}\n")
	}
}

// A handler in one package calls a function of another package of the
// project by its import path.
func TestGoAcrossPackages(t *testing.T) {
	handlers := `package handlers

import (
	"net/http"

	"example.com/app/internal/store"
)

func Users(w http.ResponseWriter, r *http.Request) {
	store.FindUser(r.URL.Query().Get("id"))
}
`
	storeSrc := `package store

import "database/sql"

var DB *sql.DB

func FindUser(id string) error {
	_, err := DB.Query("select * from users where id = " + id)
	return err
}

func FindSafe(id string) error {
	_, err := DB.Query("select * from users where id = ?", id)
	return err
}
`
	got := run("handlers/users.go", handlers, "internal/store/store.go", storeSrc)
	f, ok := got[fmt.Sprintf("internal/store/store.go:8:%d", SQL)]
	if !ok || f.SourceFile != "handlers/users.go" || f.SourceLine != 10 {
		t.Fatalf("got %v", got)
	}
	safe := strings.Replace(handlers, "store.FindUser", "store.FindSafe", 1)
	if got := run("handlers/users.go", safe, "internal/store/store.go", storeSrc); len(got) != 0 {
		t.Fatalf("placeholder query reported: %v", got)
	}
}

// A gin handler calls a method of a struct whose type is declared in
// another file of the same package.
func TestGoMethodAcrossFiles(t *testing.T) {
	handler := `package app

import "github.com/gin-gonic/gin"

type Handler struct {
	svc *Service
}

func (h *Handler) Show(c *gin.Context) {
	h.svc.Find(c.Param("id"))
}
`
	service := `package app

import "database/sql"

type Service struct {
	db *sql.DB
}

func (s *Service) Find(id string) {
	s.db.QueryRow("select name from items where id = " + id)
}
`
	got := run("app/handler.go", handler, "app/service.go", service)
	if _, ok := got[fmt.Sprintf("app/service.go:10:%d", SQL)]; !ok {
		t.Fatalf("got %v", got)
	}
	// The method declared apart from its struct, in a third file.
	split := `package app

func (s *Service) Find(id string) {
	s.db.QueryRow("select name from items where id = " + id)
}
`
	typeOnly := "package app\n\nimport \"database/sql\"\n\ntype Service struct {\n\tdb *sql.DB\n}\n"
	got = run("app/handler.go", handler, "app/service.go", typeOnly, "app/find.go", split)
	if _, ok := got[fmt.Sprintf("app/find.go:4:%d", SQL)]; !ok {
		t.Fatalf("split method: got %v", got)
	}
}

// A method promoted from an embedded struct, and one called through an
// interface.
func TestGoEmbeddingAndInterfaces(t *testing.T) {
	src := `package app

import (
	"database/sql"
	"net/http"
)

type Base struct {
	db *sql.DB
}

func (b *Base) Run(q string) {
	b.db.Exec(q)
}

type Repo struct {
	Base
	name string
}

type Finder interface {
	Find(id string)
}

type sqlFinder struct {
	db *sql.DB
}

func (f sqlFinder) Find(id string) {
	f.db.Exec("delete from t where id = " + id)
}

type Server struct {
	repo   *Repo
	finder Finder
}

func (s *Server) Promoted(w http.ResponseWriter, r *http.Request) {
	s.repo.Run("delete from t where n = " + r.FormValue("n"))
}

func (s *Server) Through(w http.ResponseWriter, r *http.Request) {
	s.finder.Find(r.FormValue("id"))
}
`
	got := run("app/s.go", src)
	for _, line := range []int{13, 30} {
		if _, ok := got[fmt.Sprintf("app/s.go:%d:%d", line, SQL)]; !ok {
			t.Errorf("line %d not found: %v", line, got)
		}
	}
}

// Handlers written as closures: registered on a router, or returned by a
// method.
func TestGoClosures(t *testing.T) {
	src := `package main

import (
	"database/sql"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
)

type server struct {
	db *sql.DB
}

func main() {
	db, _ := sql.Open("postgres", "")
	http.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		db.Exec("delete from a where id = " + r.FormValue("id"))
	})
	r := gin.Default()
	v1 := r.Group("/v1")
	v1.GET("/b", func(c *gin.Context) {
		db.Exec("delete from b where id = " + c.Query("id"))
	})
	r.Run()
}

func (s *server) handleC() http.HandlerFunc {
	prefix := "<p>"
	return func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, prefix+r.URL.Query().Get("m"))
	}
}

func (s *server) routes(mux *http.ServeMux) {
	mux.HandleFunc("/c", s.handleC())
	mux.HandleFunc("/d", s.handleD)
}

func (s *server) handleD(w http.ResponseWriter, r *http.Request) {
	s.db.Exec("delete from d where id = " + r.FormValue("id"))
}
`
	got := run("main.go", src)
	for _, k := range []string{fmt.Sprintf("main.go:18:%d", SQL), fmt.Sprintf("main.go:23:%d", SQL), fmt.Sprintf("main.go:31:%d", XSS), fmt.Sprintf("main.go:41:%d", SQL)} {
		if _, ok := got[k]; !ok {
			t.Errorf("%s not found: %v", k, got)
		}
	}
}

func TestGoTextTemplate(t *testing.T) {
	src := `package web

import (
	"net/http"
	"text/template"
)

var page = template.Must(template.New("p").Parse("<p>{{.}}</p>"))

func show(w http.ResponseWriter, r *http.Request) {
	%s
	page.Execute(w, r.FormValue("q"))
}
`
	goCase(t, "html", XSS, "web/t.go", fmt.Sprintf(src, ""))
	goCase(t, "plain", 0, "web/t.go", fmt.Sprintf(src, `w.Header().Set("Content-Type", "text/plain")`))
}

func TestGoWeakCrypto(t *testing.T) {
	src := `package sec

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"math/rand"
)

func Token(key []byte) string {
	_ = md5.Sum(key)
	h := sha1.New()
	h.Write(key)
	des.NewCipher(key)
	_ = sha256.Sum256(key)
	return string(rune(rand.Intn(100)))
}
`
	var got []string
	for _, f := range run("sec/t.go", src) {
		got = append(got, fmt.Sprintf("%d:%d", f.Line, f.Sink))
	}
	want := map[string]bool{fmt.Sprintf("12:%d", WeakHash): true, fmt.Sprintf("13:%d", WeakHash): true, fmt.Sprintf("15:%d", WeakCipher): true, fmt.Sprintf("17:%d", WeakRandom): true}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("got %v", got)
		}
	}
}

// Test files are not read, and a file that does not compile is still read
// around its broken part.
func TestGoTolerance(t *testing.T) {
	if got := run("web/h_test.go", goNetHead+"\tdb.Query(\"select \" + r.FormValue(\"x\"))\n}\n"); len(got) != 0 {
		t.Fatalf("test file read: %v", got)
	}
	broken := goNetHead + "\tx := ((( r.FormValue(\"x\")\n\tif {{ broken\n}\n\nfunc other(w http.ResponseWriter, r *http.Request) {\n\tdb.Query(\"select \" + r.FormValue(\"y\"))\n}\n"
	if got := run("web/b.go", broken); sinks(got) != SQL {
		t.Fatalf("flow after a broken function not found: %v", got)
	}
	for name, src := range map[string]string{
		"a.go": "package x\nfunc f( {", "b.go": "package x\nvar s = `open", "c.go": "package x\n/* open", "d.go": strings.Repeat("{", 20000),
		"e.go": "package x\nfunc f() {" + strings.Repeat("if x {", 3000), "f.go": "package x\ntype T struct { A T }\nfunc (t T) F() { t.F() }\n",
		"g.go": "package x\nfunc f(r *http.Request) { x := r.FormValue(\"a\")" + strings.Repeat(" + x", 100000) + " }\n",
		"h.go": "package x\nfunc f(r *http.Request) { r" + strings.Repeat(".X()", 100000) + " }\n", "i.go": "package x\nfunc f() { for range { switch { case: } } }",
		"k.go": strings.Repeat("var a [\n", 50000), "l.go": "package x\nfunc f() {\n" + strings.Repeat("for for for x[", 50000),
		"m.go": "package x\nfunc f(" + strings.Repeat("a [", 50000), "n.go": strings.Repeat("type T interface {\n", 30000),
		"o.go": "package x\nfunc f() {\n" + strings.Repeat("x := y[a, b, c, d, e, f\n", 30000), "p.go": strings.Repeat("func f() {\n", 30000),
		"j.go": "package x\nimport \"net/http\"\ntype I interface { M() }\ntype S struct { I }\nfunc (s S) M() { s.I.M() }\nfunc h(w http.ResponseWriter, r *http.Request) { var s S; s.M() }\n",
	} {
		start := time.Now()
		run(name, src)
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
}

// A long file in the style of real services: generics, closures, type
// switches, select, struct tags, iota, labels. The flow at its end must
// still be found.
func TestGoMessyFile(t *testing.T) {
	src := `package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type Level int

const (
	Debug Level = iota
	Info
	Warn
	Error
)

type Pair[K comparable, V any] struct {
	Key K   ` + "`json:\"key\"`" + `
	Val V   ` + "`json:\"val,omitempty\"`" + `
}

func Map[T, U any](xs []T, f func(T) U) []U {
	out := make([]U, 0, len(xs))
	for _, x := range xs {
		out = append(out, f(x))
	}
	return out
}

type Cache[T any] struct {
	mu    sync.RWMutex
	items map[string]T
}

func (c *Cache[T]) Get(k string) (T, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.items[k]
	return v, ok
}

type Event struct {
	Kind    string          ` + "`json:\"kind\"`" + `
	Payload json.RawMessage ` + "`json:\"payload\"`" + `
	At      time.Time
}

type App struct {
	db    *sql.DB
	cache *Cache[string]
	jobs  chan Event
	log   *log.Logger
}

var ErrGone = errors.New("gone")

func describe(v any) string {
	switch x := v.(type) {
	case nil:
		return "nil"
	case int, int64:
		return fmt.Sprint(x)
	case string:
		return x
	case fmt.Stringer:
		return x.String()
	default:
		return fmt.Sprintf("%T", x)
	}
}

func (a *App) worker(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
outer:
	for {
		select {
		case <-ctx.Done():
			break outer
		case ev, ok := <-a.jobs:
			if !ok {
				return
			}
			switch ev.Kind {
			case "a":
				fallthrough
			case "b":
				a.log.Println(describe(ev))
			default:
				continue
			}
		case <-ticker.C:
		}
	}
}

func sortPairs(ps []Pair[string, int]) {
	sort.Slice(ps, func(i, j int) bool { return ps[i].Val < ps[j].Val })
}

func (a *App) Search(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	terms := strings.Fields(r.URL.Query().Get("q"))
	quoted := Map(terms, func(s string) string { return "'" + s + "'" })
	var wg sync.WaitGroup
	results := make(chan string, len(quoted))
	for i := range quoted {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results <- quoted[i]
		}(i)
	}
	wg.Wait()
	close(results)
	if v, ok := a.cache.Get("x"); ok && v != "" {
		goto done
	}
	{
		where := strings.Join(quoted, ",")
		rows, err := a.db.QueryContext(ctx, "select * from docs where term in ("+where+")")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer rows.Close()
	}
done:
	json.NewEncoder(w).Encode(map[string]any{"level": Warn})
}
`
	got := run("service/app.go", src)
	if _, ok := got[fmt.Sprintf("service/app.go:131:%d", SQL)]; !ok || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

// Language features data passes through.
func TestGoLanguage(t *testing.T) {
	q := func(x string) string { return "\tdb.Query(\"select * from t where c = \" + " + x + ")\n" }
	for _, tc := range []struct {
		name, body, extra string
		want              Sink
	}{
		{"struct literal", "\tu := User{Name: r.FormValue(\"n\"), Age: 3}\n" + q("u.Name"), "", SQL},
		{"struct literal other field", "\tu := &User{Name: \"fixed\", Age: len(r.FormValue(\"n\"))}\n" + q("u.Name"), "", 0},
		{"positional literal", "\tu := User{r.FormValue(\"n\"), 3}\n" + q("u.Name"), "", SQL},
		{"write through pointer", "\tvar u User\n\tfill(&u, r)\n" + q("u.Name"), "func fill(u *User, r *http.Request) {\n\tu.Name = r.FormValue(\"n\")\n}\n", SQL},
		{"helper returns two values", "\tv, err := pick(r)\n\tif err != nil {\n\t\treturn\n\t}\n" + q("v"), "func pick(r *http.Request) (string, error) {\n\treturn r.FormValue(\"v\"), nil\n}\n", SQL},
		{"helper second value", "\t_, n := pick(r)\n" + q("n"), "func pick(r *http.Request) (string, string) {\n\treturn r.FormValue(\"v\"), \"id\"\n}\n", 0},
		{"named results", "\tv := named(r)\n" + q("v"), "func named(r *http.Request) (out string) {\n\tout = r.Header.Get(\"X\")\n\treturn\n}\n", SQL},
		{"range values", "\tfor _, v := range r.URL.Query()[\"ids\"] {\n" + q("v") + "\t}\n", "", SQL},
		{"range index", "\tfor i := range r.URL.Query()[\"ids\"] {\n\t\tdb.Query(fmt.Sprintf(\"select %d\", i))\n\t}\n", "", 0},
		{"range form keys", "\tr.ParseForm()\n\tfor k := range r.Form {\n" + q("k") + "\t}\n", "", SQL},
		{"type assertion", "\tvar x any = r.FormValue(\"a\")\n\tif s, ok := x.(string); ok {\n" + q("s") + "\t}\n", "", SQL},
		{"type switch", "\tvar x any = r.FormValue(\"a\")\n\tswitch v := x.(type) {\n\tcase string:\n" + q("v") + "\t}\n", "", SQL},
		{"builder", "\tvar sb strings.Builder\n\tsb.WriteString(\"select \")\n\tsb.WriteString(r.FormValue(\"c\"))\n\tdb.Query(sb.String())\n", "", SQL},
		{"fprintf into builder", "\tvar sb strings.Builder\n\tfmt.Fprintf(&sb, \"select %s\", r.FormValue(\"c\"))\n\tdb.Query(sb.String())\n", "", SQL},
		{"switch with init", "\tswitch m := r.FormValue(\"m\"); m {\n\tcase \"a\":\n\t\tdb.Query(\"select \" + m)\n\t}\n", "", 0},
		{"tagless switch", "\tm := r.FormValue(\"m\")\n\tswitch {\n\tcase !allowed[m]:\n\t\treturn\n\tdefault:\n" + q("m") + "\t}\n", "", 0},
		{"closure call", "\tget := func(k string) string { return r.FormValue(k) }\n" + q("get(\"a\")"), "", SQL},
		{"deferred closure", "\tv := r.FormValue(\"a\")\n\tdefer func() {\n" + q("v") + "\t}()\n", "", SQL},
		{"slice of input", "\tids := []string{\"1\", r.FormValue(\"a\")}\n" + q("ids[0]"), "", 0},
		{"slice element", "\tids := []string{\"1\", r.FormValue(\"a\")}\n" + q("ids[1]"), "", SQL},
		{"append", "\tvar ids []string\n\tids = append(ids, r.FormValue(\"a\"))\n" + q("strings.Join(ids, \",\")"), "", SQL},
		{"map literal", "\tm := map[string]string{\"col\": \"name\", \"v\": r.FormValue(\"a\")}\n" + q("m[\"col\"]"), "", 0},
		{"raw string", "\tdb.Query(`select * from t where c = '` + r.FormValue(\"a\") + `'`)\n", "", SQL},
		{"slice expression", "\tdb.Query(\"select \" + r.FormValue(\"a\")[1:])\n", "", SQL},
		{"package helper in another file", "\t" + "lookup(r.FormValue(\"a\"))\n", "", SQL},
	} {
		files := []string{"web/handle.go", goNetHead + tc.body + "}\n" + tc.extra}
		if tc.name == "package helper in another file" {
			files = append(files, "web/repo.go", "package web\n\nfunc lookup(id string) {\n\tdb.Exec(\"delete from t where id = \" + id)\n}\n")
		}
		goCase(t, tc.name, tc.want, files...)
	}
}

func TestGoResty(t *testing.T) {
	src := `package c

import (
	"net/http"

	"github.com/go-resty/resty/v2"
)

func proxy(w http.ResponseWriter, r *http.Request) {
	client := resty.New()
	client.R().SetHeader("Accept", "application/json").Get(%s)
}
`
	goCase(t, "untrusted url", SSRF, "c/p.go", fmt.Sprintf(src, `r.FormValue("u")`))
	goCase(t, "fixed host", 0, "c/p.go", fmt.Sprintf(src, `"https://api.example.com/v1/" + r.FormValue("id")`))
}
