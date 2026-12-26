// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func rsCase(t *testing.T, name string, want Sink, files ...string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		got := run(files...)
		if sinks(got) != want {
			t.Fatalf("sinks %b, want %b: %v", sinks(got), want, got)
		}
	})
}

const rsAxumHead = `use axum::{extract::{Query, Path, Json, Form, State}, response::{Html, Redirect, IntoResponse}, routing::get, Router};
use serde::Deserialize;
use sqlx::PgPool;
use std::collections::HashMap;
use std::process::Command;
use std::fs;

#[derive(Deserialize)]
pub struct Params {
    pub name: String,
    pub id: i64,
}

const BASE: &str = "/srv/data";
static ALLOWED: [&str; 2] = ["name", "price"];

pub async fn handle(State(pool): State<PgPool>, Query(q): Query<Params>) -> impl IntoResponse {
`

// Each sink reached from an axum Query extractor, and a safe version.
func TestRustAxumSinks(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"sql format", "    let sql = format!(\"SELECT * FROM users WHERE name = '{}'\", q.name);\n    sqlx::query(&sql).fetch_all(&pool).await.unwrap();\n", SQL},
		{"sql bind", "    sqlx::query(\"SELECT * FROM users WHERE name = $1\").bind(&q.name).fetch_all(&pool).await.unwrap();\n", 0},
		{"sql number field", "    let sql = format!(\"SELECT * FROM users WHERE id = {}\", q.id);\n    sqlx::query(&sql).fetch_all(&pool).await.unwrap();\n", 0},
		{"sql concat", "    let sql = \"SELECT * FROM t WHERE c = '\".to_string() + &q.name + \"'\";\n    sqlx::query_as::<_, (i64,)>(&sql).fetch_one(&pool).await.unwrap();\n", SQL},
		{"sql inline capture", "    let name = &q.name;\n    pool.execute(format!(\"DELETE FROM t WHERE n = '{name}'\").as_str()).await.unwrap();\n", SQL},
		{"sql query builder push", "    let mut qb = sqlx::QueryBuilder::new(\"SELECT * FROM t WHERE name = \");\n    qb.push(format!(\"'{}'\", q.name));\n    qb.build().fetch_all(&pool).await.unwrap();\n", SQL},
		{"sql query builder bind", "    let mut qb = sqlx::QueryBuilder::new(\"SELECT * FROM t WHERE name = \");\n    qb.push_bind(q.name.clone());\n    qb.build().fetch_all(&pool).await.unwrap();\n", 0},
		{"sql macro", "    sqlx::query!(\"SELECT * FROM t WHERE n = $1\", q.name).fetch_all(&pool).await.unwrap();\n", 0},
		{"command program", "    Command::new(&q.name).output().unwrap();\n", Command},
		{"command shell", "    Command::new(\"sh\").arg(\"-c\").arg(format!(\"ls {}\", q.name)).output().unwrap();\n", Command},
		{"command shell args", "    Command::new(\"bash\").args([\"-c\", &q.name]).status().unwrap();\n", Command},
		{"command argument", "    Command::new(\"ls\").arg(\"-l\").arg(&q.name).output().unwrap();\n", 0},
		{"command escaped", "    Command::new(\"sh\").arg(\"-c\").arg(format!(\"ls {}\", shell_escape::escape(q.name.clone().into()))).output().unwrap();\n", 0},
		{"path read", "    let p = format!(\"{}/{}\", BASE, q.name);\n    fs::read_to_string(p).unwrap();\n", Path},
		{"path join", "    let p = std::path::Path::new(BASE).join(&q.name);\n    std::fs::File::open(p).unwrap();\n", Path},
		{"path file name", "    let f = std::path::Path::new(&q.name).file_name().unwrap().to_str().unwrap().to_string();\n    fs::remove_file(format!(\"{}/{}\", BASE, f)).unwrap();\n", 0},
		{"path canonical checked", "    let p = std::path::Path::new(BASE).join(&q.name).canonicalize().unwrap();\n    if !p.starts_with(BASE) {\n        return Html(String::new());\n    }\n    fs::read(p).unwrap();\n", 0},
		{"path canonical unchecked", "    let p = std::path::Path::new(BASE).join(&q.name).canonicalize().unwrap();\n    fs::read(p).unwrap();\n", Path},
		{"path tokio", "    tokio::fs::write(format!(\"/tmp/{}\", q.name), b\"x\").await.unwrap();\n", Path},
		{"ssrf", "    reqwest::get(&q.name).await.unwrap();\n", SSRF},
		{"ssrf fixed host", "    reqwest::get(format!(\"https://api.example.com/users/{}\", q.name)).await.unwrap();\n", 0},
		{"ssrf client", "    let client = reqwest::Client::new();\n    client.post(q.name.as_str()).send().await.unwrap();\n", SSRF},
		{"redirect", "    return Redirect::to(&q.name).into_response();\n", Redirect},
		{"redirect fixed", "    return Redirect::to(&format!(\"/users/{}\", urlencoding::encode(&q.name))).into_response();\n", 0},
		{"xss html", "    return Html(format!(\"<h1>Hello {}</h1>\", q.name));\n", XSS},
		{"xss escaped", "    return Html(format!(\"<h1>Hello {}</h1>\", html_escape::encode_text(&q.name)));\n", 0},
		{"xss number", "    return Html(format!(\"<h1>{}</h1>\", q.id));\n", 0},
		{"allowlist", "    let n = q.name.clone();\n    if !ALLOWED.contains(&n.as_str()) {\n        return Html(String::new());\n    }\n    sqlx::query(&format!(\"SELECT {} FROM t\", n)).fetch_all(&pool).await.unwrap();\n", 0},
		{"allowlist other value", "    let n = q.name.clone();\n    let m = q.name.clone();\n    if !ALLOWED.contains(&m.as_str()) {\n        return Html(String::new());\n    }\n    sqlx::query(&format!(\"SELECT {} FROM t\", n)).fetch_all(&pool).await.unwrap();\n", SQL},
		{"allowlist local", "    let n = q.name.clone();\n    if ![\"name\", \"price\"].contains(&n.as_str()) {\n        return Html(String::new());\n    }\n    sqlx::query(&format!(\"SELECT {} FROM t\", n)).fetch_all(&pool).await.unwrap();\n", 0},
		{"regex check", "    let n = q.name.clone();\n    if !regex::Regex::new(r\"^[a-z0-9]+$\").unwrap().is_match(&n) {\n        return Html(String::new());\n    }\n    sqlx::query(&format!(\"SELECT {} FROM t\", n)).fetch_all(&pool).await.unwrap();\n", 0},
		{"regex loose", "    let n = q.name.clone();\n    if !regex::Regex::new(r\".+\").unwrap().is_match(&n) {\n        return Html(String::new());\n    }\n    sqlx::query(&format!(\"SELECT {} FROM t\", n)).fetch_all(&pool).await.unwrap();\n", SQL},
		{"parsed number", "    let n: i64 = q.name.parse().unwrap();\n    sqlx::query(&format!(\"SELECT * FROM t WHERE id = {}\", n)).fetch_all(&pool).await.unwrap();\n", 0},
		{"turbofish number", "    let n = q.name.parse::<u32>().unwrap();\n    sqlx::query(&format!(\"SELECT * FROM t WHERE id = {}\", n)).fetch_all(&pool).await.unwrap();\n", 0},
		{"as cast", "    let n = q.name.len() as i64;\n    sqlx::query(&format!(\"SELECT * FROM t LIMIT {}\", n)).fetch_all(&pool).await.unwrap();\n", 0},
		{"chars check", "    let n = q.name.clone();\n    if !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {\n        return Html(String::new());\n    }\n    sqlx::query(&format!(\"SELECT {} FROM t\", n)).fetch_all(&pool).await.unwrap();\n", 0},
		{"compared", "    let mut order = q.name.clone();\n    if order != \"desc\" {\n        order = \"asc\".to_string();\n    }\n    sqlx::query(&format!(\"SELECT * FROM t ORDER BY id {}\", order)).fetch_all(&pool).await.unwrap();\n", 0},
	} {
		rsCase(t, tc.name, tc.want, "src/routes/h.rs", rsAxumHead+tc.body+"    Html(String::new())\n}\n")
	}
}

const rsAxumSQL = "    sqlx::query(&format!(\"SELECT * FROM t WHERE c = '{}'\", %s)).execute(&pool).await.unwrap();\n"

// Each axum extractor through to a query; the same extractor holding a
// number is not reported.
func TestRustAxumSources(t *testing.T) {
	head := `use axum::{extract::{Query, Path, Json, Form, RawQuery, State, Multipart}, http::HeaderMap, routing::{get, post}, Router};
use axum::body::Bytes;
use serde::Deserialize;
use sqlx::PgPool;
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct NewUser { pub name: String, pub age: u32, pub tags: Vec<String> }

pub fn router() -> Router {
    Router::new().route("/b", post(body_text)).route("/r", post(body_raw))
}

`
	for _, tc := range []struct {
		name, sig, pre, x string
		want              Sink
	}{
		{"path string", "Path(id): Path<String>", "", "id", SQL},
		{"path number", "Path(id): Path<u64>", "", "id", 0},
		{"path tuple", "Path((org, n)): Path<(String, u32)>", "", "org", SQL},
		{"path tuple number", "Path((org, n)): Path<(String, u32)>", "", "n", 0},
		{"json field", "Json(body): Json<NewUser>", "", "body.name", SQL},
		{"json number field", "Json(body): Json<NewUser>", "", "body.age", 0},
		{"json list field", "Json(body): Json<NewUser>", "", "body.tags.join(\",\")", SQL},
		{"form", "Form(f): Form<NewUser>", "", "f.name", SQL},
		{"query map", "Query(q): Query<HashMap<String, String>>", "    let v = q.get(\"id\").cloned().unwrap_or_default();\n", "v", SQL},
		{"query map typed number", "Query(q): Query<HashMap<String, i64>>", "", "q.len()", 0},
		{"raw query", "RawQuery(raw): RawQuery", "", "raw.unwrap_or_default()", SQL},
		{"headers", "headers: HeaderMap", "    let ua = headers.get(\"user-agent\").and_then(|v| v.to_str().ok()).unwrap_or(\"\");\n", "ua", SQL},
		{"multipart file name", "mut multipart: Multipart", "    let mut name = String::new();\n    while let Some(field) = multipart.next_field().await.unwrap() {\n        name = field.file_name().unwrap().to_string();\n    }\n", "name", SQL},
		{"whole extractor", "params: Query<NewUser>", "", "params.name", SQL},
		{"extractor into inner", "params: Query<NewUser>", "    let p = params.0;\n", "p.name", SQL},
	} {
		src := head + "pub async fn h(State(pool): State<PgPool>, " + tc.sig + ") -> String {\n" + tc.pre + fmt.Sprintf(rsAxumSQL, tc.x) + "    String::new()\n}\n"
		rsCase(t, tc.name, tc.want, "src/web.rs", src)
	}
	body := head + "pub async fn body_text(State(pool): State<PgPool>, body: String) {\n" + fmt.Sprintf(rsAxumSQL, "body") + "}\n" +
		"pub async fn body_raw(State(pool): State<PgPool>, b: Bytes) {\n    let s = String::from_utf8_lossy(&b).to_string();\n" + fmt.Sprintf(rsAxumSQL, "s") + "}\n" +
		"pub async fn helper(pool: &PgPool, text: String) {\n" + fmt.Sprintf(rsAxumSQL, "text") + "}\n"
	got := run("src/web.rs", body)
	if len(got) != 2 {
		t.Fatalf("body extractors: want two findings (not the helper), got %v", got)
	}
}

// A handler written as a closure inside the router.
func TestRustAxumClosureHandler(t *testing.T) {
	src := `use axum::{extract::Query, routing::get, Router};
use std::collections::HashMap;

#[tokio::main]
async fn main() {
    let app = Router::new().route("/run", get(|Query(q): Query<HashMap<String, String>>| async move {
        let cmd = q.get("cmd").cloned().unwrap_or_default();
        std::process::Command::new(cmd).output().unwrap();
        "ok"
    }));
    axum::serve(listener, app).await.unwrap();
}
`
	rsCase(t, "closure", Command, "src/main.rs", src)
	rsCase(t, "closure fixed", 0, "src/main.rs", strings.Replace(src, "Command::new(cmd)", "Command::new(\"uptime\")", 1))
}

const rsActixHead = `use actix_web::{get, post, web, App, HttpRequest, HttpResponse, HttpServer, Responder};
use actix_web::http::header::{self, ContentType};
use serde::Deserialize;

#[derive(Deserialize)]
struct Info { name: String, id: u32 }

`

func TestRustActix(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      Sink
	}{
		{"query xss", "#[get(\"/hi\")]\nasync fn hi(q: web::Query<Info>) -> impl Responder {\n    HttpResponse::Ok().content_type(\"text/html\").body(format!(\"<p>{}</p>\", q.name))\n}\n", XSS},
		{"query plain text", "#[get(\"/hi\")]\nasync fn hi(q: web::Query<Info>) -> impl Responder {\n    HttpResponse::Ok().body(format!(\"<p>{}</p>\", q.name))\n}\n", 0},
		{"content type html", "#[get(\"/hi\")]\nasync fn hi(q: web::Query<Info>) -> impl Responder {\n    HttpResponse::Ok().content_type(ContentType::html()).body(q.into_inner().name)\n}\n", XSS},
		{"insert header html", "#[get(\"/hi\")]\nasync fn hi(q: web::Query<Info>) -> HttpResponse {\n    HttpResponse::Ok().insert_header(ContentType::html()).body(q.name.clone())\n}\n", XSS},
		{"escaped", "#[get(\"/hi\")]\nasync fn hi(q: web::Query<Info>) -> impl Responder {\n    HttpResponse::Ok().content_type(\"text/html\").body(format!(\"<p>{}</p>\", html_escape::encode_text(&q.name)))\n}\n", 0},
		{"number", "#[get(\"/hi\")]\nasync fn hi(q: web::Query<Info>) -> impl Responder {\n    HttpResponse::Ok().content_type(\"text/html\").body(format!(\"<p>{}</p>\", q.id))\n}\n", 0},
		{"path redirect", "#[get(\"/go/{to}\")]\nasync fn go(path: web::Path<String>) -> HttpResponse {\n    let to = path.into_inner();\n    HttpResponse::Found().append_header((\"Location\", to)).finish()\n}\n", Redirect},
		{"redirect constant header", "#[get(\"/go/{to}\")]\nasync fn go(path: web::Path<String>) -> HttpResponse {\n    HttpResponse::Found().insert_header((header::LOCATION, path.into_inner())).finish()\n}\n", Redirect},
		{"redirect fixed", "#[get(\"/go/{to}\")]\nasync fn go(path: web::Path<String>) -> HttpResponse {\n    let _to = path.into_inner();\n    HttpResponse::Found().append_header((\"Location\", \"/home\")).finish()\n}\n", 0},
		{"path number", "#[get(\"/f/{id}\")]\nasync fn f(path: web::Path<u32>) -> actix_files::NamedFile {\n    actix_files::NamedFile::open(format!(\"/srv/{}\", path.into_inner())).unwrap()\n}\n", 0},
		{"named file", "#[get(\"/f/{name}\")]\nasync fn f(path: web::Path<String>) -> actix_files::NamedFile {\n    actix_files::NamedFile::open(format!(\"/srv/{}\", path.into_inner())).unwrap()\n}\n", Path},
		{"json body", "#[post(\"/u\")]\nasync fn u(body: web::Json<Info>) -> HttpResponse {\n    std::fs::write(&body.name, \"x\").unwrap();\n    HttpResponse::Ok().finish()\n}\n", Path},
		{"form body", "#[post(\"/u\")]\nasync fn u(form: web::Form<Info>) -> HttpResponse {\n    let f = form.into_inner();\n    std::fs::write(f.name, \"x\").unwrap();\n    HttpResponse::Ok().finish()\n}\n", Path},
		{"string body", "#[post(\"/u\")]\nasync fn u(body: String) -> HttpResponse {\n    std::process::Command::new(\"sh\").arg(\"-c\").arg(&body).spawn().unwrap();\n    HttpResponse::Ok().finish()\n}\n", Command},
		{"bytes body", "#[post(\"/u\")]\nasync fn u(body: web::Bytes) -> HttpResponse {\n    let s = String::from_utf8(body.to_vec()).unwrap();\n    std::fs::remove_file(s).unwrap();\n    HttpResponse::Ok().finish()\n}\n", Path},
		{"string param of a helper", "fn helper(body: String) {\n    std::process::Command::new(\"sh\").arg(\"-c\").arg(&body).spawn().unwrap();\n}\n", 0},
		{"request query string", "async fn idx(req: HttpRequest) -> HttpResponse {\n    let q = req.query_string().to_string();\n    reqwest::get(q).await.unwrap();\n    HttpResponse::Ok().finish()\n}\n", SSRF},
		{"request match info get", "async fn idx(req: HttpRequest) -> HttpResponse {\n    let name = req.match_info().get(\"name\").unwrap_or(\"x\");\n    std::fs::read(name).unwrap();\n    HttpResponse::Ok().finish()\n}\n", Path},
		{"request match info query", "async fn idx(req: HttpRequest) -> HttpResponse {\n    let name: String = req.match_info().query(\"name\").parse().unwrap();\n    std::fs::read(name).unwrap();\n    HttpResponse::Ok().finish()\n}\n", Path},
		{"request match info number", "async fn idx(req: HttpRequest) -> HttpResponse {\n    let id: u32 = req.match_info().query(\"id\").parse().unwrap();\n    std::fs::read(format!(\"/srv/{}\", id)).unwrap();\n    HttpResponse::Ok().finish()\n}\n", 0},
		{"request header", "async fn idx(req: HttpRequest) -> HttpResponse {\n    let h = req.headers().get(\"X-Target\").unwrap().to_str().unwrap();\n    reqwest::get(h).await.unwrap();\n    HttpResponse::Ok().finish()\n}\n", SSRF},
		{"request path", "async fn idx(req: HttpRequest) -> HttpResponse {\n    let p = req.path();\n    HttpResponse::Ok().content_type(\"text/html; charset=utf-8\").body(format!(\"<a>{}</a>\", p))\n}\n", XSS},
		{"request method only", "async fn idx(req: HttpRequest) -> HttpResponse {\n    let m = req.method().to_string();\n    HttpResponse::Ok().content_type(\"text/html\").body(format!(\"<a>{}</a>\", m))\n}\n", 0},
	} {
		rsCase(t, tc.name, tc.want, "src/handlers.rs", rsActixHead+tc.src)
	}
}

func TestRustRocket(t *testing.T) {
	head := `#[macro_use] extern crate rocket;
use rocket::response::{content::RawHtml, Redirect};
use rocket::form::Form;
use rocket::serde::json::Json;

#[derive(FromForm, Deserialize)]
struct Login { user: String, pin: u32 }

`
	for _, tc := range []struct {
		name, src string
		want      Sink
	}{
		{"route param html", "#[get(\"/hello/<name>\")]\nfn hello(name: &str) -> RawHtml<String> {\n    RawHtml(format!(\"<h1>{}</h1>\", name))\n}\n", XSS},
		{"route param escaped", "#[get(\"/hello/<name>\")]\nfn hello(name: &str) -> RawHtml<String> {\n    RawHtml(format!(\"<h1>{}</h1>\", html_escape::encode_text(name)))\n}\n", 0},
		{"query param redirect", "#[get(\"/go?<next>\")]\nfn go(next: Option<String>) -> Redirect {\n    Redirect::to(next.unwrap_or_default())\n}\n", Redirect},
		{"number param", "#[get(\"/n/<id>\")]\nfn n(id: i32) -> RawHtml<String> {\n    RawHtml(format!(\"<h1>{}</h1>\", id))\n}\n", 0},
		{"path segments", "#[get(\"/files/<file..>\")]\nasync fn files(file: std::path::PathBuf) -> Option<rocket::fs::NamedFile> {\n    rocket::fs::NamedFile::open(std::path::Path::new(\"static/\").join(file)).await.ok()\n}\n", Path},
		{"form guard", "#[post(\"/login\", data = \"<login>\")]\nfn login(login: Form<Login>) -> RawHtml<String> {\n    RawHtml(format!(\"<p>{}</p>\", login.user))\n}\n", XSS},
		{"form guard number", "#[post(\"/login\", data = \"<login>\")]\nfn login(login: Form<Login>) -> RawHtml<String> {\n    RawHtml(format!(\"<p>{}</p>\", login.pin))\n}\n", 0},
		{"json guard", "#[post(\"/j\", data = \"<body>\")]\nfn j(body: Json<Login>) -> String {\n    std::fs::read_to_string(&body.user).unwrap()\n}\n", Path},
		{"redirect fixed", "#[get(\"/go?<next>\")]\nfn go(next: Option<String>) -> Redirect {\n    let _ = next;\n    Redirect::to(\"/home\")\n}\n", 0},
		{"unrouted parameter", "#[get(\"/x\")]\nfn x(state: &str) -> RawHtml<String> {\n    RawHtml(format!(\"<p>{}</p>\", state))\n}\n", 0},
	} {
		rsCase(t, tc.name, tc.want, "src/main.rs", head+tc.src)
	}
}

func TestRustHyperWarp(t *testing.T) {
	src := `use hyper::{Body, Request, Response};
use std::convert::Infallible;

async fn handle(req: Request<Body>) -> Result<Response<Body>, Infallible> {
    let q = req.uri().query().unwrap_or("").to_string();
    %s
    Ok(Response::new(Body::empty()))
}
`
	rsCase(t, "uri query", SSRF, "src/server.rs", fmt.Sprintf(src, "reqwest::get(q).await.unwrap();"))
	rsCase(t, "uri query fixed", 0, "src/server.rs", fmt.Sprintf(src, "let _ = q; reqwest::get(\"https://example.com/\").await.unwrap();"))
	rsCase(t, "body", Path, "src/server.rs", fmt.Sprintf(src, "let b = hyper::body::to_bytes(req.into_body()).await.unwrap();\n    std::fs::write(String::from_utf8_lossy(&b).to_string(), \"\").unwrap();"))
	rsCase(t, "header html", XSS, "src/server.rs", fmt.Sprintf(src, "let h = req.headers().get(\"x\").unwrap().to_str().unwrap();\n    return Ok(Response::builder().header(\"Content-Type\", \"text/html\").body(Body::from(format!(\"<b>{}</b>\", h))).unwrap());"))
	rsCase(t, "header plain", 0, "src/server.rs", fmt.Sprintf(src, "let h = req.headers().get(\"x\").unwrap().to_str().unwrap();\n    return Ok(Response::builder().header(\"Content-Type\", \"text/plain\").body(Body::from(format!(\"<b>{}</b>\", h))).unwrap());"))
	rsCase(t, "builder location", Redirect, "src/server.rs", fmt.Sprintf(src, "return Ok(Response::builder().status(302).header(hyper::header::LOCATION, q).body(Body::empty()).unwrap());"))
	warp := `use warp::Filter;
use std::collections::HashMap;

pub fn page(p: HashMap<String, String>) -> impl warp::Reply {
    warp::reply::html(format!("<p>{}</p>", p.get("n").cloned().unwrap_or_default()))
}

pub async fn run(req: http::Request<warp::hyper::Body>) {
    let q = req.uri().query().unwrap_or_default().to_string();
    warp::reply::html(format!("<p>{}</p>", q));
}
`
	rsCase(t, "warp html", XSS, "src/w.rs", warp)
	rsCase(t, "warp escaped", 0, "src/w.rs", strings.ReplaceAll(warp, "format!(\"<p>{}</p>\", q)", "format!(\"<p>{}</p>\", html_escape::encode_text(&q))"))
	hyperClient := "use hyper::{Body, Client, Request};\nasync fn h(req: Request<Body>) {\n    let u: hyper::Uri = req.uri().query().unwrap().parse().unwrap();\n    hyper::Client::new().get(u).await.unwrap();\n}\n"
	rsCase(t, "hyper client", SSRF, "src/hc.rs", hyperClient)
}

// An axum handler calls a function of another module by its full path; the
// query is built there.
func TestRustAcrossModules(t *testing.T) {
	routes := `use axum::extract::{Query, State};
use serde::Deserialize;
use sqlx::PgPool;

#[derive(Deserialize)]
pub struct Lookup { pub id: String }

pub async fn show(State(pool): State<PgPool>, Query(q): Query<Lookup>) -> String {
    crate::db::users::find(&pool, &q.id).await;
    String::new()
}
`
	db := `use sqlx::PgPool;

pub async fn find(pool: &PgPool, id: &str) {
    let sql = format!("SELECT * FROM users WHERE id = '{}'", id);
    sqlx::query(&sql).fetch_one(pool).await.unwrap();
}

pub async fn find_safe(pool: &PgPool, id: &str) {
    sqlx::query("SELECT * FROM users WHERE id = $1").bind(id).fetch_one(pool).await.unwrap();
}
`
	main := "mod db;\nmod routes;\n\nfn main() {}\n"
	dbmod := "pub mod users;\n"
	got := run("src/routes/users.rs", routes, "src/db/users.rs", db, "src/main.rs", main, "src/db/mod.rs", dbmod)
	f, ok := got[fmt.Sprintf("src/db/users.rs:5:%d", SQL)]
	if !ok || f.SourceFile != "src/routes/users.rs" || f.SourceLine != 8 || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
	safe := strings.Replace(routes, "users::find(", "users::find_safe(", 1)
	if got := run("src/routes/users.rs", safe, "src/db/users.rs", db); len(got) != 0 {
		t.Fatalf("parameterised query reported: %v", got)
	}
	// The same call through "use" imports, a module alias and super::.
	for name, call := range map[string]string{
		"use item":      "use crate::db::users::find;\n%s    find(&pool, &q.id).await;\n",
		"use module":    "use crate::db::users;\n%s    users::find(&pool, &q.id).await;\n",
		"use group":     "use crate::db::{self, users as u};\n%s    u::find(&pool, &q.id).await;\n",
		"super path":    "%s    super::super::db::users::find(&pool, &q.id).await;\n",
		"crate by name": "%s    app::db::users::find(&pool, &q.id).await;\n",
	} {
		parts := strings.SplitN(call, "%s", 2)
		src := parts[0] + strings.Replace(routes, "    crate::db::users::find(&pool, &q.id).await;\n", parts[1], 1)
		if name == "crate by name" {
			got := run("app/src/routes/users.rs", src, "app/src/db/users.rs", db)
			if _, ok := got[fmt.Sprintf("app/src/db/users.rs:5:%d", SQL)]; !ok {
				t.Errorf("%s: got %v", name, got)
			}
			continue
		}
		got := run("src/routes/users.rs", src, "src/db/users.rs", db)
		if _, ok := got[fmt.Sprintf("src/db/users.rs:5:%d", SQL)]; !ok {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

// An actix handler calls a method of a struct defined in another module,
// held in the application state; the impl is in a third file.
func TestRustMethodAcrossModules(t *testing.T) {
	handler := `use actix_web::{get, web, HttpResponse};
use crate::state::AppState;
use crate::services::users::UserService;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Q { pub name: String }

#[get("/users")]
pub async fn list(data: web::Data<AppState>, q: web::Query<Q>) -> HttpResponse {
    data.users.search(&q.name);
    HttpResponse::Ok().finish()
}

#[get("/users2")]
pub async fn list2(data: web::Data<AppState>, q: web::Query<Q>) -> HttpResponse {
    let svc = UserService::new(data.pool.clone());
    svc.search(&q.name);
    HttpResponse::Ok().finish()
}
`
	state := `use crate::services::users::UserService;
use r2d2_sqlite::SqliteConnectionManager;

pub struct AppState {
    pub users: UserService,
    pub pool: r2d2::Pool<SqliteConnectionManager>,
}
`
	svc := `use rusqlite::Connection;

pub struct UserService {
    pool: r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>,
}
`
	impls := `use super::users::UserService;

impl UserService {
    pub fn new(pool: r2d2::Pool<r2d2_sqlite::SqliteConnectionManager>) -> Self {
        Self { pool }
    }

    pub fn search(&self, name: &str) {
        let conn = self.pool.get().unwrap();
        conn.execute(&format!("DELETE FROM users WHERE name = '{}'", name), []).unwrap();
    }
}
`
	got := run("src/handlers/users.rs", handler, "src/state.rs", state, "src/services/users.rs", svc, "src/services/users_impl.rs", impls)
	if _, ok := got[fmt.Sprintf("src/services/users_impl.rs:10:%d", SQL)]; !ok || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
	if f := got[fmt.Sprintf("src/services/users_impl.rs:10:%d", SQL)]; len(f.Steps) < 2 {
		t.Fatalf("steps: %v", f.Steps)
	}
	safe := strings.Replace(impls, `conn.execute(&format!("DELETE FROM users WHERE name = '{}'", name), [])`, `conn.execute("DELETE FROM users WHERE name = ?1", [name])`, 1)
	if got := run("src/handlers/users.rs", handler, "src/state.rs", state, "src/services/users.rs", svc, "src/services/users_impl.rs", safe); len(got) != 0 {
		t.Fatalf("placeholder reported: %v", got)
	}
}

// Calls through a trait: a trait object, a generic bound, and a default
// method.
func TestRustTraits(t *testing.T) {
	src := `use axum::extract::Query;
use std::collections::HashMap;
use std::sync::Arc;

pub trait Store {
    fn load(&self, key: &str) -> String;
    fn load_twice(&self, key: &str) -> String {
        self.load(key)
    }
}

pub struct Disk;

impl Store for Disk {
    fn load(&self, key: &str) -> String {
        std::fs::read_to_string(format!("/data/{}", key)).unwrap()
    }
}

pub async fn by_object(store: Arc<dyn Store>, Query(q): Query<HashMap<String, String>>) {
    store.load(&q["k"]);
}

pub async fn by_generic<S: Store>(store: &S, Query(q): Query<HashMap<String, String>>) {
    store.load(&q["k"]);
}

pub async fn by_default(store: Disk, Query(q): Query<HashMap<String, String>>) {
    store.load_twice(&q["k"]);
}
`
	got := run("src/store.rs", src)
	if _, ok := got[fmt.Sprintf("src/store.rs:16:%d", Path)]; !ok {
		t.Fatalf("got %v", got)
	}
	safe := strings.Replace(src, `format!("/data/{}", key)`, `format!("/data/{}", key.len())`, 1)
	if got := run("src/store.rs", safe); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

// Query text for the other database crates; placeholders are safe.
func TestRustDatabases(t *testing.T) {
	head := "use axum::extract::Query;\nuse std::collections::HashMap;\n%s\n\npub async fn h(Query(q): Query<HashMap<String, String>>, %s) {\n    let v = q.get(\"v\").unwrap().clone();\n"
	for _, tc := range []struct {
		name, use, param, body string
		want                   Sink
	}{
		{"diesel", "use diesel::prelude::*;\nuse diesel::sql_query;", "conn: &mut PgConnection", "    sql_query(format!(\"SELECT * FROM t WHERE v = '{}'\", v)).execute(conn).unwrap();\n", SQL},
		{"diesel bind", "use diesel::prelude::*;\nuse diesel::sql_query;", "conn: &mut PgConnection", "    sql_query(\"SELECT * FROM t WHERE v = $1\").bind::<diesel::sql_types::Text, _>(&v).execute(conn).unwrap();\n", 0},
		{"rusqlite", "use rusqlite::Connection;", "conn: &Connection", "    conn.query_row(&format!(\"SELECT * FROM t WHERE v = '{}'\", v), [], |r| r.get::<_, i64>(0)).unwrap();\n", SQL},
		{"rusqlite params", "use rusqlite::{params, Connection};", "conn: &Connection", "    conn.execute(\"INSERT INTO t (v) VALUES (?1)\", params![v]).unwrap();\n", 0},
		{"tokio postgres", "use tokio_postgres::Client;", "client: &Client", "    client.batch_execute(&format!(\"DELETE FROM t WHERE v = '{}'\", v)).await.unwrap();\n", SQL},
		{"tokio postgres placeholder", "use tokio_postgres::Client;", "client: &Client", "    client.query(\"SELECT * FROM t WHERE v = $1\", &[&v]).await.unwrap();\n", 0},
		{"mysql", "use mysql::prelude::*;\nuse mysql::PooledConn;", "conn: &mut PooledConn", "    conn.query_drop(format!(\"DELETE FROM t WHERE v = '{}'\", v)).unwrap();\n", SQL},
		{"named connection", "", "db: DbHandle", "    db.execute(&(\"DELETE FROM t WHERE v = '\".to_owned() + &v + \"'\")).unwrap();\n", SQL},
		{"http client query is not sql", "use reqwest::Client;", "client: &Client", "    client.get(\"https://api.example.com/s\").query(&[(\"q\", v)]).send().await.unwrap();\n", 0},
	} {
		rsCase(t, tc.name, tc.want, "src/db.rs", fmt.Sprintf(head, tc.use, tc.param)+tc.body+"}\n")
	}
}

func TestRustHTTPClients(t *testing.T) {
	head := "use actix_web::web;\nuse serde::Deserialize;\n#[derive(Deserialize)]\npub struct T { url: String }\n\npub async fn h(t: web::Query<T>) {\n"
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"ureq", "    ureq::get(&t.url).call().unwrap();\n", SSRF},
		{"ureq fixed", "    ureq::get(&format!(\"https://api.example.com/{}\", t.url)).call().unwrap();\n", 0},
		{"blocking", "    reqwest::blocking::get(t.url.as_str()).unwrap();\n", SSRF},
		{"client builder", "    let c = reqwest::Client::builder().timeout(std::time::Duration::from_secs(3)).build().unwrap();\n    c.get(&t.url).send().await.unwrap();\n", SSRF},
		{"client request", "    let c = reqwest::Client::new();\n    c.request(reqwest::Method::GET, &t.url).send().await.unwrap();\n", SSRF},
		{"surf", "    surf::get(&t.url).await.unwrap();\n", SSRF},
		{"encoded", "    reqwest::get(format!(\"https://x.example.com/?q={}\", urlencoding::encode(&t.url))).await.unwrap();\n", 0},
	} {
		rsCase(t, tc.name, tc.want, "src/c.rs", head+tc.body+"}\n")
	}
}

func TestRustTemplates(t *testing.T) {
	head := "use axum::{extract::Query, response::Html};\nuse std::collections::HashMap;\nuse tera::{Context, Tera};\nuse askama::Template;\n\n#[derive(Template)]\n#[template(path = \"hello.html\")]\nstruct Hello { name: String }\n\npub async fn h(Query(q): Query<HashMap<String, String>>, tera: Tera) -> Html<String> {\n    let name = q.get(\"name\").cloned().unwrap_or_default();\n    let mut ctx = Context::new();\n    ctx.insert(\"name\", &name);\n"
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"one off template text", "    Html(Tera::one_off(&name, &ctx, true).unwrap())\n", Code},
		{"one off without escaping", "    Html(Tera::one_off(\"<p>{{ name }}</p>\", &ctx, false).unwrap())\n", XSS},
		{"one off escaping", "    Html(Tera::one_off(\"<p>{{ name }}</p>\", &ctx, true).unwrap())\n", 0},
		{"render by name", "    Html(tera.render(\"hello.html\", &ctx).unwrap())\n", 0},
		{"render string", "    let mut t2 = Tera::default();\n    Html(t2.render_str(&name, &ctx).unwrap())\n", Code | XSS},
		{"askama", "    Html(Hello { name }.render().unwrap())\n", 0},
		{"maud", "    let m = maud::html! { p { (name) } };\n    Html(m.into_string())\n", 0},
	} {
		rsCase(t, tc.name, tc.want, "src/t.rs", head+tc.body+"}\n")
	}
}

func TestRustWeakHash(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      Sink
	}{
		{"md5 compute", "pub fn token(s: &str) -> String {\n    format!(\"{:x}\", md5::compute(s))\n}\n", WeakHash},
		{"md5 hasher", "use md5::{Md5, Digest};\npub fn token(s: &str) -> Vec<u8> {\n    let mut h = Md5::new();\n    h.update(s);\n    h.finalize().to_vec()\n}\n", WeakHash},
		{"sha1", "use sha1::{Sha1, Digest};\npub fn token(s: &str) -> Vec<u8> {\n    Sha1::digest(s.as_bytes()).to_vec()\n}\n", WeakHash},
		{"sha256", "use sha2::{Sha256, Digest};\npub fn token(s: &str) -> Vec<u8> {\n    let mut h = Sha256::new();\n    h.update(s);\n    h.finalize().to_vec()\n}\n", 0},
	} {
		rsCase(t, tc.name, tc.want, "src/h.rs", tc.src)
	}
}

// Language features data passes through, each with a version where it
// does not.
func TestRustLanguage(t *testing.T) {
	head := `use axum::extract::{Query, State};
use sqlx::PgPool;
use std::collections::HashMap;
use std::fmt::Write;

pub struct Filter { pub col: String, pub limit: u32 }
pub enum Mode { Fast, Slow(String) }

fn pick(m: &HashMap<String, String>) -> Option<String> {
    m.get("v").cloned()
}

fn fixed(_m: &HashMap<String, String>) -> String {
    "id".to_string()
}

pub async fn h(State(pool): State<PgPool>, Query(q): Query<HashMap<String, String>>) {
    let v = q.get("v").cloned().unwrap_or_default();
`
	run := func(x string) string {
		return "    sqlx::query(&format!(\"SELECT * FROM t WHERE c = '{}'\", " + x + ")).execute(&pool).await.unwrap();\n"
	}
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"match binding", "    let w = match q.get(\"v\") {\n        Some(s) => s.clone(),\n        None => return,\n    };\n" + run("w"), SQL},
		{"match literal arms", "    let w = match v.as_str() {\n        \"a\" => \"alpha\",\n        \"b\" => \"beta\",\n        _ => \"none\",\n    };\n" + run("w"), 0},
		{"match guard", "    let w = match v.len() {\n        n if n > 3 => v.clone(),\n        _ => String::new(),\n    };\n" + run("w"), SQL},
		{"if let", "    if let Some(s) = pick(&q) {\n" + run("s") + "    }\n", SQL},
		{"if let fixed", "    if let Some(_s) = pick(&q) {\n        let s = fixed(&q);\n" + run("s") + "    }\n", 0},
		{"let else", "    let Some(s) = q.get(\"v\") else { return; };\n" + run("s"), SQL},
		{"while let", "    let mut it = q.values();\n    while let Some(s) = it.next() {\n" + run("s") + "    }\n", SQL},
		{"for tuple", "    for (k, val) in q.iter() {\n        let _ = k;\n" + run("val") + "    }\n", SQL},
		{"block value", "    let w = {\n        let t = v.trim();\n        t.to_uppercase()\n    };\n" + run("w"), SQL},
		{"if value", "    let w = if v.is_empty() { \"none\".to_string() } else { v.clone() };\n" + run("w"), SQL},
		{"if value fixed", "    let w = if v.is_empty() { \"none\" } else { \"some\" };\n" + run("w"), 0},
		{"struct literal", "    let f = Filter { col: v.clone(), limit: 10 };\n" + run("f.col"), SQL},
		{"struct literal number", "    let f = Filter { col: \"id\".into(), limit: v.len() as u32 };\n" + run("f.limit"), 0},
		{"struct update", "    let base = Filter { col: \"id\".into(), limit: 1 };\n    let f = Filter { limit: 2, ..base };\n" + run("f.col"), 0},
		{"tuple", "    let pair = (\"id\", v.clone());\n" + run("pair.1"), SQL},
		{"tuple other", "    let pair = (\"id\", v.clone());\n" + run("pair.0"), 0},
		{"destructure", "    let (a, b) = (\"id\".to_string(), v.clone());\n    let _ = a;\n" + run("b"), SQL},
		{"closure", "    let wrap = |s: &str| format!(\"[{}]\", s);\n" + run("wrap(&v)"), SQL},
		{"closure fixed", "    let wrap = |_s: &str| \"x\".to_string();\n" + run("wrap(&v)"), 0},
		{"option map", "    let w = q.get(\"v\").map(|s| s.to_lowercase()).unwrap_or_default();\n" + run("w"), SQL},
		{"option map to number", "    let w = q.get(\"v\").map(|s| s.len()).unwrap_or(0);\n" + run("w"), 0},
		{"iterator chain", "    let w: Vec<String> = v.split(',').map(|s| s.trim().to_string()).collect();\n" + run("w.join(\",\")"), SQL},
		{"iterator to numbers", "    let w: Vec<i64> = v.split(',').filter_map(|s| s.parse().ok()).collect();\n" + run("w.len()"), 0},
		{"vec push", "    let mut parts = Vec::new();\n    parts.push(\"a\".to_string());\n    parts.push(v.clone());\n" + run("parts.join(\" \")"), SQL},
		{"string push", "    let mut s = String::from(\"x\");\n    s.push_str(&v);\n" + run("s"), SQL},
		{"write macro", "    let mut s = String::new();\n    write!(s, \"{}\", v).unwrap();\n" + run("s"), SQL},
		{"write macro fixed", "    let mut s = String::new();\n    write!(s, \"{}\", 42).unwrap();\n" + run("s"), 0},
		{"map insert", "    let mut m = HashMap::new();\n    m.insert(\"a\", \"fixed\".to_string());\n    m.insert(\"b\", v.clone());\n" + run("m[\"b\"]"), SQL},
		{"map insert other key", "    let mut m = HashMap::new();\n    m.insert(\"a\", \"fixed\".to_string());\n    m.insert(\"b\", v.clone());\n" + run("m.get(\"a\").unwrap()"), 0},
		{"enum payload", "    let m = Mode::Slow(v.clone());\n    if let Mode::Slow(s) = m {\n" + run("s") + "    }\n", SQL},
		{"shadowed", "    let v = 5;\n" + run("v"), 0},
		{"labeled loop", "    let mut out = String::new();\n    'outer: for c in v.chars() {\n        loop {\n            if c == 'x' { break 'outer; }\n            out.push(c);\n            break;\n        }\n    }\n" + run("out"), SQL},
		{"unsafe and async blocks", "    let w = unsafe { v.clone() };\n    let fut = async move { w };\n    let w2 = fut.await;\n" + run("w2"), SQL},
		{"question mark", "    let w = pick(&q).ok_or(\"no\").unwrap();\n" + run("w"), SQL},
		{"raw string", "    let sql = format!(r#\"SELECT * FROM \"t\" WHERE c = '{}'\"#, v);\n    sqlx::query(&sql).execute(&pool).await.unwrap();\n", SQL},
		{"format positional", "    let sql = format!(\"SELECT {1} FROM t WHERE c = '{0}'\", \"x\", v);\n    sqlx::query(&sql).execute(&pool).await.unwrap();\n", SQL},
		{"format named fixed", "    let sql = format!(\"SELECT * FROM t WHERE c = '{c}'\", c = \"id\");\n    let _ = &v;\n    sqlx::query(&sql).execute(&pool).await.unwrap();\n", 0},
		{"json macro", "    let body = serde_json::json!({\"a\": \"x\", \"b\": v});\n" + run("body[\"b\"]"), SQL},
	} {
		rsCase(t, tc.name, tc.want, "src/lang.rs", head+tc.body+"}\n")
	}
}

// A long file in the style of real services: generics, lifetimes, traits,
// macros, attributes, match, async, raw strings, nested modules. The flow
// at its end must still be found, and nothing else.
func TestRustMessyFile(t *testing.T) {
	src := `#![allow(dead_code, clippy::needless_lifetimes)]
//! Inventory service.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    fmt::{self, Display},
    sync::{atomic::{AtomicU64, Ordering}, Arc},
};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use thiserror::Error;
use tracing::{info, instrument, warn};

/* A block comment /* with a nested one */ still a comment. */

macro_rules! bail_status {
    ($code:expr, $msg:literal) => {
        return Err(AppError::Status($code, $msg.to_string()))
    };
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("status {0}: {1}")]
    Status(StatusCode, String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (code, msg) = match &self {
            AppError::Db(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            AppError::Status(c, m) => (*c, m.clone()),
        };
        (code, msg).into_response()
    }
}

#[derive(Clone)]
pub struct AppState {
    pool: PgPool,
    hits: Arc<AtomicU64>,
    names: Arc<BTreeMap<&'static str, u32>>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Item<'a> {
    #[serde(borrow)]
    pub sku: Cow<'a, str>,
    pub qty: u32,
}

pub trait Repo<T>: Send + Sync
where
    T: Clone,
{
    fn get(&self, id: u64) -> Option<T>;
    fn all<'r>(&'r self) -> Box<dyn Iterator<Item = &'r T> + 'r> {
        Box::new(std::iter::empty())
    }
}

struct Memory<T> {
    items: Vec<T>,
}

impl<T: Clone + Send + Sync> Repo<T> for Memory<T> {
    fn get(&self, id: u64) -> Option<T> {
        self.items.get(id as usize).cloned()
    }
}

impl<'a> Display for Item<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}", self.qty, self.sku)
    }
}

const PAGE: usize = 50;
static GREETING: &str = r##"Say "hi" #there"##;
const RAW: &[u8] = br#"bytes "here""#;

mod util {
    pub(crate) fn clamp<T: PartialOrd>(v: T, lo: T, hi: T) -> T {
        if v < lo { lo } else if v > hi { hi } else { v }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn it_clamps() {
            assert_eq!(super::clamp(5, 0, 3), 3);
        }
    }
}

#[derive(Deserialize)]
pub struct Paging {
    page: Option<usize>,
    order: Option<String>,
    q: Option<String>,
}

#[instrument(skip(state))]
async fn list<'a>(
    State(state): State<AppState>,
    Query(p): Query<Paging>,
) -> Result<Json<Vec<Item<'static>>>, AppError> {
    let page = util::clamp(p.page.unwrap_or(1), 1, 1000);
    let order = match p.order.as_deref() {
        Some("asc") | None => "ASC",
        Some("desc") => "DESC",
        Some(other) => {
            warn!(order = %other, "bad order");
            bail_status!(StatusCode::BAD_REQUEST, "bad order");
        }
    };
    state.hits.fetch_add(1, Ordering::Relaxed);
    let rows = sqlx::query(&format!(
        "SELECT sku, qty FROM items ORDER BY sku {} LIMIT {} OFFSET {}",
        order,
        PAGE,
        (page - 1) * PAGE
    ))
    .fetch_all(&state.pool)
    .await?;
    let items = rows
        .iter()
        .map(|r| Item { sku: Cow::Owned(r.get::<String, _>("sku")), qty: r.get::<i32, _>("qty") as u32 })
        .collect::<Vec<_>>();
    info!(count = items.len(), "listed");
    Ok(Json(items))
}

async fn one(State(state): State<AppState>, Path(id): Path<i64>) -> Result<impl IntoResponse, AppError> {
    let row = sqlx::query("SELECT sku FROM items WHERE id = $1")
        .bind(id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::Status(StatusCode::NOT_FOUND, "missing".into()))?;
    let sku: String = row.try_get("sku")?;
    Ok((StatusCode::OK, sku))
}

pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/items", get(list))
        .route("/items/:id", get(one))
        .with_state(state)
}

async fn search(State(state): State<AppState>, Query(p): Query<Paging>) -> Result<String, AppError> {
    let needle = p.q.clone().unwrap_or_default();
    let mut clauses: Vec<Cow<'_, str>> = vec![Cow::Borrowed("1 = 1")];
    if !needle.is_empty() {
        clauses.push(Cow::Owned(format!("sku LIKE '%{}%'", needle)));
    }
    let sql = format!("SELECT count(*) FROM items WHERE {}", clauses.join(" AND "));
    let n: i64 = sqlx::query_scalar(&sql).fetch_one(&state.pool).await?;
    Ok(n.to_string())
}
`
	got := run("src/lib.rs", src)
	if _, ok := got[fmt.Sprintf("src/lib.rs:170:%d", SQL)]; !ok || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

// Broken and hostile input neither stops the scan nor takes long, and a
// function after a broken one is still read.
func TestRustTolerance(t *testing.T) {
	broken := rsAxumHead + "    let x = ((( q.name\n    if {{ broken\n}\n\npub async fn other(Query(q): Query<Params>) {\n    std::fs::read(&q.name).unwrap();\n}\n"
	if got := run("src/b.rs", broken); sinks(got) != Path {
		t.Fatalf("flow after a broken function not found: %v", got)
	}
	if got := run("tests/api.rs", rsAxumHead+"    std::fs::read(&q.name).unwrap();\n    String::new()\n}\n"); len(got) != 0 {
		t.Fatalf("integration test file read: %v", got)
	}
	for name, src := range map[string]string{
		"a.rs": "fn f( {", "b.rs": "fn f() { let s = r#\"open", "c.rs": "/* open /* nested", "d.rs": strings.Repeat("{", 20000),
		"e.rs": "fn f() {" + strings.Repeat("if x {", 3000), "f.rs": "struct T { a: T }\nimpl T { fn f(&self) { self.f() } }\n",
		"g.rs": "use axum::extract::Query;\nfn f(Query(q): Query<String>) { let x = q.clone();" + strings.Repeat(" let x = x + &x;", 3000) + " }\n",
		"h.rs": "fn f(r: X) { r" + strings.Repeat(".x()", 50000) + "; }\n", "i.rs": "fn f() { match x { " + strings.Repeat("A => {", 5000) + " } }",
		"j.rs": strings.Repeat("impl<", 30000), "k.rs": "fn f() {\n" + strings.Repeat("let x = vec![", 30000), "l.rs": strings.Repeat("fn f() {\n", 30000),
		"m.rs": "fn f() -> " + strings.Repeat("Vec<", 40000), "n.rs": "fn f() { x" + strings.Repeat(" + y", 100000) + "; }",
		"o.rs": "fn f() { format!(\"" + strings.Repeat("{}", 20000) + "\"); }", "p.rs": "'a 'b '\\u{110000}' b'\\xff' r##\"x\"# \"\\",
		"q.rs": "trait T { fn f(&self) { self.g() } fn g(&self) { self.f() } }\nstruct S;\nimpl T for S {}\nfn h(axum::extract::Query(q): axum::extract::Query<String>) { S.f(); }\n",
	} {
		start := time.Now()
		run("src/"+name, src)
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
}

// Module names follow the crate layout.
func TestRustModuleNames(t *testing.T) {
	for p, want := range map[string]string{
		"src/main.rs": "rs:crate", "src/lib.rs": "rs:crate", "src/db/users.rs": "rs:crate/db/users", "src/db/mod.rs": "rs:crate/db",
		"crates/web-api/src/routes.rs": "rs:web_api/routes", "lib/x.rs": "rs:crate/lib/x",
	} {
		if got := rsModules(&file{Path: p}); got[0] != want {
			t.Errorf("%s: %v, want %s", p, got, want)
		}
	}
	if LangOf("src/a.rs") != "rust" {
		t.Fatal("rust not registered")
	}
}

// Dense syntax: the flow at the end of the file must survive all of it.
func TestRustSyntax(t *testing.T) {
	src := `use axum::extract::Query;
use std::collections::HashMap;

type Callback = Box<dyn Fn(&str) -> String + Send + Sync + 'static>;

pub struct Point<T> { x: T, y: T }

impl<T> From<(T, T)> for Point<T> {
    fn from((x, y): (T, T)) -> Self { Self { x, y } }
}

fn shapes(v: &[u8], n: u32, k: Vec<Vec<u8>>) -> usize {
    let a = n >> 2;
    let b = if n >= 3 && a > 1 { n << 1 } else { 0 };
    let c = matches!(v.first(), Some(b'a') | Some(b'b'));
    let r#type = '\'';
    let _bytes = b"raw\x00";
    let _rb = br##"x"#"##;
    let label = 'blk: {
        if c { break 'blk 1; }
        2
    };
    let class = match n {
        0 => "zero",
        1..=9 => "digit",
        x @ 10..=99 if x % 2 == 0 => "even",
        _ => "big",
    };
    let p = Point { x: 1, y: 2 };
    let Point { x, .. } = p;
    let s = &v[1..];
    let total: usize = k.iter().map(|row| row.len()).sum::<usize>() + s.len() + x as usize;
    let _ = (b, label, class, r#type, const { 3 });
    total
}

async fn helper<'a, F>(f: F, items: &'a [String]) -> Option<&'a String>
where
    F: Fn(&String) -> bool,
{
    items.iter().find(|s| f(s))
}

pub async fn last(Query(q): Query<HashMap<String, String>>) {
    let items: Vec<String> = q.values().cloned().collect();
    let first = helper(|s: &String| !s.is_empty(), &items).await.cloned().unwrap_or_default();
    #[allow(unused_variables)]
    let cb: Callback = Box::new(move |x| format!("{}{}", x, x));
    if let Some(v) = q.get("x") && !v.is_empty() {
        std::fs::remove_file(format!("/tmp/{}", first)).unwrap();
    }
}
`
	got := run("src/syntax.rs", src)
	if sinks(got) != Path || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

var rsFixtureSink = map[string]Sink{"sql-injection": SQL, "command-injection": Command, "path-traversal": Path, "reflected-xss": XSS,
	"open-redirect": Redirect, "ssrf": SSRF, "code-injection": Code, "weak-hash": WeakHash}

func TestRustFixtures(t *testing.T) {
	for slug, fx := range rsFixtures {
		rsCase(t, slug, rsFixtureSink[slug], "src/fixture.rs", fx[0])
		rsCase(t, slug+" safe", 0, "src/fixture.rs", fx[1])
	}
}

// A String body is the request only in a function a router is given; here
// the router is in another file.
func TestRustRegisteredBody(t *testing.T) {
	main := `use actix_web::{web, App, HttpServer};
mod handlers;

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| App::new().route("/run", web::post().to(handlers::create)))
        .bind(("127.0.0.1", 8080))?
        .run()
        .await
}
`
	handlers := `use actix_web::HttpResponse;

pub async fn create(body: String) -> HttpResponse {
    std::process::Command::new("sh").arg("-c").arg(&body).output().unwrap();
    HttpResponse::Ok().finish()
}
`
	rsCase(t, "registered", Command, "src/main.rs", main, "src/handlers.rs", handlers)
	rsCase(t, "not registered", 0, "src/main.rs", strings.Replace(main, "handlers::create", "handlers::other", 1), "src/handlers.rs", handlers)
	axum := "use axum::{routing::post, Router};\nmod api;\npub fn app() -> Router { Router::new().route(\"/x\", post(api::save)) }\n"
	api := "use axum::body::Bytes;\npub async fn save(b: Bytes) { std::fs::write(String::from_utf8_lossy(&b).to_string(), b\"\").unwrap(); }\n"
	rsCase(t, "axum registered", Path, "src/lib.rs", axum, "src/api.rs", api)
}
