// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "sort"

// The fixtures given for the rule entries: each positive is found, each
// negative is not.
var rsFixtures = map[string][2]string{
	"sql-injection": {`use axum::extract::{Query, State};
use sqlx::PgPool;
use std::collections::HashMap;

pub async fn find(State(pool): State<PgPool>, Query(q): Query<HashMap<String, String>>) {
    let name = q.get("name").cloned().unwrap_or_default();
    let sql = format!("SELECT * FROM users WHERE name = '{}'", name);
    sqlx::query(&sql).fetch_all(&pool).await.unwrap();
}
`, `use axum::extract::{Query, State};
use sqlx::PgPool;
use std::collections::HashMap;

pub async fn find(State(pool): State<PgPool>, Query(q): Query<HashMap<String, String>>) {
    let name = q.get("name").cloned().unwrap_or_default();
    sqlx::query("SELECT * FROM users WHERE name = $1").bind(&name).fetch_all(&pool).await.unwrap();
}
`},
	"command-injection": {`use axum::extract::Query;
use std::collections::HashMap;
use std::process::Command;

pub async fn ping(Query(q): Query<HashMap<String, String>>) {
    let host = q.get("host").cloned().unwrap_or_default();
    Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", host)).output().unwrap();
}
`, `use axum::extract::Query;
use std::collections::HashMap;
use std::process::Command;

pub async fn ping(Query(q): Query<HashMap<String, String>>) {
    let host = q.get("host").cloned().unwrap_or_default();
    Command::new("ping").arg("-c").arg("1").arg(&host).output().unwrap();
}
`},
	"path-traversal": {`use axum::extract::Query;
use std::collections::HashMap;

pub async fn download(Query(q): Query<HashMap<String, String>>) -> String {
    let name = q.get("file").cloned().unwrap_or_default();
    std::fs::read_to_string(format!("/srv/files/{}", name)).unwrap_or_default()
}
`, `use axum::extract::Query;
use std::collections::HashMap;
use std::path::Path;

pub async fn download(Query(q): Query<HashMap<String, String>>) -> String {
    let name = q.get("file").cloned().unwrap_or_default();
    let base = Path::new(&name).file_name().and_then(|n| n.to_str()).unwrap_or("index.txt");
    std::fs::read_to_string(format!("/srv/files/{}", base)).unwrap_or_default()
}
`},
	"reflected-xss": {`use axum::extract::Query;
use axum::response::Html;
use std::collections::HashMap;

pub async fn hello(Query(q): Query<HashMap<String, String>>) -> Html<String> {
    let name = q.get("name").cloned().unwrap_or_default();
    Html(format!("<h1>Hello {}</h1>", name))
}
`, `use axum::extract::Query;
use axum::response::Html;
use std::collections::HashMap;

pub async fn hello(Query(q): Query<HashMap<String, String>>) -> Html<String> {
    let name = q.get("name").cloned().unwrap_or_default();
    Html(format!("<h1>Hello {}</h1>", html_escape::encode_text(&name)))
}
`},
	"open-redirect": {`use axum::extract::Query;
use axum::response::Redirect;
use std::collections::HashMap;

pub async fn login_done(Query(q): Query<HashMap<String, String>>) -> Redirect {
    let next = q.get("next").cloned().unwrap_or_default();
    Redirect::to(&next)
}
`, `use axum::extract::Query;
use axum::response::Redirect;
use std::collections::HashMap;

pub async fn login_done(Query(q): Query<HashMap<String, String>>) -> Redirect {
    let next = q.get("next").cloned().unwrap_or_default();
    Redirect::to(&format!("/profile/{}", urlencoding::encode(&next)))
}
`},
	"ssrf": {`use axum::extract::Query;
use std::collections::HashMap;

pub async fn fetch(Query(q): Query<HashMap<String, String>>) -> String {
    let url = q.get("url").cloned().unwrap_or_default();
    reqwest::get(&url).await.unwrap().text().await.unwrap()
}
`, `use axum::extract::Query;
use std::collections::HashMap;

pub async fn fetch(Query(q): Query<HashMap<String, String>>) -> String {
    let id = q.get("id").cloned().unwrap_or_default();
    reqwest::get(format!("https://api.example.com/users/{}", id)).await.unwrap().text().await.unwrap()
}
`},
	"code-injection": {`use axum::extract::Query;
use axum::response::Html;
use std::collections::HashMap;
use tera::{Context, Tera};

pub async fn preview(Query(q): Query<HashMap<String, String>>) -> Html<String> {
    let tpl = q.get("tpl").cloned().unwrap_or_default();
    Html(Tera::one_off(&tpl, &Context::new(), true).unwrap())
}
`, `use axum::extract::Query;
use axum::response::Html;
use std::collections::HashMap;
use tera::{Context, Tera};

pub async fn preview(Query(q): Query<HashMap<String, String>>) -> Html<String> {
    let mut ctx = Context::new();
    ctx.insert("name", &q.get("name").cloned().unwrap_or_default());
    Html(Tera::one_off("<p>{{ name }}</p>", &ctx, true).unwrap())
}
`},
	"weak-hash": {`pub fn etag(body: &[u8]) -> String {
    format!("{:x}", md5::compute(body))
}
`, `use sha2::{Digest, Sha256};

pub fn etag(body: &[u8]) -> String {
    format!("{:x}", Sha256::digest(body))
}
`},
}

var rsFixtureSinks = map[string]Sink{"sql-injection": SQL, "command-injection": Command, "path-traversal": Path, "reflected-xss": XSS,
	"open-redirect": Redirect, "ssrf": SSRF, "code-injection": Code, "weak-hash": WeakHash}

func init() {
	slugs := make([]string, 0, len(rsFixtures))
	for s := range rsFixtures {
		slugs = append(slugs, s)
	}
	sort.Strings(slugs)
	fs := make([]RuleFixture, 0, len(slugs))
	for _, s := range slugs {
		if sink, ok := rsFixtureSinks[s]; ok {
			fs = append(fs, RuleFixture{Slug: s, Sink: sink, Pos: rsFixtures[s][0], Neg: rsFixtures[s][1]})
		}
	}
	addFixtures("rust", fs)
}
