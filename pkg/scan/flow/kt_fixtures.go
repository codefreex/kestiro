// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

// ktFixtures are one small vulnerable file and its safe version per rule.
var ktFixtures = []struct {
	slug     string
	want     Sink
	pos, neg string
}{
	{"sql-injection", SQL,
		`@RestController class A(val jdbc: JdbcTemplate) { @GetMapping("/a") fun a(@RequestParam id: String) = jdbc.queryForList("select * from t where id = '$id'") }`,
		`@RestController class A(val jdbc: JdbcTemplate) { @GetMapping("/a") fun a(@RequestParam id: String) = jdbc.queryForList("select * from t where id = ?", id) }`},
	{"command-injection", Command,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam h: String) = Runtime.getRuntime().exec("ping -c 1 $h") }`,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam h: String) = Runtime.getRuntime().exec(arrayOf("ping", "-c", "1", "example.com")) }`},
	{"path-traversal", Path,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam f: String) = java.io.File("/data", f).readText() }`,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam f: String) = java.io.File("/data", java.io.File(f).name).readText() }`},
	{"reflected-xss", XSS,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam q: String) = "<p>$q</p>" }`,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam q: String) = "<p>${HtmlUtils.htmlEscape(q)}</p>" }`},
	{"open-redirect", Redirect,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam u: String, response: HttpServletResponse) = response.sendRedirect(u) }`,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam u: String, response: HttpServletResponse) = response.sendRedirect("/home") }`},
	{"ssrf", SSRF,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam u: String) = java.net.URL(u).readText() }`,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam u: String) = java.net.URL("https://api.example.com/items/$u").readText() }`},
	{"code-injection", Code,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam x: String) = javax.script.ScriptEngineManager().getEngineByName("js").eval(x) }`,
		`@RestController class A { @GetMapping("/a") fun a(@RequestParam x: String) = javax.script.ScriptEngineManager().getEngineByName("js").eval("1 + 1") }`},
	{"unsafe-deserialization", Deserialize,
		`@RestController class A { @PostMapping("/a") fun a(request: HttpServletRequest) = java.io.ObjectInputStream(request.inputStream).readObject() }`,
		`@RestController class A { @PostMapping("/a") fun a(request: HttpServletRequest) = java.io.ObjectInputStream(java.io.FileInputStream("/etc/app/state.bin")).readObject() }`},
	{"weak-hash", WeakHash,
		`class H { fun h(b: ByteArray) = java.security.MessageDigest.getInstance("MD5").digest(b) }`,
		`class H { fun h(b: ByteArray) = java.security.MessageDigest.getInstance("SHA-256").digest(b) }`},
	{"predictable-random", WeakRandom,
		`class T { fun token() = java.util.Random().nextLong().toString() }`,
		`class T { fun token() = java.security.SecureRandom().nextLong().toString() }`},
}

func init() {
	fs := make([]RuleFixture, 0, len(ktFixtures))
	for _, f := range ktFixtures {
		fs = append(fs, RuleFixture{Slug: f.slug, Sink: f.want, Pos: f.pos, Neg: f.neg})
	}
	addFixtures("kotlin", fs)
}
