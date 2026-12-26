// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func ktCase(t *testing.T, name string, want Sink, files ...string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		got := run(files...)
		if sinks(got) != want {
			t.Fatalf("sinks %b, want %b: %v", sinks(got), want, got)
		}
	})
}

const ktSpringHead = `package com.acme.web

import org.springframework.web.bind.annotation.*
import org.springframework.jdbc.core.JdbcTemplate
import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
import java.io.File
import java.net.URL
import java.sql.DriverManager

@RestController
@RequestMapping("/api")
class Api(private val jdbc: JdbcTemplate) {
    companion object {
        const val TABLE = "users"
        private val allowed = setOf("name", "email")
    }

    @GetMapping("/x")
    fun handle(@RequestParam id: String, @RequestParam n: Int, request: HttpServletRequest, response: HttpServletResponse): String {
`

const ktSpringTail = `
        return "ok"
    }
}
`

func TestKotlinSpring(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"sql template", `jdbc.queryForList("select * from $TABLE where id = '$id'")`, SQL},
		{"sql placeholder", `jdbc.queryForList("select * from $TABLE where id = ?", id)`, 0},
		{"sql number", `jdbc.queryForList("select * from users limit $n")`, 0},
		{"sql toInt", `val k = id.toInt()
        jdbc.queryForList("select * from users where id = $k")`, 0},
		{"sql toIntOrNull", `val k = id.toIntOrNull() ?: return "bad"
        jdbc.queryForList("select * from users where id = $k")`, 0},
		{"sql concat", `jdbc.update("delete from users where id = " + id)`, SQL},
		{"sql statement", `val st = DriverManager.getConnection("jdbc:h2:mem:x").createStatement()
        st.executeQuery("select * from t where a = '" + id + "'")`, SQL},
		{"sql typed statement", `val conn = DriverManager.getConnection("jdbc:h2:mem:x")
        val st: java.sql.Statement = conn.createStatement()
        st.execute("select * from t where a = '${id.trim()}'")`, SQL},
		{"sql prepared", `val conn = DriverManager.getConnection("jdbc:h2:mem:x")
        val ps = conn.prepareStatement("select * from t where a = ?")
        ps.setString(1, id)
        ps.executeQuery()`, 0},
		{"sql allowlist", `if (id in allowed) {
            jdbc.queryForList("select $id from users")
        }`, 0},
		{"sql allowlist contains", `if (listOf("a", "b").contains(id)) {
            jdbc.queryForList("select $id from users")
        }`, 0},
		{"sql pattern", `if (Regex("^[a-z0-9]+$").matches(id)) {
            jdbc.queryForList("select * from users where id = '$id'")
        }`, 0},
		{"sql pattern infix", `if (!(id matches Regex("^[0-9]+$"))) return "bad"
        jdbc.queryForList("select * from users where id = '$id'")`, 0},
		{"sql require pattern", `require(id.matches(Regex("[a-z]+")))
        jdbc.queryForList("select * from users where id = '$id'")`, 0},
		{"sql loose pattern", `if (Regex(".*").matches(id)) {
            jdbc.queryForList("select * from users where id = '$id'")
        }`, SQL},
		{"sql when compared", `val col = when (id) {
            "a" -> "name"
            else -> "email"
        }
        jdbc.queryForList("select $col from users")`, 0},
		{"sql when passes", `val col = when {
            id.isEmpty() -> "name"
            else -> id
        }
        jdbc.queryForList("select $col from users")`, SQL},
		{"sql if expression", `val col = if (id == "x") id else "name"
        jdbc.queryForList("select $col from users")`, 0},
		{"sql let", `id.let { jdbc.queryForList("select * from users where id = '$it'") }`, SQL},
		{"sql also safe", `id.toInt().also { jdbc.queryForList("select * from users where id = $it") }`, 0},
		{"sql map", `val ids = listOf(id).map { it.toInt() }
        jdbc.queryForList("select * from users where id in (${ids.joinToString(",")})")`, 0},
		{"sql map raw", `val ids = listOf(id).map { it.trim() }
        jdbc.queryForList("select * from users where id in (${ids.joinToString(",")})")`, SQL},
		{"sql destructure", `val (a, b) = Pair(id, "x")
        jdbc.queryForList("select * from users where id = '$a'")`, SQL},
		{"sql destructure safe", `val (a, b) = Pair(id, "x")
        jdbc.queryForList("select * from users where id = '$b'")`, 0},
		{"sql try expression", `val v = try { id.trim() } catch (e: Exception) { "" }
        jdbc.queryForList("select * from users where id = '$v'")`, SQL},
		{"command exec", `Runtime.getRuntime().exec("ping " + id)`, Command},
		{"command fixed", `Runtime.getRuntime().exec(arrayOf("ls", "-l"))`, 0},
		{"command builder shell", `ProcessBuilder(listOf("sh", "-c", "ls $id")).start()`, Command},
		{"command builder fixed", `ProcessBuilder(listOf("ls", "-l", "/tmp")).start()`, 0},
		{"path read", `File("/data/$id").readText()`, Path},
		{"path base name", `val name = File(id).name
        File("/data", name).readText()`, 0},
		{"path two args", `File("/data", id).delete()`, Path},
		{"path files", `java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/data", id))`, Path},
		{"path fixed", `File("/data/report.txt").readText()`, 0},
		{"ssrf url", `URL(id).readText()`, SSRF},
		{"ssrf fixed host", `URL("https://api.example.com/users/$id").readText()`, 0},
		{"redirect", `response.sendRedirect(id)`, Redirect},
		{"redirect fixed", `response.sendRedirect("/home")`, 0},
		{"xss writer", `response.writer.write("<p>" + id + "</p>")`, XSS},
		{"xss writer escaped", `response.writer.write("<p>" + org.springframework.web.util.HtmlUtils.htmlEscape(id) + "</p>")`, 0},
		{"servlet source", `val q = request.getParameter("q")
        jdbc.queryForList("select * from t where q = '$q'")`, SQL},
		{"servlet property source", `val q = request.queryString
        jdbc.queryForList("select * from t where q = '$q'")`, SQL},
		{"code script", `javax.script.ScriptEngineManager().getEngineByName("js").eval(id)`, Code},
		{"code spel", `org.springframework.expression.spel.standard.SpelExpressionParser().parseExpression(id).getValue()`, Code},
		{"deserialize", `java.io.ObjectInputStream(request.inputStream).readObject()`, Deserialize},
		{"code fixed", `javax.script.ScriptEngineManager().getEngineByName("js").eval("1 + 1")`, 0},
		{"deserialize fixed", `java.io.ObjectInputStream(java.io.FileInputStream("/etc/app/state.bin")).readObject()`, 0},
		{"cookie source", `val c = request.cookies.first { it.name == "s" }.value
        response.sendRedirect(c)`, Redirect},
		{"ssrf okhttp", `okhttp3.Request.Builder().url(id).build()`, SSRF},
		{"ssrf okhttp fixed host", `okhttp3.Request.Builder().url("https://api.example.com/x?q=$id").build()`, 0},
		{"weak random", `val r = java.util.Random().nextInt()`, WeakRandom},
		{"secure random", `val r = java.security.SecureRandom().nextInt()`, 0},
		{"with block", `with(jdbc) { queryForList("select 1") }
        val q = StringBuilder().apply { append(id) }.toString()
        jdbc.queryForList("select * from t where q = '$q'")`, SQL},
		{"companion constant", `jdbc.queryForList("select * from ${Api.TABLE} where id = 1")`, 0},
		{"weak hash", `java.security.MessageDigest.getInstance("MD5")`, WeakHash},
		{"strong hash", `java.security.MessageDigest.getInstance("SHA-256")`, 0},
	} {
		ktCase(t, tc.name, tc.want, "src/main/kotlin/com/acme/web/Api.kt", ktSpringHead+"        "+tc.body+ktSpringTail)
	}
}

func TestKotlinSpringReturn(t *testing.T) {
	ctl := func(ret string) string {
		return `package com.acme.web

import org.springframework.web.bind.annotation.*

@RestController
class Hello {
    @GetMapping("/hello")
    fun hello(@RequestParam name: String): String {
        ` + ret + `
    }

    @GetMapping("/go")
    fun go(url: String): String = "redirect:/home"
}
`
	}
	ktCase(t, "xss body", XSS, "Hello.kt", ctl(`return "<h1>Hello $name</h1>"`))
	ktCase(t, "xss escaped", 0, "Hello.kt", ctl(`return "<h1>Hello ${org.springframework.web.util.HtmlUtils.htmlEscape(name)}</h1>"`))
	ktCase(t, "redirect prefix", Redirect, "Hello.kt", ctl(`return "redirect:$name"`))
	ktCase(t, "redirect fixed path", 0, "Hello.kt", ctl(`return "redirect:/home?x=" + java.net.URLEncoder.encode(name, "UTF-8")`))
	ktCase(t, "expression body", XSS, "Hello.kt", strings.Replace(ctl(`return "ok"`), `fun go(url: String): String = "redirect:/home"`, `fun go(url: String) = "<b>$url</b>"`, 1))
}

func TestKotlinFixtures(t *testing.T) {
	for _, fx := range ktFixtures {
		ktCase(t, fx.slug+" found", fx.want, "A.kt", fx.pos)
		ktCase(t, fx.slug+" safe", 0, "A.kt", fx.neg)
	}
}

func TestKotlinSpringMore(t *testing.T) {
	jooq := func(q string) string {
		return `package com.acme

import org.jooq.DSLContext
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.beans.factory.annotation.Value
import org.springframework.web.bind.annotation.*

@RestController
class Search {
    @Autowired
    private lateinit var dsl: DSLContext

    @Value("\${app.table}")
    private lateinit var table: String

    @GetMapping("/s", produces = ["text/html"])
    fun search(@RequestParam term: String): String {
        dsl.fetch(` + q + `)
        return "ok"
    }

    @GetMapping("/j", produces = [MediaType.APPLICATION_JSON_VALUE])
    fun json(@RequestParam term: String): String = "{\"t\": \"$term\"}"
}
`
	}
	ktCase(t, "jooq raw", SQL, "Search.kt", jooq(`"select * from $table where name = '$term'"`))
	ktCase(t, "jooq bound", 0, "Search.kt", jooq(`"select * from $table where name = ?", term`))
}

func TestKotlinAcrossFiles(t *testing.T) {
	ctl := `package com.acme.web

import com.acme.service.UserService
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class UserController(private val userService: UserService) {
    @GetMapping("/users")
    fun find(@RequestParam name: String) = userService.byName(name)

    @GetMapping("/users/safe")
    fun safe(@RequestParam name: String) = userService.byNameSafe(name)
}
`
	svc := func(body string) string {
		return `package com.acme.service

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.stereotype.Service

@Service
class UserService(private val jdbc: JdbcTemplate) {
    fun byName(name: String): List<Map<String, Any>> {
        ` + body + `
    }

    fun byNameSafe(name: String) = jdbc.queryForList("select * from users where name = ?", name)
}
`
	}
	ktCase(t, "service template", SQL, "src/main/kotlin/com/acme/web/UserController.kt", ctl,
		"src/main/kotlin/com/acme/service/UserService.kt", svc(`return jdbc.queryForList("select * from users where name = '$name'")`))
	ktCase(t, "service placeholder", 0, "src/main/kotlin/com/acme/web/UserController.kt", ctl,
		"src/main/kotlin/com/acme/service/UserService.kt", svc(`return jdbc.queryForList("select * from users where name = ?", name)`))

	// An interface whose implementation lives in a third file.
	iface := `package com.acme.repo

interface UserRepository {
    fun find(name: String): List<Any>
}
`
	impl := func(q string) string {
		return `package com.acme.repo

import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.stereotype.Repository

@Repository
class JdbcUserRepository(private val jdbc: JdbcTemplate) : UserRepository {
    override fun find(name: String): List<Any> = jdbc.queryForList(` + q + `)
}
`
	}
	ctl2 := `package com.acme.web

import com.acme.repo.UserRepository
import org.springframework.web.bind.annotation.*

@RestController
class RepoController(private val repo: UserRepository) {
    @PostMapping("/find")
    fun find(@RequestBody name: String) = repo.find(name)
}
`
	ktCase(t, "interface implementation", SQL, "web/RepoController.kt", ctl2, "repo/UserRepository.kt", iface, "repo/JdbcUserRepository.kt", impl(`"select * from u where n = '$name'"`))
	ktCase(t, "interface implementation safe", 0, "web/RepoController.kt", ctl2, "repo/UserRepository.kt", iface, "repo/JdbcUserRepository.kt", impl(`"select * from u where n = ?", name`))

	// A top-level helper and an extension function in another package.
	util := `package com.acme.util

import java.io.File

fun readReport(name: String): String = File("/reports/" + name).readText()

fun String.safeName(): String = File(this).name
`
	ctl3 := func(body string) string {
		return `package com.acme.web

import com.acme.util.readReport
import com.acme.util.safeName
import org.springframework.web.bind.annotation.*

@RestController
class Reports {
    @GetMapping("/r")
    fun r(@RequestParam f: String): String {
        ` + body + `
        return "ok"
    }
}
`
	}
	ktCase(t, "top-level helper", Path, "web/Reports.kt", ctl3(`readReport(f)`), "util/Util.kt", util)
	ktCase(t, "extension sanitizer", 0, "web/Reports.kt", ctl3(`readReport(f.safeName())`), "util/Util.kt", util)

	// An object's method called through its name.
	obj := `package com.acme.db

object Db {
    fun run(sql: String) = java.sql.DriverManager.getConnection("jdbc:h2:mem:x").createStatement().execute(sql)
}
`
	ctl4 := `package com.acme.web

import com.acme.db.Db
import org.springframework.web.bind.annotation.*

@RestController
class Q {
    @GetMapping("/q")
    fun q(@RequestParam w: String): String {
        Db.run("select * from t where w = '$w'")
        return "ok"
    }
}
`
	ktCase(t, "object method", SQL, "web/Q.kt", ctl4, "db/Db.kt", obj)
}

const ktorHead = `package com.acme

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.client.*
import io.ktor.client.request.*
import java.io.File
import org.jetbrains.exposed.sql.transactions.transaction

fun Application.module() {
    val client = HttpClient()
    routing {
        route("/api") {
            get("/f") {
`

const ktorTail = `
            }
        }
    }
}
`

func TestKotlinKtor(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"path respondFile", `call.respondFile(File("files", call.parameters["name"]!!))`, Path},
		{"path base name", `call.respondFile(File("files", File(call.parameters["name"]!!).name))`, 0},
		{"path two args", `call.respondFile(File("files"), call.request.queryParameters["n"] ?: "x")`, Path},
		{"path read", `val n = call.parameters["n"] ?: return@get
                call.respondText(File("/srv/$n").readText())`, Path},
		{"redirect", `call.respondRedirect(call.request.queryParameters["next"]!!)`, Redirect},
		{"redirect fixed", `call.respondRedirect("/home")`, 0},
		{"xss html", `call.respondText("<p>${call.parameters["q"]}</p>", ContentType.Text.Html)`, XSS},
		{"xss html named", `call.respondText(text = "<p>${call.receiveText()}</p>", contentType = ContentType.Text.Html)`, XSS},
		{"text plain", `call.respondText("<p>${call.parameters["q"]}</p>")`, 0},
		{"xss escaped", `call.respondText("<p>${call.parameters["q"]!!.escapeHTML()}</p>", ContentType.Text.Html)`, 0},
		{"sql exposed", `val q = call.parameters["q"]
                transaction { exec("select * from t where q = '$q'") }`, SQL},
		{"sql exposed fixed", `transaction { exec("select count(*) from t") }`, 0},
		{"ssrf client", `client.get(call.request.queryParameters["u"]!!)`, SSRF},
		{"ssrf client fixed host", `client.get("https://api.example.com/v1/${call.parameters["id"]}")`, 0},
		{"form", `val p = call.receiveParameters()
                call.respondRedirect(p["to"]!!)`, Redirect},
		{"header", `call.respondRedirect(call.request.headers["X-Next"]!!)`, Redirect},
		{"receive number", `val n = call.receiveText().toInt()
                call.respondRedirect("/page/$n")`, 0},
		{"command", `Runtime.getRuntime().exec(call.parameters["c"])`, Command},
		{"sql transaction manager", `org.jetbrains.exposed.sql.transactions.TransactionManager.current().exec("select * from t where c = '${call.request.cookies["c"]}'")`, SQL},
		{"sql transaction manager fixed", `org.jetbrains.exposed.sql.transactions.TransactionManager.current().exec("select 1")`, 0},
	} {
		ktCase(t, tc.name, tc.want, "src/main/kotlin/com/acme/Application.kt", ktorHead+"                "+tc.body+ktorTail)
	}
	// A route extension function in another file, and a handler taking the call.
	routes := `package com.acme.routes

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

fun Route.fileRoutes() {
    get("/dl/{name}") {
        download(call)
    }
}

suspend fun download(call: ApplicationCall) {
    val name = call.parameters["name"]!!
    call.respondFile(java.io.File("/srv/files/" + name))
}
`
	ktCase(t, "route extension and helper", Path, "routes/FileRoutes.kt", routes)
	ktCase(t, "route extension and helper safe", 0, "routes/FileRoutes.kt", strings.Replace(routes, `"/srv/files/" + name`, `"/srv/files/" + java.io.File(name).name`, 1))
}

func TestKotlinJavalin(t *testing.T) {
	app := func(body string) string {
		return `import io.javalin.Javalin
import io.javalin.http.Context
import java.io.File

fun main() {
    val app = Javalin.create().start(7070)
    app.get("/x") { ctx ->
        ` + body + `
    }
}
`
	}
	ktCase(t, "xss html", XSS, "App.kt", app(`ctx.html("<p>" + ctx.queryParam("q") + "</p>")`))
	ktCase(t, "result plain", 0, "App.kt", app(`ctx.result("<p>" + ctx.queryParam("q") + "</p>")`))
	ktCase(t, "result html", XSS, "App.kt", app(`ctx.contentType("text/html").result("<p>" + ctx.queryParam("q") + "</p>")`))
	ktCase(t, "redirect", Redirect, "App.kt", app(`ctx.redirect(ctx.formParam("next")!!)`))
	ktCase(t, "redirect fixed", 0, "App.kt", app(`ctx.redirect("/home")`))
	ktCase(t, "path", Path, "App.kt", app(`ctx.result(File("/srv/" + ctx.pathParam("f")).readText())`))
	ktCase(t, "implicit it", Path, "App.kt", strings.Replace(app(`it.result(File("/srv/" + it.pathParam("f")).readText())`), "{ ctx ->", "{", 1))
	handler := `import io.javalin.http.Context

class UserHandler {
    fun show(ctx: Context) {
        val conn = java.sql.DriverManager.getConnection("jdbc:h2:mem:x")
        conn.createStatement().executeQuery("select * from u where id = '" + ctx.pathParam("id") + "'")
    }
}
`
	ktCase(t, "handler method", SQL, "UserHandler.kt", handler)
	ktCase(t, "handler method number", 0, "UserHandler.kt", strings.Replace(handler, `ctx.pathParam("id")`, `ctx.pathParam("id").toLong()`, 1))
}

func TestKotlinSyntax(t *testing.T) {
	// Code that uses much of the language and still reaches the sink at its
	// end.
	src := `@file:JvmName("Big")
package com.acme.big

import org.springframework.web.bind.annotation.*
import org.springframework.jdbc.core.JdbcTemplate
import java.util.UUID
import kotlin.collections.List as KList

typealias Row = Map<String, Any?>

/* A comment /* nested */ still a comment */
sealed class Shape {
    data class Circle(val r: Double) : Shape()
    data class Rect(val w: Double, val h: Double) : Shape()
    object Empty : Shape()
}

enum class Mode(val code: Int) {
    A(1), B(2) {
        override fun label() = "b"
    };

    open fun label(): String = name.lowercase()
}

interface Named { val name: String; fun greet(): String = "hi $name" }

abstract class Base<T : Any>(protected val items: MutableList<T> = mutableListOf()) {
    abstract fun handle(x: T): T?
    open fun size(): Int = items.size
}

inline fun <reified T> typeName(): String = T::class.java.simpleName

val String.shout: String
    get() = uppercase() + "!"

fun area(s: Shape): Double = when (s) {
    is Shape.Circle -> Math.PI * s.r * s.r
    is Shape.Rect -> s.w * s.h
    Shape.Empty -> 0.0
}

class Box<out T>(val value: T) {
    var label: String = ""
        get() = field.ifEmpty { "box" }
        private set

    constructor(value: T, label: String) : this(value) {
        this.label = label
    }

    init {
        require(label.length < 100) { "too long" }
    }

    operator fun component3(): String = label
}

@RestController
@RequestMapping("/big")
class BigController(
    private val jdbc: JdbcTemplate,
    @Suppress("unused") private val clock: java.time.Clock = java.time.Clock.systemUTC(),
) : Named {
    override val name: String get() = "big"

    private val cache = HashMap<String, KList<Row>>()
    private var hits = 0L

    @GetMapping("/{id}")
    suspend fun show(
        @PathVariable("id") id: String,
        @RequestParam(required = false, defaultValue = "10") limit: Int,
        @RequestHeader("X-Trace") trace: String?,
    ): Any {
        hits++
        val shapes = listOf(Shape.Circle(1.0), Shape.Rect(2.0, 3.0), Shape.Empty)
        val total = shapes.sumOf { area(it) }
        val first = shapes.firstOrNull { it is Shape.Rect } as? Shape.Rect
        val (w, h) = first ?: Shape.Rect(0.0, 0.0)
        val label = Box(w * h, "area").label
        val nums = (1..limit).filter { it % 2 == 0 }.map { n -> n * n }
        val byKey = mapOf("a" to 1, "b" to 2).entries.associate { (k, v) -> k to v * 2 }
        var acc = 0
        loop@ for (i in 0 until 10) {
            if (i == 5) continue@loop
            if (i > 8) break@loop
            acc += i
        }
        do { acc-- } while (acc > 100)
        val raw = """
            SELECT * FROM t
            WHERE x = ${'$'}1
        """.trimIndent()
        val t = trace?.let { it.take(16) } ?: "none"
        val uuid = runCatching { UUID.fromString(id) }.getOrNull()
        val m = Mode.values().first { it.code == 2 }.label()
        val ok = id.isNotBlank() && !id.startsWith("_") || id == "root"
        val s = buildString {
            append("x")
            append(total)
        }
        cache.getOrPut(id) { emptyList() }
        val handler: (String) -> Int = { it.length }
        val anon = object : Runnable { override fun run() { println("run") } }
        println("$label $nums $byKey $acc $raw $t $uuid $m $ok $s ${handler(id)} $anon ${typeName<String>()}")
        return jdbc.queryForList("select * from items where owner = '" + id + "' limit " + limit)
    }
}
`
	ktCase(t, "large file", SQL, "src/main/kotlin/com/acme/big/Big.kt", src)
	ktCase(t, "large file safe", 0, "src/main/kotlin/com/acme/big/Big.kt",
		strings.Replace(src, `"select * from items where owner = '" + id + "' limit " + limit)`, `"select * from items where owner = ? limit ?", id, limit)`, 1))
}

func TestKotlinParse(t *testing.T) {
	f := parseKotlin("A.kt", `package a.b

import a.c.Helper
import a.c.Other as O
import java.io.File

class A(val x: String, private var y: Int = 1) : B(x), I {
    companion object { const val K = "k" }
    fun f() = g(x)
    fun g(s: String): String { return s + y + K }
}

fun top(a: Int) = a + 1
`)
	if f == nil || len(f.Classes) != 1 {
		t.Fatalf("parse: %+v", f)
	}
	c := f.Classes[0]
	if c.Super != "B" || len(c.Ifaces) != 1 || c.Ifaces[0] != "I" {
		t.Fatalf("supertypes %q %v", c.Super, c.Ifaces)
	}
	for _, n := range []string{"x", "y", "K"} {
		if c.Fields[n] == nil {
			t.Fatalf("field %s missing: %v", n, c.Fields)
		}
	}
	if f.Imports["Helper"] != "a/c.Helper" || f.Imports["O"] != "a/c.Other" || f.Imports["File"] != "" {
		t.Fatalf("imports %v", f.Imports)
	}
	var g *fn
	for _, m := range c.Fns {
		if m.Name == "f" {
			g = m
		}
	}
	if g == nil || len(g.Body) != 1 || g.Body[0].E.K != eCall || g.Body[0].E.X == nil || g.Body[0].E.X.S != "this" {
		t.Fatalf("implicit this call not rewritten: %+v", g)
	}
	if arg := g.Body[0].E.L[0]; !ktIsGet(arg) || arg.L[0].S != "this" {
		t.Fatalf("implicit this property not rewritten: %+v", arg)
	}
	if len(f.Top) != 1 || f.Top[0].K != sDef || f.Top[0].Fn.Name != "top" {
		t.Fatalf("top %+v", f.Top)
	}
}

// Broken or hostile input must neither crash nor run for long.
func TestKotlinHostile(t *testing.T) {
	deep := strings.Repeat("(", 20000)
	var many strings.Builder
	many.WriteString(ktSpringHead)
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&many, "        if (f(%d)) id += \"x\" else { val q = id + id }\n", i)
	}
	many.WriteString(ktSpringTail)
	cases := map[string]string{
		"a.kt": ktSpringHead + "val x = " + deep + ktSpringTail, "b.kt": "class A { fun f( { \"unterminated", "c.kt": many.String(),
		"d.kt": "class A : A() { fun f(x: String) { f(x) } }", "e.kt": "/* open /* nested", "f.kt": "class X {" + strings.Repeat("{", 5000),
		"g.kt": ktSpringHead + "val s = id" + strings.Repeat(" + id", 100000) + ktSpringTail, "h.kt": ktSpringHead + "id" + strings.Repeat(".x()", 100000) + ktSpringTail,
		"i.kt": "val s = \"" + strings.Repeat("${\"", 3000), "j.kt": "fun f() = " + strings.Repeat("{ ", 3000), "k.kt": "val x = \"\"\"open",
		"l.kt":  "interface A : B { fun f() }\ninterface B : A, C { fun f() }\ninterface C : B\n" + ktSpringHead + "        val a: A? = null\n        a?.f()\n" + ktSpringTail,
		"m.kts": "println(\"hi\")\nval x = " + strings.Repeat("listOf(", 3000), "n.kt": "when (x) {" + strings.Repeat(" 1 -> ", 3000),
		"o.kt": "fun f() {" + strings.Repeat(" x?.let {", 2000), "p.kt": strings.Repeat("@A ", 3000) + "class X",
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		start := time.Now()
		run(n, cases[n])
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %s", n, d)
		}
	}
}

func FuzzKotlin(f *testing.F) {
	f.Add(ktSpringHead + ktSpringTail)
	f.Add(ktorHead + "call.respondText(\"x\")" + ktorTail)
	f.Fuzz(func(t *testing.T, src string) {
		run("a.kt", src)
	})
}
