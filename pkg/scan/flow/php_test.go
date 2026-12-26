// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

type phpCase struct {
	name string
	body string // a plain script after "<?php"
	want Sink
}

func runPHPCases(t *testing.T, cases []phpCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := run("index.php", "<?php\n"+tc.body)
			if sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

// Every request source PHP scripts read, each with a use that is safe.
func TestPHPSources(t *testing.T) {
	runPHPCases(t, []phpCase{
		{"get", "echo '<p>' . $_GET['q'];\n", XSS},
		{"get escaped", "echo '<p>' . htmlspecialchars($_GET['q'], ENT_QUOTES);\n", 0},
		{"post", "$conn = mysqli_connect('h', 'u', 'p');\nmysqli_query($conn, \"SELECT * FROM t WHERE id = \" . $_POST['id']);\n", SQL},
		{"post number", "$conn = mysqli_connect('h', 'u', 'p');\nmysqli_query($conn, \"SELECT * FROM t WHERE id = \" . (int)$_POST['id']);\n", 0},
		{"request", "system('ping -c 1 ' . $_REQUEST['host']);\n", Command},
		{"request quoted", "system('ping -c 1 ' . escapeshellarg($_REQUEST['host']));\n", 0},
		{"cookie", "$prefs = unserialize($_COOKIE['prefs']);\n", Deserialize},
		{"cookie no classes", "$prefs = unserialize($_COOKIE['prefs'], ['allowed_classes' => false]);\n", 0},
		{"files name", "move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . $_FILES['doc']['name']);\n", Path},
		{"files base name", "move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . basename($_FILES['doc']['name']));\n", 0},
		{"server header", "echo \"<p>{$_SERVER['HTTP_USER_AGENT']}</p>\";\n", XSS},
		{"server own value", "echo \"<p>{$_SERVER['DOCUMENT_ROOT']}</p>\";\n", 0},
		{"server self", "?><form action=\"<?= $_SERVER['PHP_SELF'] ?>\"></form>\n", XSS},
		{"all headers", "$h = getallheaders();\necho '<i>' . $h['X-Name'] . '</i>';\n", XSS},
		{"raw body", "$data = json_decode(file_get_contents('php://input'), true);\n$pdo = new PDO('sqlite:x');\n$pdo->query(\"SELECT * FROM t WHERE id = {$data['id']}\");\n", SQL},
		{"raw body bound", "$data = json_decode(file_get_contents('php://input'), true);\n$pdo = new PDO('sqlite:x');\n$st = $pdo->prepare('SELECT * FROM t WHERE id = ?');\n$st->execute([$data['id']]);\n", 0},
		{"filter input", "$q = filter_input(INPUT_GET, 'q');\necho \"<b>$q</b>\";\n", XSS},
		{"filter input int", "$id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);\nmysql_query(\"SELECT * FROM t WHERE id = $id\");\n", 0},
		{"filter input escaped", "$q = filter_input(INPUT_GET, 'q', FILTER_SANITIZE_SPECIAL_CHARS);\necho \"<b>$q</b>\";\n", 0},
		{"filter input array", "$in = filter_input_array(INPUT_POST);\neval($in['code']);\n", Code},
		{"parse str", "parse_str($_SERVER['QUERY_STRING'], $out);\necho '<b>' . $out['name'] . '</b>';\n", XSS},
		{"parse str constant", "parse_str('name=x', $out);\necho '<b>' . $out['name'] . '</b>';\n", 0},
		{"globals", "echo '<b>' . $GLOBALS['_GET']['name'] . '</b>';\n", XSS},
		{"loop over input", "foreach ($_POST as $k => $v) { echo \"<li>$k</li>\"; }\n", XSS},
		{"env is not input", "echo '<b>' . $_ENV['HOME'] . getenv('PATH') . '</b>';\n", 0},
		{"session is not input", "echo '<b>' . $_SESSION['name'] . '</b>';\n", 0},
	})
}

// Every sink, each with a safe twin.
func TestPHPSinks(t *testing.T) {
	q := "$x = $_GET['x'];\n"
	runPHPCases(t, []phpCase{
		{"print", q + "print('<b>' . $x);\n", XSS},
		{"printf", q + "printf('<b>%s</b>', $x);\n", XSS},
		{"die", q + "die('Unknown user ' . $x);\n", XSS},
		{"json is not html", q + "header('Content-Type: application/json');\necho json_encode(['x' => $x]);\necho $x;\n", 0},
		{"json encode", q + "echo json_encode(['x' => $x]);\n", 0},
		{"print_r is skipped", q + "print_r($_GET);\nvar_dump($x);\n", 0},
		{"esc_html", q + "echo '<b>' . esc_html(wp_unslash($x)) . '</b>';\n", 0},
		{"wp_unslash keeps", q + "echo '<b>' . wp_unslash($x) . '</b>';\n", XSS},
		{"mysqli method", q + "$db = new mysqli('h', 'u', 'p', 'd');\n$db->query(\"DELETE FROM t WHERE name = '$x'\");\n", SQL},
		{"mysqli escaped", q + "$db = new mysqli('h', 'u', 'p', 'd');\n$db->query(\"DELETE FROM t WHERE name = '\" . $db->real_escape_string($x) . \"'\");\n", 0},
		{"mysqli bound", q + "$db = new mysqli('h', 'u', 'p', 'd');\n$st = $db->prepare('DELETE FROM t WHERE name = ?');\n$st->bind_param('s', $x);\n$st->execute();\n", 0},
		{"pg query", q + "$c = pg_connect('x');\npg_query($c, 'SELECT * FROM t WHERE n = ' . $x);\n", SQL},
		{"pg query params", q + "$c = pg_connect('x');\npg_query_params($c, 'SELECT * FROM t WHERE n = $1', [$x]);\n", 0},
		{"pdo exec", q + "$pdo = new PDO('sqlite:x');\n$pdo->exec('DELETE FROM t WHERE id = ' . $x);\n", SQL},
		{"pdo quote", q + "$pdo = new PDO('sqlite:x');\n$pdo->exec('DELETE FROM t WHERE id = ' . $pdo->quote($x));\n", 0},
		{"doctrine", q + "$conn->executeQuery(\"SELECT * FROM t WHERE id = $x\");\n", SQL},
		{"doctrine params", q + "$conn->executeQuery('SELECT * FROM t WHERE id = ?', [$x]);\n", 0},
		{"dql", q + "$em->createQuery(\"SELECT u FROM User u WHERE u.name = '$x'\");\n", SQL},
		{"shell exec", q + "$out = shell_exec('ls ' . $x);\n", Command},
		{"exec", q + "exec('convert ' . $x . ' out.png', $lines);\n", Command},
		{"passthru", q + "passthru(\"cat $x\");\n", Command},
		{"popen", q + "popen('tail ' . $x, 'r');\n", Command},
		{"proc open string", q + "proc_open('grep ' . $x, [], $pipes);\n", Command},
		{"proc open list", q + "proc_open(['grep', $x, 'f.txt'], [], $pipes);\n", 0},
		{"backticks", q + "$r = `whois $x`;\n", Command},
		{"backticks fixed", "$r = `uptime`;\n", 0},
		{"escapeshellcmd", q + "system(escapeshellcmd('ls ' . $x));\n", 0},
		{"eval", q + "eval('$y = ' . $x . ';');\n", Code},
		{"assert string", q + "assert($x);\n", Code},
		{"create function", q + "$f = create_function('$a', 'return ' . $x . ';');\n", Code},
		{"preg e", q + "echo preg_replace('/(.*)/e', $x, 'abc');\n", Code | XSS},
		{"preg no e", q + "$y = preg_replace('/a/', 'b', $x);\nfile_put_contents('log.txt', $y);\n", 0},
		{"call user func", q + "call_user_func($x, 'a');\n", Code},
		{"call user func fixed", q + "call_user_func('strtoupper', $x);\n", 0},
		{"variable function", q + "$x();\n", Code},
		{"dynamic method", q + "$obj = new ArrayObject([]);\n$obj->$x();\n", Code},
		{"include", q + "include 'pages/' . $x . '.php';\n", Path},
		{"include fixed", "include __DIR__ . '/pages/home.php';\nrequire_once 'lib/db.php';\n", 0},
		{"file get contents", q + "echo htmlspecialchars(file_get_contents('/var/data/' . $x));\n", Path},
		{"readfile", q + "readfile('docs/' . $x);\n", Path},
		{"fopen", q + "$f = fopen('logs/' . $x, 'r');\n", Path},
		{"unlink", q + "unlink('tmp/' . $x);\n", Path},
		{"file put contents", q + "file_put_contents('notes/' . $x, 'data');\n", Path},
		{"file put contents data", q + "file_put_contents('notes/today.txt', $x);\n", 0},
		{"base name", q + "readfile('docs/' . basename($x));\n", 0},
		{"real path checked", q + "$base = realpath('docs');\n$p = realpath('docs/' . $x);\nif ($p === false || !str_starts_with($p, $base)) { exit; }\nreadfile($p);\n", 0},
		{"real path strpos", q + "$base = realpath('docs');\n$p = realpath('docs/' . $x);\nif (strpos($p, $base) !== 0) { die('no'); }\nreadfile($p);\n", 0},
		{"real path unchecked", q + "$p = realpath('docs/' . $x);\nreadfile($p);\n", Path},
		{"exists check is skipped", q + "if (file_exists('docs/' . $x)) { echo 'yes'; }\n", 0},
		{"curl init", q + "$ch = curl_init($x);\ncurl_exec($ch);\n", SSRF},
		{"curl setopt", q + "$ch = curl_init();\ncurl_setopt($ch, CURLOPT_URL, $x);\n", SSRF},
		{"curl setopt array", q + "$ch = curl_init();\ncurl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_URL => $x]);\n", SSRF},
		{"curl fixed host", q + "$ch = curl_init('https://api.example.com/v1/items/' . $x);\n", 0},
		{"curl post fields", q + "$ch = curl_init('https://api.example.com/');\ncurl_setopt($ch, CURLOPT_POSTFIELDS, $x);\n", 0},
		{"wp remote", q + "wp_remote_get($x);\n", SSRF},
		{"wp safe remote", q + "wp_safe_remote_get($x);\n", 0},
		{"location", q + "header('Location: ' . $x);\n", Redirect},
		{"location local", q + "header('Location: /profile.php?id=' . $x);\nheader(\"Location: https://example.com/\" . $x);\n", 0},
		{"other header", q + "header('X-Trace: ' . $x);\n", 0},
		{"wp redirect", q + "wp_redirect($x);\n", Redirect},
		{"wp safe redirect", q + "wp_safe_redirect($x);\n", 0},
		{"xxe", q + "$doc = simplexml_load_string($x, 'SimpleXMLElement', LIBXML_NOENT);\n", XXE},
		{"xml default", q + "$doc = simplexml_load_string($x);\n", 0},
		{"dom xxe", q + "$d = new DOMDocument();\n$d->loadXML($x, LIBXML_NOENT | LIBXML_DTDLOAD);\n", XXE},
		{"entity loader", q + "libxml_disable_entity_loader(false);\n$d = new DOMDocument();\n$d->loadXML($x);\n", XXE},
	})
}

// Checks that make a value safe on the branch that passes them.
func TestPHPChecks(t *testing.T) {
	q := "$id = $_GET['id'];\n"
	sql := "mysql_query(\"SELECT * FROM t WHERE id = $id\");\n"
	runPHPCases(t, []phpCase{
		{"unchecked", q + sql, SQL},
		{"is numeric", q + "if (!is_numeric($id)) { die('bad id'); }\n" + sql, 0},
		{"ctype digit", q + "if (ctype_digit($id)) {\n" + sql + "}\n", 0},
		{"ctype digit other branch", q + "if (ctype_digit($id)) { echo 'ok'; } else {\n" + sql + "}\n", SQL},
		{"allowlist", q + "if (!in_array($id, ['name', 'date'], true)) { exit; }\n" + sql, 0},
		{"pattern", q + "if (!preg_match('/^[a-z0-9_]+$/i', $id)) { exit('bad'); }\n" + sql, 0},
		{"loose pattern", q + "if (!preg_match('/^.+$/', $id)) { exit('bad'); }\n" + sql, SQL},
		{"compare", q + "if ($id !== 'asc' && $id !== 'desc') { $id = 'asc'; }\n" + sql, SQL},
		{"match allowlist", q + "$col = match ($id) { 'n' => 'name', 'd' => 'date', default => 'id' };\nmysql_query(\"SELECT * FROM t ORDER BY $col\");\n", 0},
		{"switch allowlist", q + "switch ($id) {\n case 'n': $col = 'name'; break;\n default: $col = 'id';\n}\nmysql_query(\"SELECT * FROM t ORDER BY $col\");\n", 0},
		{"switch falls through", q + "$col = 'id';\nswitch ($_GET['k']) {\n case 'a':\n case 'b': $col = $id; break;\n default: $col = 'id';\n}\nmysql_query(\"SELECT * FROM t ORDER BY $col\");\n", SQL},
		{"intval", q + "$n = intval($id);\n" + "mysql_query(\"SELECT * FROM t WHERE id = $n\");\n", 0},
		{"arithmetic", q + "$n = $id + 0;\n" + "mysql_query(\"SELECT * FROM t WHERE id = $n\");\n", 0},
		{"null coalescing keeps", "$id = $_GET['id'] ?? '1';\n" + sql, SQL},
		{"null coalescing assign", "$id = null;\n$id ??= $_GET['id'];\n" + sql, SQL},
		{"ternary", q + "$n = is_numeric($id) ? $id : 0;\nmysql_query(\"SELECT * FROM t WHERE id = $n\");\n", 0},
	})
}

const phpUserController = `<?php
namespace App\Http\Controllers;

use App\Repositories\UserRepo;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function __construct(private UserRepo $repo) {}

    public function show(Request $request)
    {
        $id = $request->input('id');
        return response()->json($this->repo->find($id));
    }

    public function safe(Request $request)
    {
        return response()->json($this->repo->find($request->integer('id')));
    }
}
`

const phpRepo = `<?php
namespace App\Repositories;

use Illuminate\Support\Facades\DB;

class UserRepo
{
    public function find($id)
    {
        return DB::select("SELECT * FROM users WHERE id = $id");
    }
}
`

func TestPHPLaravelAcrossFiles(t *testing.T) {
	got := run("app/Http/Controllers/UserController.php", phpUserController, "app/Repositories/UserRepo.php", phpRepo)
	f, ok := got[fmt.Sprintf("app/Repositories/UserRepo.php:10:%d", SQL)]
	if !ok || len(got) != 1 || f.SourceFile != "app/Http/Controllers/UserController.php" || f.SourceLine != 14 {
		t.Fatalf("got %v", got)
	}
}

func TestPHPScriptAcrossFiles(t *testing.T) {
	helper := "<?php\nfunction find_user($conn, $id) {\n    return mysqli_query($conn, \"SELECT * FROM users WHERE id = \" . $id);\n}\n"
	got := run("index.php", "<?php\nrequire 'lib/db.php';\n$conn = mysqli_connect('h', 'u', 'p');\n$row = find_user($conn, $_GET['id']);\n", "lib/db.php", helper)
	if _, ok := got[fmt.Sprintf("lib/db.php:3:%d", SQL)]; !ok || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
	got = run("index.php", "<?php\nrequire 'lib/db.php';\n$conn = mysqli_connect('h', 'u', 'p');\n$row = find_user($conn, (int) $_GET['id']);\n", "lib/db.php", helper)
	if len(got) != 0 {
		t.Fatalf("number reported: %v", got)
	}
}

func TestPHPWordPress(t *testing.T) {
	plugin := `<?php
/*
 * Plugin Name: Items
 */
if ( ! defined( 'ABSPATH' ) ) { exit; }

function items_page() {
	global $wpdb;
	$rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}items WHERE id = {$_GET['id']}" );
	foreach ( $rows as $row ) {
		echo '<li>' . esc_html( $row->name ) . '</li>';
	}
}

function items_safe() {
	global $wpdb;
	$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}items WHERE id = %d", $_GET['id'] ) );
	$one  = $wpdb->get_var( $wpdb->prepare( "SELECT name FROM {$wpdb->prefix}items WHERE slug = %s", sanitize_text_field( wp_unslash( $_GET['slug'] ) ) ) );
}

add_action( 'admin_menu', function () {
	add_menu_page( 'Items', 'Items', 'manage_options', 'items', 'items_page' );
} );

add_action( 'rest_api_init', function () {
	register_rest_route( 'items/v1', '/find', array(
		'methods'  => 'GET',
		'callback' => 'items_find',
	) );
} );

function items_find( $request ) {
	global $wpdb;
	return $wpdb->get_row( "SELECT * FROM {$wpdb->prefix}items WHERE name = '" . $request->get_param( 'name' ) . "'" );
}

function items_title() {
	$t = get_query_var( 'item' );
	echo "<h1>$t</h1>";
}
`
	got := run("wp-content/plugins/items/items.php", plugin)
	var lines []string
	for _, f := range got {
		lines = append(lines, fmt.Sprintf("%d:%d", f.Line, f.Sink))
	}
	sort.Strings(lines)
	want := []string{fmt.Sprintf("34:%d", SQL), fmt.Sprintf("39:%d", XSS), fmt.Sprintf("9:%d", SQL)}
	sort.Strings(want)
	if strings.Join(lines, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", lines, want)
	}
}

func TestPHPTemplate(t *testing.T) {
	page := "<!DOCTYPE html>\n<html>\n<body>\n<h1>Search</h1>\n<p>You searched for: <?= %s ?></p>\n<?php if (!empty($_GET['tag'])): ?>\n  <span><?php echo %s; ?></span>\n<?php endif; ?>\n</body>\n</html>\n"
	got := run("search.phtml", fmt.Sprintf(page, "$_GET['q']", "$_GET['tag']"))
	if _, ok := got[fmt.Sprintf("search.phtml:5:%d", XSS)]; !ok || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if _, ok := got[fmt.Sprintf("search.phtml:7:%d", XSS)]; !ok {
		t.Fatalf("alternative syntax block not followed: %v", got)
	}
	if got := run("search.phtml", fmt.Sprintf(page, "htmlspecialchars($_GET['q'])", "esc_html($_GET['tag'])")); len(got) != 0 {
		t.Fatalf("escaped output reported: %v", got)
	}
}

// Laravel and Symfony request objects and responses.
func TestPHPFrameworks(t *testing.T) {
	ctl := func(body string) string {
		return "<?php\nnamespace App\\Http\\Controllers;\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\DB;\nuse Illuminate\\Support\\Facades\\Storage;\nuse Illuminate\\Support\\Facades\\Http;\nuse Illuminate\\Support\\Facades\\Redirect;\n" +
			"class PageController extends Controller {\n" + body + "\n}\n"
	}
	sym := func(body string) string {
		return "<?php\nnamespace App\\Controller;\nuse Symfony\\Component\\HttpFoundation\\Request;\nuse Symfony\\Component\\HttpFoundation\\Response;\nuse Symfony\\Component\\HttpFoundation\\RedirectResponse;\nuse Symfony\\Component\\Process\\Process;\nuse Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;\n" +
			"class PageController extends AbstractController {\n" + body + "\n}\n"
	}
	for _, tc := range []struct {
		name, src string
		want      Sink
	}{
		{"input raw", ctl("public function list(Request $request) { return DB::table('t')->whereRaw('name = \"' . $request->input('n') . '\"')->get(); }"), SQL},
		{"input bound", ctl("public function list(Request $request) { return DB::table('t')->whereRaw('name = ?', [$request->input('n')])->get(); }"), 0},
		{"query builder", ctl("public function list(Request $request) { return DB::table('t')->where('name', $request->query('n'))->orderBy('id')->get(); }"), 0},
		{"select bound", ctl("public function list(Request $request) { return DB::select('select * from t where id = ?', [$request->get('id')]); }"), 0},
		{"raw", ctl("public function list(Request $request) { return DB::table('t')->select(DB::raw($request->post('cols')))->get(); }"), SQL},
		{"order by raw", ctl("public function list(Request $request) { return DB::table('t')->orderByRaw($request->all()['sort'])->get(); }"), SQL},
		{"dynamic property", ctl("public function show(Request $request) { return '<h1>' . $request->title . '</h1>'; }"), XSS},
		{"returned text", ctl("public function show(Request $request) { $n = $request->cookie('name'); return \"Hello $n\"; }"), XSS},
		{"returned view", ctl("public function show(Request $request) { return view('page', ['n' => $request->input('n')]); }"), 0},
		{"returned array", ctl("public function show(Request $request) { return ['n' => $request->input('n')]; }"), 0},
		{"response helper", ctl("public function show(Request $request) { return response('<p>' . $request->header('X-Name') . '</p>'); }"), XSS},
		{"response json", ctl("public function show(Request $request) { return response()->json(['n' => $request->header('X-Name')]); }"), 0},
		{"route value", ctl("public function show($slug) { return response('<p>' . $slug . '</p>'); }"), XSS},
		{"route number", ctl("public function show(int $id) { return response('<p>' . $id . '</p>'); }"), 0},
		{"request helper", ctl("public function show() { return redirect(request('next')); }"), Redirect},
		{"redirect to", ctl("public function show(Request $request) { return redirect()->to($request->input('next')); }"), Redirect},
		{"redirect facade", ctl("public function show(Request $request) { return Redirect::to($request->input('next')); }"), Redirect},
		{"redirect route", ctl("public function show(Request $request) { return redirect()->route('home', ['n' => $request->input('next')]); }"), 0},
		{"facade input", ctl("public function show() { return response(\\Request::input('n') . '<br>'); }"), XSS},
		{"upload name", ctl("public function up(Request $request) { $f = $request->file('doc'); $f->move(storage_path('docs'), $f->getClientOriginalName()); }"), Path},
		{"upload hashed", ctl("public function up(Request $request) { $f = $request->file('doc'); $f->storeAs('docs', $f->hashName()); }"), 0},
		{"storage", ctl("public function get(Request $request) { return Storage::get('docs/' . $request->input('f')); }"), Path},
		{"storage disk", ctl("public function get(Request $request) { return Storage::disk('local')->download('docs/' . $request->input('f')); }"), Path},
		{"download", ctl("public function get(Request $request) { return response()->download(storage_path('docs/' . $request->input('f'))); }"), Path},
		{"http client", ctl("public function get(Request $request) { return Http::timeout(3)->get($request->input('url'))->body(); }"), SSRF},
		{"http fixed host", ctl("public function get(Request $request) { return Http::get('https://api.example.com/items/' . $request->input('id'))->json(); }"), 0},
		{"validated", ctl("public function store(Request $request) { $data = $request->validate(['name' => 'required']); DB::statement(\"insert into t values ('{$data['name']}')\"); }"), SQL},
		{"symfony query", sym("public function show(Request $request): Response { return new Response('<p>' . $request->query->get('n') . '</p>'); }"), XSS},
		{"symfony int", sym("public function show(Request $request): Response { return new Response('<p>' . $request->query->getInt('n') . '</p>'); }"), 0},
		{"symfony redirect", sym("public function go(Request $request): Response { return new RedirectResponse($request->get('next')); }"), Redirect},
		{"symfony redirect helper", sym("public function go(Request $request): Response { return $this->redirect($request->request->get('next')); }"), Redirect},
		{"symfony shell", sym("public function run(Request $request): Response { Process::fromShellCommandline('ls ' . $request->get('d'))->run(); return new Response('ok'); }"), Command},
		{"symfony process list", sym("public function run(Request $request): Response { (new Process(['ls', $request->get('d')]))->run(); return new Response('ok'); }"), 0},
		{"symfony process string", sym("public function run(Request $request): Response { $p = new Process('ls ' . $request->headers->get('d')); return new Response('ok'); }"), Command},
		{"symfony json", sym("public function show(Request $request): Response { return new Response(json_encode(['n' => $request->get('n')]), 200, ['Content-Type' => 'application/json']); }"), 0},
		{"symfony returned text is not a page", sym("public function show(Request $request) { return 'Hi ' . $request->get('n'); }"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run("app/Http/Controllers/PageController.php", tc.src); sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
}

func TestPHPRoutes(t *testing.T) {
	routes := "<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n" +
		"Route::get('/u/{name}', function ($name) {\n    return 'Hello ' . $name;\n});\n" +
		"Route::middleware('auth')->group(function () {\n    Route::post('/run', function (Request $r) {\n        system($r->input('cmd'));\n    });\n});\n" +
		"Route::get('/n/{id}', function (int $id) {\n    return 'Item ' . $id;\n});\n"
	got := run("routes/web.php", routes)
	if sinks(got) != XSS|Command || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if _, ok := got[fmt.Sprintf("routes/web.php:9:%d", Command)]; !ok {
		t.Fatalf("group route not followed: %v", got)
	}
}

// A WordPress REST controller and a guzzle client in a service class.
func TestPHPClasses(t *testing.T) {
	src := `<?php
namespace Acme;

use GuzzleHttp\Client;

trait Fetches {
    protected function fetch(string $url) {
        return $this->http->get($url);
    }
}

final class Items_Controller extends \WP_REST_Controller {
    use Fetches;
    private Client $http;

    public function __construct() {
        $this->http = new Client();
    }

    public function get_item( $request ) {
        return $this->fetch( $request['url'] . $request->get_param( 'path' ) );
    }

    public function get_items( \WP_REST_Request $request ) {
        return $this->http->get( 'https://api.example.com/items', [ 'query' => [ 'q' => $request->get_param( 'q' ) ] ] );
    }
}
`
	got := run("src/Items_Controller.php", src)
	if _, ok := got[fmt.Sprintf("src/Items_Controller.php:8:%d", SSRF)]; !ok || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

// The syntax real projects use must not stop the flow from being found.
func TestPHPSyntax(t *testing.T) {
	runPHPCases(t, []phpCase{
		{"heredoc", "$n = $_GET['n'];\n$sql = <<<SQL\n    SELECT * FROM t\n    WHERE name = '{$n}'\n    SQL;\nmysql_query($sql);\n", SQL},
		{"nowdoc", "$n = $_GET['n'];\n$sql = <<<'SQL'\n    SELECT * FROM t WHERE name = '{$n}'\n    SQL;\nmysql_query($sql);\n", 0},
		{"interpolation forms", "$a = ['k' => $_GET['n']];\n$o = new stdClass();\nmysql_query(\"x $a[k] y\");\n", SQL},
		{"dollar brace", "$n = $_GET['n'];\nmysql_query(\"x ${n} y\");\n", SQL},
		{"escaped dollar", "$n = $_GET['n'];\nmysql_query(\"x \\$n y\");\n", 0},
		{"single quotes do not interpolate", "$n = $_GET['n'];\nmysql_query('x $n y');\n", 0},
		{"closure use", "$n = $_GET['n'];\n$f = function () use ($n) { mysql_query('x' . $n); };\n$f();\n", SQL},
		{"arrow fn", "$n = $_GET['n'];\n$f = fn($p) => mysql_query('x' . $p);\n$f($n);\n", SQL},
		{"array map closure", "$ids = array_map(fn($v) => $v, $_GET['ids']);\nmysql_query('x' . implode(',', $ids));\n", SQL},
		{"array map intval", "$ids = array_map('intval', (array) $_GET['ids']);\nforeach ($ids as $i) { $clean[] = (int) $i; }\nmysql_query('x' . implode(',', $clean));\n", 0},
		{"list", "list($a, $b) = [$_GET['n'], 'fixed'];\nmysql_query('x' . $b);\n", 0},
		{"list tainted", "[$a, $b] = [$_GET['n'], 'fixed'];\nmysql_query('x' . $a);\n", SQL},
		{"nullsafe", "$u = new stdClass();\n$u->name = $_GET['n'];\nmysql_query('x' . $u?->name);\n", SQL},
		{"named args", "function q(string $sql, bool $log = false) { mysql_query($sql); }\nq('x' . $_GET['n'], log: true);\n", SQL},
		{"spread", "function q(...$parts) { mysql_query(implode(' ', $parts)); }\nq('select', $_GET['n']);\n", SQL},
		{"alt foreach", "foreach ($_GET as $v):\n  echo \"<li>$v</li>\";\nendforeach;\n", XSS},
		{"alt while", "$i = 0;\nwhile ($i < 3):\n  $i++;\nendwhile;\necho '<b>' . $_GET['n'];\n", XSS},
		{"goto", "goto end;\nend:\necho '<b>' . $_GET['n'];\n", XSS},
		{"function declared later", "show($_GET['n']);\nfunction show($v) { echo \"<b>$v</b>\"; }\n", XSS},
		{"conditional function", "if (!function_exists('show')) {\n  function show($v) { echo \"<b>$v</b>\"; }\n}\nshow($_GET['n']);\n", XSS},
		{"static method", "class Db { public static function run($sql) { return mysql_query($sql); } }\nDb::run('x' . $_GET['n']);\n", SQL},
		{"self call", "class Db {\n  public static function run($sql) { return self::exec($sql); }\n  private static function exec($s) { return mysql_query($s); }\n}\nDb::run('x' . $_GET['n']);\n", SQL},
		{"parent constructor", "class Base { protected $sql; function __construct($s) { $this->sql = $s; } }\nclass Q extends Base {\n  function __construct($s) { parent::__construct('x' . $s); }\n  function go() { return mysql_query($this->sql); }\n}\n$q = new Q($_GET['n']);\n$q->go();\n", SQL},
		{"property of object", "class Q { public $where = '1=1'; function go() { return mysql_query('select ' . $this->where); } }\n$q = new Q();\n$q->where = $_GET['n'];\n$q->go();\n", SQL},
		{"constant property", "class Q { const T = 'users'; function go() { return mysql_query('select * from ' . self::T . ' where x = ' . Q::T); } }\n(new Q())->go();\n", 0},
		{"enum and match", "enum Kind: string { case A = 'a'; case B = 'b'; }\n$k = Kind::from($_GET['k']);\necho match ($k) { Kind::A => 'one', default => 'two' };\n", 0},
		{"anonymous class", "$o = new class($_GET['n']) { public function __construct(private string $v) {} public function run() { mysql_query('x' . $this->v); } };\n$o->run();\n", SQL},
		{"attributes", "#[Attr(1)]\nfunction go(#[SensitiveParameter] $v) { mysql_query('x' . $v); }\ngo($_GET['n']);\n", SQL},
		{"interface and abstract", "interface R { public function q($s); }\nabstract class A implements R { abstract protected function t(): string; }\nfinal class B extends A { protected function t(): string { return 'x'; } public function q($s) { return mysql_query($this->t() . $s); } }\n$b = new B();\n$b->q($_GET['n']);\n", SQL},
		{"typed properties", "class S { private ?string $name = null; public static int $n = 0; public function set(string $v): static { $this->name = $v; return $this; } public function run(): void { mysql_query('x' . $this->name); } }\n(new S())->set($_GET['n'])->run();\n", SQL},
		{"compact", "$name = $_GET['n'];\n$vars = compact('name');\necho '<b>' . $vars['name'];\n", XSS},
		{"sprintf", "$q = sprintf(\"SELECT * FROM t WHERE n = '%s'\", $_GET['n']);\nmysql_query($q);\n", SQL},
		{"string concat assign", "$q = 'SELECT * FROM t WHERE n = ';\n$q .= $_GET['n'];\nmysql_query($q);\n", SQL},
		{"try catch", "try { $n = $_GET['n']; mysql_query('x' . $n); } catch (\\Exception | \\Error $e) { echo 'err'; } finally { echo 'done'; }\n", SQL},
		{"nested html", "?>\n<ul>\n<?php foreach ($_GET['items'] as $i) { ?>\n  <li><?= $i ?></li>\n<?php } ?>\n</ul>\n", XSS},
		{"short echo escaped", "?>\n<p><?= htmlspecialchars($_GET['n'], ENT_QUOTES, 'UTF-8') ?></p>\n", 0},
	})
}

// A large file in the style of old applications: inline HTML, many
// functions and classes, odd syntax. The flow at its end is still found.
func TestPHPLargeMessyFile(t *testing.T) {
	var b strings.Builder
	b.WriteString("<?php\n/**\n * Legacy page.\n */\ndeclare(strict_types=1);\nnamespace Legacy\\Pages;\nuse Legacy\\Db\\{Conn, Row as R};\nuse function Legacy\\helpers\\fmt;\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&b, "function helper_%d($a, $b = [], ...$rest) {\n    static $calls = 0;\n    $calls++;\n    $s = <<<EOT\n    Item {$a} and {$b['k']} \\$literal\n    EOT;\n    if ($a > %d): $s .= 'x'; elseif ($a < 0): $s = ''; else: $s = strtoupper($s); endif;\n    return $s ?: null;\n}\n", i, i)
		fmt.Fprintf(&b, "class Widget%d extends \\Legacy\\Base implements \\Countable {\n    use \\Legacy\\Traits\\Logs;\n    public const KIND = 'w%d';\n    protected static ?array $cache = null;\n    public function __construct(protected readonly int $id = %d, private array $opts = []) { parent::__construct(); }\n    public function count(): int { return count($this->opts); }\n    public function render(): string { return sprintf('<div class=\"%%s\">%%d</div>', self::KIND, $this->id) . $this?->opts['x'] ?? ''; }\n}\n", i, i, i)
		fmt.Fprintf(&b, "?>\n<div class=\"row-%d\"><?php if (isset($rows[%d])): ?><span><?= (int) $rows[%d] ?></span><?php endif ?></div>\n<?php\n", i, i, i)
		b.WriteString("$m = match (true) { $x > 1 => 'a', default => 'b' };\n$f = static fn(int $n): int => $n * 2;\n$g = function &() use (&$m) { return $m; };\n# comment ?> <b>html after a comment</b> <?php\n")
	}
	b.WriteString("$broken = function ( { ;\n")
	b.WriteString("$term = $_GET['term'];\n")
	start := strings.Count(b.String(), "\n") + 1
	b.WriteString("echo \"<h2>Results for $term</h2>\";\n")
	src := b.String()
	begin := time.Now()
	got := run("legacy/page.php", src)
	if d := time.Since(begin); d > 10*time.Second {
		t.Fatalf("took %s", d)
	}
	if _, ok := got[fmt.Sprintf("legacy/page.php:%d:%d", start, XSS)]; !ok || len(got) != 1 {
		t.Fatalf("want line %d, got %v", start, got)
	}
}

func TestPHPHostileInput(t *testing.T) {
	deep := strings.Repeat("(", 20000)
	cases := map[string]string{
		"a.php": "<?php\n$x = " + deep + ";\necho $_GET['x'];\n", "b.php": "<?php\nfunction f( { \"unterminated", "c.php": "<?php\n$s = <<<EOT\nnever closed\n",
		"d.php": "<?php /* open", "e.php": "<?php class A extends A { function f() { return $this->f(); } } (new A())->f();", "f.php": "<?php class X {" + strings.Repeat("{", 5000),
		"g.php": "<?php\n$s = $_GET['x']" + strings.Repeat(" . $s", 200000) + ";\n", "h.php": "<?php\n$s" + strings.Repeat("->x()", 200000) + ";\n",
		"i.php": "<html>" + strings.Repeat("<?= 1 ?>", 20000), "j.php": "<?php\n\"" + strings.Repeat("{$a", 3000), "k.php": "<?php\n" + strings.Repeat("if ($x): ", 3000),
		"l.php": "<?php\n$a = [" + strings.Repeat("[", 30000), "m.php": "<?php\ntrait T { use T; function f() { $this->g(); } } class C { use T; } (new C())->f();",
		"n.php": "<?php\n" + strings.Repeat("$a = \"${", 2000), "o.php": "<?php\n`" + strings.Repeat("$x->", 5000),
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

func FuzzPHP(f *testing.F) {
	f.Add("<?php\necho $_GET['x'];\n")
	f.Add("<p><?= \"{$a['b']} $c->d ${e}\" ?></p>")
	f.Fuzz(func(t *testing.T, src string) {
		run("a.php", src)
	})
}

// The rest of the sinks the model knows, each with a safe twin.
func TestPHPMoreSinks(t *testing.T) {
	q := "$x = $_POST['x'];\n"
	runPHPCases(t, []phpCase{
		{"mysqli multi query", q + "$c = mysqli_connect('h');\nmysqli_multi_query($c, \"UPDATE t SET a = '$x'\");\n", SQL},
		{"mysqli real query method", q + "$m = new mysqli('h');\n$m->real_query('SELECT ' . $x);\n", SQL},
		{"mysqli prepare text", q + "$m = new mysqli('h');\n$m->prepare('SELECT * FROM t WHERE a = ' . $x);\n", SQL},
		{"pg send query", q + "$c = pg_connect('x');\npg_send_query($c, \"SELECT '$x'\");\n", SQL},
		{"sqlite query", q + "sqlite_query($db, \"SELECT '$x'\");\n", SQL},
		{"sqlite3", q + "$db = new SQLite3('a.db');\n$db->querySingle(\"SELECT '$x'\");\n", SQL},
		{"sqlite3 escaped", q + "$db = new SQLite3('a.db');\n$db->querySingle(\"SELECT '\" . SQLite3::escapeString($x) . \"'\");\n", 0},
		{"addslashes", q + "mysql_query(\"SELECT * FROM t WHERE a = '\" . addslashes($x) . \"'\");\n", 0},
		{"esc sql", q + "$wpdb->query(\"DELETE FROM t WHERE a = '\" . esc_sql($x) . \"'\");\n", 0},
		{"wpdb query", q + "$wpdb->query(\"DELETE FROM t WHERE a = '$x'\");\n", SQL},
		{"wpdb get row", q + "global $wpdb;\n$wpdb->get_row(\"SELECT * FROM t WHERE a = '$x'\");\n", SQL},
		{"wpdb get col prepared", q + "global $wpdb;\n$wpdb->get_col($wpdb->prepare('SELECT a FROM t WHERE b = %s', $x));\n", 0},
		{"wpdb prepare with text", q + "global $wpdb;\n$wpdb->get_col($wpdb->prepare(\"SELECT a FROM t WHERE b = '$x' AND c = %d\", 1));\n", SQL},
		{"codeigniter", "class Items extends CI_Controller {\n  public function find() {\n    $id = $this->input->get('id');\n    return $this->db->query(\"SELECT * FROM items WHERE id = $id\");\n  }\n}\n", SQL},
		{"codeigniter escaped", "class Items extends CI_Controller {\n  public function find() {\n    $id = $this->db->escape($this->input->get('id'));\n    return $this->db->query(\"SELECT * FROM items WHERE id = $id\");\n  }\n}\n", 0},
		{"pcntl exec", q + "pcntl_exec('/bin/' . $x);\n", Command},
		{"file", q + "$lines = file('data/' . $x);\n", Path},
		{"scandir", q + "$all = scandir('uploads/' . $x);\n", Path},
		{"copy", q + "copy('in.txt', 'out/' . $x);\n", Path},
		{"rename", q + "rename('out/' . $x, 'old.txt');\n", Path},
		{"mkdir", q + "mkdir('users/' . $x);\n", Path},
		{"glob", q + "glob('logs/' . $x . '*.log');\n", Path},
		{"sanitize file name", q + "unlink('tmp/' . sanitize_file_name($x));\n", 0},
		{"guzzle", "use GuzzleHttp\\Client;\n" + q + "$c = new Client();\n$c->request('GET', $x);\n", SSRF},
		{"guzzle fixed", "use GuzzleHttp\\Client;\n" + q + "$c = new Client();\n$c->request('GET', 'https://api.example.com/v2/' . $x);\n", 0},
		{"get headers", q + "get_headers($x);\n", SSRF},
		{"redirect away", "$r = redirect()->away($_GET['next']);\n", Redirect},
		{"location fixed site", "header('Location: https://example.com/next?u=' . $_GET['next']);\n", 0},
		{"maybe unserialize", q + "maybe_unserialize($x);\n", Deserialize},
		{"xml element", q + "new SimpleXMLElement($x, LIBXML_NOENT);\n", XXE},
		{"xml element default", q + "new SimpleXMLElement($x);\n", 0},
		{"dom default", q + "$d = new DOMDocument();\n$d->loadXML($x);\n", 0},
		{"vprintf", q + "vprintf('<b>%s</b>', [$x]);\n", XSS},
		{"wp die", q + "wp_die('Bad value ' . $x);\n", XSS},
		{"text content type", q + "header('Content-Type: text/plain; charset=utf-8');\necho $x;\n", 0},
		{"output of a command", "$o = shell_exec('uptime');\necho \"<pre>$o</pre>\";\n", 0},
		{"database rows", "$pdo = new PDO('sqlite:x');\nforeach ($pdo->query('SELECT name FROM t') as $row) { echo '<li>' . $row['name']; }\n$st = $pdo->prepare('SELECT a FROM t WHERE id = ?');\n$st->execute([$_GET['id']]);\nwhile ($r = $st->fetch()) { echo $r['a']; }\n", 0},
	})
}

// Typical safe code must stay quiet.
func TestPHPSafeCode(t *testing.T) {
	laravel := `<?php
namespace App\Http\Controllers;

use App\Models\User;
use App\Models\Post;
use App\Http\Requests\StoreUserRequest;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function index(Request $request)
    {
        $users = User::where('active', 1)->orderBy('name')->paginate(20);
        return view('users.index', compact('users'));
    }

    public function store(StoreUserRequest $request)
    {
        $user = User::create($request->validated());
        return redirect()->route('users.show', $user);
    }

    public function update(Request $request, User $user)
    {
        $user->update($request->only('name', 'email'));
        return back()->with('status', 'saved');
    }

    public function search(Request $request)
    {
        $q = $request->input('q');
        $posts = Post::where('title', 'like', "%{$q}%")->latest()->get();
        return response()->json($posts);
    }

    public function show(User $user)
    {
        return view('users.show', ['user' => $user, 'name' => $user->name]);
    }
}
`
	models := "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass User extends Model { protected $fillable = ['name', 'email']; }\nclass Post extends Model {}\n"
	formReq := "<?php\nnamespace App\\Http\\Requests;\nuse Illuminate\\Foundation\\Http\\FormRequest;\nclass StoreUserRequest extends FormRequest { public function rules(): array { return ['name' => 'required']; } }\n"
	wp := `<?php
function items_admin() {
	global $wpdb;
	$id   = absint( $_GET['id'] ?? 0 );
	$item = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}items WHERE id = %d", $id ) );
	echo '<h1>' . esc_html( $item->title ) . '</h1>';
	echo '<a href="' . esc_url( add_query_arg( 'page', 'items', admin_url( 'admin.php' ) ) ) . '">' . esc_html__( 'Back', 'items' ) . '</a>';
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}items WHERE id = %d", $id ) );
	if ( isset( $_POST['title'] ) && check_admin_referer( 'save' ) ) {
		update_option( 'items_title', sanitize_text_field( wp_unslash( $_POST['title'] ) ) );
	}
	printf( '<p>%s</p>', esc_html( get_option( 'items_title' ) ) );
}
`
	plain := `<?php
$page = isset($_GET['page']) ? (int) $_GET['page'] : 1;
$offset = ($page - 1) * 10;
$sort = $_GET['sort'] ?? 'date';
if (!in_array($sort, ['title', 'date'], true)) { $sort = 'date'; }
$pdo = new PDO('mysql:host=localhost;dbname=app', 'app', 'secret');
$stmt = $pdo->prepare("SELECT * FROM posts ORDER BY $sort LIMIT :o, 10");
$stmt->bindValue(':o', $offset, PDO::PARAM_INT);
$stmt->execute();
?>
<ul>
<?php while ($row = $stmt->fetch(PDO::FETCH_ASSOC)): ?>
  <li><?= htmlspecialchars($row['title'], ENT_QUOTES) ?></li>
<?php endwhile; ?>
</ul>
<p>Page <?= $page ?> of <?= (int) ceil(100 / 10) ?></p>
<?php
$file = basename($_GET['file'] ?? 'readme.txt');
readfile(__DIR__ . '/docs/' . $file);
header('Location: /posts.php?page=' . urlencode((string) $page));
`
	got := run("app/Http/Controllers/UserController.php", laravel, "app/Models/User.php", models, "app/Http/Requests/StoreUserRequest.php", formReq,
		"wp-content/plugins/items/admin.php", wp, "public/posts.php", plain)
	if len(got) != 0 {
		t.Fatalf("safe code reported: %v", got)
	}
}

// A FormRequest subclass is the request; a trait in another file gives the
// class its methods.
func TestPHPRequestClassesAndTraits(t *testing.T) {
	formReq := "<?php\nnamespace App\\Http\\Requests;\nuse Illuminate\\Foundation\\Http\\FormRequest;\nclass SearchRequest extends FormRequest { public function rules(): array { return []; } }\n"
	trait := "<?php\nnamespace App\\Support;\ntrait RunsQueries {\n    protected function run(string $sql) {\n        return \\DB::unprepared($sql);\n    }\n}\n"
	ctl := "<?php\nnamespace App\\Http\\Controllers;\nuse App\\Http\\Requests\\SearchRequest;\nuse App\\Support\\RunsQueries;\nclass SearchController extends Controller {\n    use RunsQueries;\n" +
		"    public function find(SearchRequest $request) {\n        return $this->run('SELECT * FROM t WHERE a = ' . $request->safe()['a']);\n    }\n}\n"
	got := run("app/Http/Requests/SearchRequest.php", formReq, "app/Support/RunsQueries.php", trait, "app/Http/Controllers/SearchController.php", ctl)
	if _, ok := got[fmt.Sprintf("app/Support/RunsQueries.php:5:%d", SQL)]; !ok || len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

// Request readers of each framework, one line each.
func TestPHPRequestReaders(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		want       Sink
	}{
		{"only", "$a = $request->only('a'); echo $a['a'];", XSS},
		{"except", "echo implode(',', $request->except('b'));", XSS},
		{"route", "echo $request->route('slug');", XSS},
		{"json", "echo $request->json('name');", XSS},
		{"content", "echo $request->getContent();", XSS},
		{"bearer is text", "echo $request->bearerToken();", XSS},
		{"has", "echo $request->has('a') ? 'yes' : 'no';", 0},
		{"user", "echo $request->user()->name;", 0},
		{"method", "echo $request->method();", 0},
		{"attributes", "echo $request->attributes->get('id');", XSS},
		{"cookies bag", "echo $request->cookies->get('id');", XSS},
		{"psr7 query", "echo $request->getQueryParams()['id'];", XSS},
		{"psr7 body", "echo $request->getParsedBody()['id'];", XSS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "<?php\nuse Illuminate\\Http\\Request;\nfunction handle(Request $request) {\n    " + tc.code + "\n}\n"
			if got := run("app/handler.php", src); sinks(got) != tc.want {
				t.Fatalf("sinks %b, want %b: %v", sinks(got), tc.want, got)
			}
		})
	}
	rest := "<?php\nadd_action('rest_api_init', function () {\n    register_rest_route('x/v1', '/a', ['methods' => 'POST', 'callback' => function (WP_REST_Request $r) {\n        $p = $r->get_json_params();\n        $all = $r->get_params();\n        echo $p['a'] . $all['b'];\n    }]);\n});\n"
	if got := run("plugin.php", rest); sinks(got) != XSS {
		t.Fatalf("REST callback: %v", got)
	}
	interp := "<?php\nclass U { public $name; }\n$u = new U();\n$u->name = $_GET['n'];\necho \"<p>Hi $u->name</p>\";\n"
	if got := run("u.php", interp); sinks(got) != XSS {
		t.Fatalf("property in a string: %v", got)
	}
}
