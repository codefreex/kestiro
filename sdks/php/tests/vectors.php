<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// The shared cases, and how the calls of an app are changed.
//   php tests/vectors.php

namespace Kestiro\Protect;

require __DIR__ . '/../src/load.php';

$failed = $passed = 0;
function same($got, $want, string $what): void
{
    global $failed, $passed;
    if ($got === $want) {
        $passed++;
        return;
    }
    $failed++;
    echo 'FAILED ', $what, "\n  got  ", json_encode($got), "\n  want ", json_encode($want), "\n";
}

$spec = static fn (string $name) => json_decode(file_get_contents(__DIR__ . '/../../spec/' . $name), true, 64, JSON_THROW_ON_ERROR);
$inputs = static fn (?array $list) => array_map(static fn ($x) => new Input($x['where'], $x['name'] ?? '', $x['value']), $list ?? []);

$doc = require __DIR__ . '/../src/ruledata.php';
same($doc, $spec('rules.json'), 'the rules are the shared file');
$rules = new Rules($doc);
$v = $spec('vectors.json');
foreach ($v['request'] as $c) {
    $got = array_map(static fn ($h) => $h->rule, $rules->scanRequest($inputs([$c['input']])));
    sort($got);
    same($got, $c['rules'] ?? [], 'request: ' . $c['input']['value']);
}
foreach ($v['calls'] as $c) {
    $h = $rules->checkCall($inputs($c['inputs']), $c['call']['kind'], $c['call']);
    same([$h->rule ?? '', $h->monitorOnly ?? false], [$c['want'], $c['monitor_only'] ?? false], 'REQ_MON002 call: ' . $c['note'] . ' ' . json_encode($c['call']) . json_encode($c['inputs']));
}

$s = $spec('settings-vectors.json');
$key = base64_decode($s['public_key']);
same(Config::token($s['token']), ['app_test', '0123456789abcdef0123456789abcdef', $key], 'the token');
$raises = static function (callable $f): bool {
    try {
        $f();
        return false;
    } catch (\RuntimeException $e) {
        return true;
    }
};
$config = new Config(json_decode(Config::open($s['signed'], Config::FORMAT, [$key]), true));
same($raises(static fn () => Config::open($s['changed'], Config::FORMAT, [$key])), true, 'changed settings are refused');
same($raises(static fn () => Config::open($s['as_rules'], Rules::FORMAT, [$key])), true, 'settings are not accepted as rules');
$new = new Rules(json_decode(Config::open($s['new_rules'], Rules::FORMAT, [str_repeat("\0", 32), $key]), true));
same([$new->version, count($new->scanRequest([new Input('query', 'q', 'a new-attack!')]))], [2, 1], 'signed new rules');
foreach ($s['modes'] as $m) {
    same($config->modeFor($m['method'], $m['path'], $m['call'], $m['rule'], $m['category']), $m['want'], 'REQ_MON003 mode: ' . json_encode($m));
}
foreach ($s['temp'] as $t) {
    same(array_map(static fn ($h) => $h->rule, $config->matchTemp($rules, $t['method'], $t['path'], $inputs($t['inputs']))), $t['want'] ?? [], 'temporary rule: ' . $t['note']);
}
$message = Config::FORMAT . "\n" . base64_decode($s['signed']['payload']);
$sig = base64_decode($s['signed']['sig']);
same([Ed25519::plain($key, $message, $sig), Ed25519::plain($key, $message . ' ', $sig), Ed25519::plain($key, $message, substr($sig, 0, 63) . "\0")], [true, false, false], 'the signature check in plain PHP');

// How calls are changed when a file loads.
$k = '\Kestiro\Protect\Calls::';
$cases = [
    ['exec($a, $out, $code);', "exec({$k}shell(\$a), \$out, \$code);"],
    ['\exec("ls " . $a);', "\\exec({$k}shell(\"ls \" . \$a));"],
    ["exec('date');", "exec('date');"],
    ['$x->exec($a); X::exec($a); function exec($a) {} new exec($a);', null],
    ['copy($a, f($b, [1, 2]));', "copy({$k}file(\$a), {$k}file(f(\$b, [1, 2])));"],
    ['unlink(trim(file_get_contents($a)));', "unlink({$k}file(trim(file_get_contents({$k}file(\$a)))));"],
    ['readfile(file_get_contents($a));', "readfile({$k}file(file_get_contents({$k}file(\$a))));"],
    ['exec(...$a); exec(...);', null],
    ["require 'a.php';", "require  {$k}load('a.php');"],
    ['$x = (include $f . ".php")["a"] ?? 1;', "\$x = (include  {$k}load(\$f . \".php\"))[\"a\"] ?? 1;"],
    ['include $f or die("no");', "include  {$k}load(\$f) or die(\"no\");"],
    ['include($f);', "include {$k}load((\$f));"],
    ['return $a ? require $b : require $c;', "return \$a ? require  {$k}load(\$b) : require  {$k}load(\$c);"],
    ['$r = `ls "$dir" \`x\``;', "\$r = \\shell_exec({$k}shell(\"ls \\\"\$dir\\\" `x`\"));"],
    ['eval($code);', "eval({$k}code(\$code));"],
    ['$t = $twig->createTemplate($s);', "\$t = \$twig->createTemplate({$k}template(\$s));"],
    ['curl_exec($c);', "{$k}curl_exec(\$c);"],
    ['new PDO($d);', class_exists('PDO') ? 'new \Kestiro\Protect\PDO($d);' : null],
    ['namespace A; new PDO($d);', null],
    ['namespace A; use PDO; class B extends PDO {} new \PDO($d); PDO::FETCH_ASSOC;', 'namespace A; use PDO; class B extends \Kestiro\Protect\PDO {} new \Kestiro\Protect\PDO($d); PDO::FETCH_ASSOC;'],
    ['namespace A; use B\PDO; new PDO($d);', null],
    ['$f = fn() => file_put_contents($a, $b);', "\$f = fn() => file_put_contents({$k}file(\$a), \$b);"],
    ['echo "exec(\$a) {$x->y(file_get_contents($a))}";', "echo \"exec(\\\$a) {\$x->y(file_get_contents({$k}file(\$a)))}\";"],
    ["// exec(\$a)\n/* require 'x' */ mysqli_query(\$db, \$q);", "// exec(\$a)\n/* require 'x' */ mysqli_query(\$db, {$k}mysql(\$q));"],
];
foreach ($cases as [$from, $to]) {
    same(str_replace('include  \\', 'include  \\', Loader::rewrite('<?php ' . $from)), '<?php ' . ($to ?? $from), 'changed call: ' . $from);
}

// Everything in this package still has valid syntax after the change.
foreach (glob(__DIR__ . '/../src/*.php') as $f) {
    same($raises(static fn () => \PhpToken::tokenize(Loader::rewrite(file_get_contents($f)), TOKEN_PARSE)), false, 'the change keeps ' . basename($f) . ' valid');
}

// Words such as "include" are names in many files. Such a file must stay valid.
foreach ([
    'method' => '<?php class A { public static function include($a) { return $a; } const REQUIRE = 1; function &eval() {} } echo A::include(1), (new A)->include(2), A::REQUIRE, exec($x);',
    'named' => '<?php function f($include) { return $include; } echo f(include: exec($x));',
    'enum' => '<?php enum E: string { case Include = "a"; case Eval = "b"; } exec($x);',
] as $name => $code) {
    if ($name === 'enum' && PHP_VERSION_ID < 80100) {
        continue; // PHP 8.0 has no enums
    }
    $new = Loader::rewrite($code);
    same($raises2 = (static function () use ($new) {
        try {
            \PhpToken::tokenize($new, TOKEN_PARSE);
            return '';
        } catch (\Throwable $e) {
            return $e->getMessage();
        }
    })(), '', 'the change keeps a file with an include ' . $name . ' valid');
    same(str_contains($new, 'exec(\Kestiro\Protect\Calls::shell($x))'), true, 'its calls are still checked: ' . $name);
}
// Signs inside a text with values in it are only text. WordPress writes its statements like this.
foreach (['`', ')', '(', ',', ';', '}', '?', ':'] as $sign) {
    $code = '<?php $f = "' . $sign . '$field' . $sign . ' = NULL"; $g = "$a' . $sign . '$b"; exec("$a' . $sign . '$b"); $h = "' . $sign . '$c";';
    same(Loader::rewrite($code), str_replace("exec(\"\$a$sign\$b\")", "exec(\\Kestiro\\Protect\\Calls::shell(\"\$a$sign\$b\"))", $code), 'a text may hold ' . $sign);
}
same(Loader::safely('<?php echo exec($x;'), '<?php echo exec($x;', 'a file that is not valid loads as it is');
// Laravel and Doctrine open databases like this from PHP 8.4 on.
same(Loader::rewrite('<?php namespace A; use PDO; return PDO::connect($a, $b);'), '<?php namespace A; use PDO; return \Kestiro\Protect\Calls::pdo_connect($a, $b);', 'PDO::connect is watched');
if (class_exists('Pdo\Sqlite', false)) {
    same(Loader::rewrite('<?php return new \Pdo\Sqlite($a);'), '<?php return new \Kestiro\Protect\PdoSqlite($a);', 'the classes of single databases are watched');
    $db = Calls::pdo_connect('sqlite::memory:');
    same([get_class($db), $db instanceof \Pdo\Sqlite, $db->query('SELECT 1')->fetchColumn()], ['Kestiro\Protect\PdoSqlite', true, 1], 'PDO::connect gives the class of the database');
}

// A class that does not fit the one of PHP would stop the whole app.
foreach (['pdo' => 'PDO', 'mysqli' => 'Mysqli', 'sqlite3' => 'SQLite3'] as $extension => $class) {
    same(class_exists('Kestiro\Protect\\' . $class), extension_loaded($extension), 'the class for ' . $extension . ' fits this version of PHP');
}

echo $passed, ' passed, ', $failed, " failed\n";
exit($failed ? 1 : 0);
