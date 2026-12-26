<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// A real PHP web server with a careless app: attacks, ordinary use, modes that
// change while it runs, Stop agents, and Kestiro away.
//   php tests/app.php [first port] [folder for its files]

$port = (int) ($argv[1] ?? 7671);
$dir = ($argv[2] ?? sys_get_temp_dir()) . '/kestiro-php-' . getmypid();
mkdir($dir);
$failed = $passed = 0;
$ext = [];
foreach (['pdo_sqlite', 'curl', 'sodium', 'openssl'] as $e) {
    if (PHP_OS_FAMILY === 'Windows' && !preg_match('/^extension=(?:php_)?' . $e . '\b/m', (string) @file_get_contents((string) php_ini_loaded_file()))) {
        array_push($ext, '-d', 'extension=' . $e);
    }
}
$php = array_merge([PHP_BINARY, '-d', 'extension_dir=' . ini_get('extension_dir')], ini_get('extension_dir') === 'C:\php\ext' ? ['-d', 'extension_dir=' . dirname(PHP_BINARY) . '/ext'] : [], $ext);
$procs = [];
$serve = static function (int $port, array $options, string $root, array $env) use ($php, &$procs, $dir) {
    $log = ['file', "$dir/$port.log", 'a'];
    $procs[$port] = proc_open(array_merge($php, $options), [['pipe', 'r'], $log, $log], $pipes, $root, $env + getenv());
    for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', $port, $a, $b, 0.1); $i++) {
        usleep(50000);
    }
};
$same = static function ($got, $want, string $what) use (&$failed, &$passed) {
    if ($got === $want) {
        $passed++;
        return;
    }
    $failed++;
    echo 'FAILED ', $what, "\n  got  ", json_encode($got), "\n  want ", json_encode($want), "\n";
};
$get = static function (string $kind, string $v, array $headers = [], ?int $to = null) use ($port): array {
    $b = file_get_contents('http://127.0.0.1:' . ($to ?? $port + 1) . "/$kind", false, stream_context_create(['http' => [
        'method' => 'POST', 'content' => http_build_query(['v' => $v]), 'header' => array_merge(['Content-Type: application/x-www-form-urlencoded', 'Connection: close'], $headers), 'ignore_errors' => true, 'timeout' => 10]]));
    return [(int) substr($http_response_header[0], 9, 3), $b];
};
$pair = sodium_crypto_sign_keypair();
file_put_contents("$dir/key", sodium_crypto_sign_secretkey($pair));
$config = ['format' => 'kestiro-app-config/1', 'version' => 1, 'app' => 'app_test', 'mode' => 'monitor'];
$set = static function (array $change) use (&$config, $dir) {
    $config = array_merge($config, $change, ['version' => $config['version'] + 1]);
    file_put_contents("$dir/config", json_encode($config));
};
$events = static fn (): array => array_merge([], ...array_map(static fn ($l) => json_decode($l, true)['events'] ?? [], @file("$dir/events") ?: []));

try {
    $set(['calls' => ['sql' => 'block', 'shell' => 'block', 'file' => 'block', 'web' => 'block', 'deserialize' => 'block'], 'allow_hosts' => ["localhost:$port"]]);
    $serve($port, ['-S', "127.0.0.1:$port", __DIR__ . '/kestiro.php'], __DIR__, ['FAKE_DIR' => $dir, 'PHP_CLI_SERVER_WORKERS' => '4']);
    // The attacker's own server: another port, so it is not the allowed one.
    $serve($port + 2, ['-S', '127.0.0.1:' . ($port + 2), __DIR__ . '/kestiro.php'], __DIR__, ['FAKE_DIR' => $dir]);
    $app = ['KESTIRO_APP_URL' => "http://127.0.0.1:$port", 'KESTIRO_APP_TOKEN' => 'kapp1.app_test.s3.' . bin2hex(sodium_crypto_sign_publickey($pair)), 'KESTIRO_APP_CACHE' => "$dir/state"];
    $opcache = ['-d', 'zend_extension=opcache', '-d', 'opcache.enable_cli=1', '-d', 'opcache.revalidate_freq=0', '-d', "opcache.file_cache=", '-d', "session.save_path=$dir"];
    $serve($port + 1, array_merge($opcache, ['-d', 'auto_prepend_file=' . dirname(__DIR__) . '/register.php', '-S', '127.0.0.1:' . ($port + 1), '-t', __DIR__ . '/app']), __DIR__, $app);

    $attacks = [
        'sql' => "' UNION SELECT secret FROM items --", 'shell' => 'x & echo hacked', 'quoted' => PHP_OS_FAMILY === 'Windows' ? '" & echo hacked "' : '$(echo hacked)',
        'file' => '../../../../../../../etc/passwd', 'page' => '../../../../../etc/passwd', 'web' => 'http://127.0.0.1:' . ($port + 2) . '/inside', 'curl' => 'http://127.0.0.1:' . ($port + 2) . '/inside',
        'data' => 'O:8:"stdClass":1:{s:1:"a";i:1;}',
    ];
    $ordinary = [
        'sql' => 'select', 'bound' => "O'Brien & sons", 'shell' => 'Anna', 'quoted' => 'Anna Smith', 'file' => 'ok.txt', 'page' => 'page.php', 'web' => "http://localhost:$port/inside",
        'curl' => "http://localhost:$port/to-inside", 'data' => 'a:1:{i:0;s:2:"ok";}',
    ];
    $want = ['[{"name":"select"}]', '["O\'Brien & sons"]', 'hello Anna', null, 'fine', 'page', 'internal|HTTP/1.1 200 OK', null, '["ok"]'];
    foreach ([1, 2, 3] as $round) { // the second round comes from the opcode cache
        foreach ($attacks as $kind => $v) {
            [$status, $body] = $get($kind, $v);
            $same([$status, isset(json_decode($body, true)['reference'])], [403, true], "REQ_MON002 attack on $kind, round $round: " . substr($body, 0, 200));
        }
        foreach (array_values(array_keys($ordinary)) as $i => $kind) {
            if ($kind === 'curl') {
                continue; // below: the allowed server sends us elsewhere
            }
            [$status, $body] = $get($kind, $ordinary[$kind]);
            $same([$status, $want[$i] ?? $body], [200, $body], "REQ_MON002 ordinary use of $kind, round $round");
        }
    }
    $same($get('where', 'x'), [200, 'lib.php:' . (array_search('        return basename(__FILE__) . \':\' . __LINE__ . \':\' . basename((new \ReflectionClass(self::class))->getFileName()) . \':\' . basename(debug_backtrace()[0][\'file\']);',
        file(__DIR__ . '/app/lib.php', FILE_IGNORE_NEW_LINES)) + 1) . ':lib.php:index.php'], 'files keep their names and lines');
    // The request chose an allowed server, which then points inside.
    $same($get('curl', "http://localhost:$port/to-inside")[0], 403, 'REQ_MON002 a redirect to an internal address, with curl');
    $same($get('web', "http://localhost:$port/to-inside")[0], 403, 'REQ_MON002 a redirect to an internal address, with file_get_contents');
    $same(str_contains($get('sql', $attacks['sql'], ['Accept: text/html'])[1], '<h1>Request blocked</h1>'), true, 'a person gets a page');

    // Modes change without a restart.
    $set(['calls' => ['sql' => 'monitor', 'file' => 'block'], 'routes' => [['path' => '/quoted', 'calls' => ['shell' => 'block']]]]);
    usleep(900000);
    $same([$get('sql', $attacks['sql'])[0], $get('file', $attacks['file'])[0], $get('quoted', $attacks['quoted'])[0], str_contains($get('shell', $attacks['shell'])[1], 'hacked')],
        [200, 403, 403, true], 'REQ_MON003 one mode for each route and each kind of call');
    $last = null;
    foreach ($events() as $e) {
        $last = $e['call'] === 'sql' && $e['action'] === 'logged' ? $e : $last;
    }
    $same([$last['path'] ?? '', $last['param'] ?? '', $last['mode'] ?? ''], ['/sql', 'v', 'monitor'], 'the watched attack is recorded');

    // Who did it.
    $get('sql', $attacks['sql'], ['X-Kestiro-Agent-Id: helper', 'X-Kestiro-Session-Id: ses_1', 'Authorization: Bearer top-secret-value']);
    usleep(200000);
    $all = $events();
    $e = end($all);
    $same([$e['agent_id'], $e['session_id'], $e['credential']['kind'], str_contains(json_encode($all), 'top-secret-value')], ['helper', 'ses_1', 'bearer', false], 'REQ_MON007 the agent and the credential, never the secret');
    $set(['stopped_agents' => ['helper']]);
    usleep(900000);
    $same([$get('file', 'ok.txt', ['X-Kestiro-Agent-Id: helper'])[0], $get('file', 'ok.txt', ['X-Kestiro-Agent-Id: other'])[0], $get('file', 'ok.txt')[0]], [403, 200, 200], 'Stop agents stops one agent');

    // Kestiro is away: the app goes on, and keeps what it was told.
    touch("$dir/away");
    usleep(900000);
    $start = microtime(true);
    $same([$get('file', 'ok.txt')[0], $get('file', $attacks['file'])[0]], [200, 403], 'REQ_IRD005 the settings stay when Kestiro is away');
    $same(microtime(true) - $start < 3, true, 'the app is not held up when Kestiro is away');
    unlink("$dir/away");

    // The first line of the first file does the same as auto_prepend_file.
    $front = "$dir/front.php";
    file_put_contents($front, "<?php\nrequire " . var_export(dirname(__DIR__) . '/register.php', true) . ";\n\$name = 'global';\necho \$GLOBALS['name'] . file_get_contents(__DIR__ . '/' . (\$_POST['v'] ?? 'x'));\n");
    file_put_contents("$dir/x", ' ok');
    $serve($port + 3, ['-S', '127.0.0.1:' . ($port + 3), $front], $dir, $app);
    $same([$get('', 'x', [], $port + 3), $get('', $attacks['file'], [], $port + 3)[0]], [[200, 'global ok'], 403], 'one line in the first file is enough');
    file_put_contents($front, "<?php\nrequire " . var_export(dirname(__DIR__) . '/register.php', true) . ";\nfunction own() { return 'own'; }\nrequire __DIR__ . '/part.php';\n");
    file_put_contents("$dir/part.php", "<?php echo own() . file_get_contents(__DIR__ . '/' . \$_POST['v']);");
    $same([$get('', 'x', [], $port + 3), $get('', $attacks['file'], [], $port + 3)[0]], [[200, 'own ok'], 403], 'a first file with its own functions keeps working');

    $lines = @file("$dir/events") ?: [];
    $s = json_decode(end($lines), true);
    printf("checks took %.0f microseconds for each request (%d requests, %d calls)\n", $s['micros'] / max(1, $s['requests']), $s['requests'], $s['calls']);
} finally {
    foreach ($procs as $p) {
        proc_terminate($p);
        proc_close($p);
    }
    foreach (glob("$dir/*.log") as $f) {
        foreach (file($f) as $l) {
            if (preg_match('/kestiro|Fatal|Warning|Notice|Deprecated/', $l)) {
                echo basename($f), ': ', $l;
            }
        }
    }
}
echo $passed, ' passed, ', $failed, " failed\n";
exit($failed ? 1 : 0);
