<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Answers like the receiver in the Kestiro program, for the tests.
$dir = getenv('FAKE_DIR');
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/to-inside') { // a server of the attacker that sends visitors inside
    header('Location: http://127.0.0.1:' . $_SERVER['SERVER_PORT'] . '/inside', true, 302);
    return;
}
if ($path === '/inside') {
    echo 'internal';
    return;
}
if (is_file("$dir/away")) {
    http_response_code(503);
    return;
}
if (($_SERVER['HTTP_AUTHORIZATION'] ?? '') !== 'Bearer app_test.s3') {
    http_response_code(401);
    return;
}
if ($path === '/v1/app/events') {
    file_put_contents("$dir/events", file_get_contents('php://input') . "\n", FILE_APPEND);
    return;
}
$config = file_get_contents("$dir/config");
if ((int) $_GET['after'] >= json_decode($config, true)['version'] && $_GET['after'] !== '0') {
    http_response_code(204);
    return;
}
$key = file_get_contents("$dir/key");
echo json_encode(['config' => ['payload' => base64_encode($config), 'key' => 'test', 'sig' => base64_encode(sodium_crypto_sign_detached("kestiro-app-config/1\n" . $config, $key))]]);
