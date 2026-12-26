<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// A careless app, as many are.
session_start();
require_once 'lib.php';
$v = $_REQUEST['v'] ?? json_decode(file_get_contents('php://input'), true)['v'] ?? '';
ob_start();
$kind = trim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/');
if (!is_callable("App\\Work::$kind")) {
    echo 'home';
    return;
}
try {
    echo App\Work::$kind($v);
} catch (\Exception $e) {
    http_response_code(500);
    echo 'error: ' . $e->getMessage();
}
