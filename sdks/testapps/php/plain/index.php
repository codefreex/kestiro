<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

require __DIR__ . '/shop.php';
$body = str_contains($_SERVER['CONTENT_TYPE'] ?? '', 'json') ? json_decode(file_get_contents('php://input'), true) : $_POST;
$out = shop(trim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/'), $body + $_GET);
header('Content-Type: text/plain; charset=utf-8');
echo $out;
