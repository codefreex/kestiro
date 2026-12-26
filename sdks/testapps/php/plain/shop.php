<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// What a careless shop does with request values. prove.py attacks it.

function rows(string $sql, array $args = []): string
{
    static $db = null;
    if (!$db) {
        $u = parse_url(getenv('DATABASE_URL'));
        $db = new PDO("pgsql:host={$u['host']};port={$u['port']};dbname=" . substr($u['path'], 1), $u['user'], $u['pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_PERSISTENT => true]);
    }
    if ($args) {
        $s = $db->prepare($sql);
        $s->execute($args);
    } else {
        $s = $db->query($sql);
    }
    return implode("\n", $s->fetchAll(PDO::FETCH_COLUMN));
}

function shop(string $what, array $q): string
{
    switch ($what) {
        case 'hello':
            return 'Hello ' . $q['name'];
        case 'items':
            return rows('SELECT name FROM items WHERE id = ' . $q['id']);
        case 'find':
            return rows('SELECT name FROM items WHERE name = ?', [$q['name']]);
        case 'ping':
            return (string) shell_exec('echo pinging ' . $q['host']);
        case 'file':
            return file_get_contents(getenv('DOCS') . '/' . $q['name']);
        case 'fetch':
            $ch = curl_init($q['url']);
            curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 5]);
            return (string) curl_exec($ch);
        case 'partners':
            return file_get_contents(getenv('INSIDE') . '/partners');
        case 'greet':
            ob_start();
            eval('?>Hello ' . $q['name']);
            return ob_get_clean();
        case 'load':
            return print_r(unserialize($q['data']), true);
        case 'note':
            return 'saved ' . strlen($q['text']);
    }
    http_response_code(404);
    return '';
}
