<?php
/**
 * Plugin Name: Careless shop
 * License: Apache-2.0
 */
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// The same shop as a WordPress plugin. WordPress adds slashes to every
// request value, and most careless plugins take them away again.
add_action('init', function () {
    global $wpdb;
    $what = trim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/');
    $json = json_decode(file_get_contents('php://input'), true);
    $q = (is_array($json) ? $json : []) + wp_unslash($_POST) + wp_unslash($_GET);
    switch ($what) {
        case 'hello':
            $out = 'Hello ' . $q['name'];
            break;
        case 'items':
            $out = implode("\n", $wpdb->get_col('SELECT name FROM items WHERE id = ' . $q['id']));
            break;
        case 'find':
            $out = implode("\n", $wpdb->get_col($wpdb->prepare('SELECT name FROM items WHERE name = %s', $q['name'])));
            break;
        case 'ping':
            $out = shell_exec('echo pinging ' . $q['host']);
            break;
        case 'file':
            $out = file_get_contents(getenv('DOCS') . '/' . $q['name']);
            break;
        case 'fetch':
        case 'partners':
            $r = wp_remote_get($what === 'fetch' ? $q['url'] : getenv('INSIDE') . '/partners');
            $out = is_wp_error($r) ? $r->get_error_message() : wp_remote_retrieve_body($r);
            break;
        case 'load':
            $out = print_r(maybe_unserialize($q['data']), true);
            break;
        case 'note':
            $out = 'saved ' . strlen($q['text']);
            break;
        default:
            return;
    }
    header('Content-Type: text/plain; charset=utf-8');
    echo $out;
    exit;
});
