<?php
/**
 * Plugin Name: Kestiro Protect
 * Description: Checks requests, and the database queries and web requests they lead to. Starts in watch-only mode.
 * Version: 0.1.0
 * Requires PHP: 8.0
 * License: Apache-2.0
 */
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Put KESTIRO_APP_URL and KESTIRO_APP_TOKEN in wp-config.php. Copy this file
// and the src folder to wp-content/mu-plugins to start before other plugins.
// With auto_prepend_file (see README.md) all other dangerous calls are checked
// as well, and this file only names the signed-in user.

if (!defined('ABSPATH')) {
    exit;
}

if (!defined('KESTIRO_PROTECT') && PHP_VERSION_ID >= 80000 && PHP_SAPI !== 'cli') {
    define('KESTIRO_PROTECT', __DIR__);
    require (is_dir(__DIR__ . '/src') ? __DIR__ : dirname(__DIR__)) . '/src/load.php';
    try {
        \Kestiro\Protect\Protector::$on = new \Kestiro\Protect\Protector();
        register_shutdown_function(static function () {
            register_shutdown_function([\Kestiro\Protect\Protector::$on, 'end']);
        });
        \Kestiro\Protect\Protector::$on->begin();
        add_filter('query', [\Kestiro\Protect\Calls::class, 'mysql'], PHP_INT_MAX);
        add_filter('pre_http_request', static function ($answer, $args, $url) {
            \Kestiro\Protect\Calls::file($url);
            return $answer;
        }, 1, 3);
    } catch (\Throwable $e) {
        error_log('kestiro: this site is not protected: ' . $e->getMessage());
    }
}
