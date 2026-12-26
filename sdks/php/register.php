<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Protects the app that PHP is about to run. Either set
//   auto_prepend_file = /path/to/kestiro/register.php
// or make this the first line of the file your web server starts:
//   require __DIR__ . '/../vendor/kestiro/protect/register.php';

if (PHP_VERSION_ID >= 80000 && !defined('KESTIRO_PROTECT')) {
    define('KESTIRO_PROTECT', __DIR__);
    // Functions and classes of the first file exist by now when this is a line
    // in that file. Such a file cannot run a second time.
    $GLOBALS['kestiro_again'] = (static function (string $main): bool {
        if (!preg_match('/\.(?:php\d?|phtml|inc)$/i', $main) || !is_file($main)) {
            return false;
        }
        foreach (get_defined_functions()['user'] as $f) {
            if ((new ReflectionFunction($f))->getFileName() === realpath($main)) {
                return false;
            }
        }
        for ($all = get_declared_classes(), $i = count($all) - 1; $i >= 0 && !($c = new ReflectionClass($all[$i]))->isInternal(); $i--) {
            if ($c->getFileName() === realpath($main)) {
                return false;
            }
        }
        return true;
    })($_SERVER['SCRIPT_FILENAME'] ?? '');
    // The checks inside changed calls must be there in every case.
    require __DIR__ . '/src/load.php';
    if (!in_array(PHP_SAPI, ['cli', 'phpdbg', 'embed'], true)) {
        try {
            \Kestiro\Protect\Protector::$on = new \Kestiro\Protect\Protector();
        } catch (\Throwable $e) {
            error_log('kestiro: this app is not protected: ' . $e->getMessage());
        }
        if (\Kestiro\Protect\Protector::$on) {
            // The inner function runs after all shutdown work of the app.
            register_shutdown_function(static function () {
                register_shutdown_function([\Kestiro\Protect\Protector::$on, 'end']);
            });
            \Kestiro\Protect\Protector::$on->begin();
        }
        // PHP has read the first file already. Run it again with the checks in
        // its calls. It runs here, in the global scope, as it would have.
        if ($GLOBALS['kestiro_again']) {
            unset($GLOBALS['kestiro_again']);
            require \Kestiro\Protect\Calls::load($_SERVER['SCRIPT_FILENAME']);
            if (ini_get('auto_append_file')) {
                include ini_get('auto_append_file');
            }
            exit;
        }
        unset($GLOBALS['kestiro_again']);
        error_log('kestiro: calls in ' . basename($_SERVER['SCRIPT_FILENAME'] ?? '') . ' itself are not checked, because it declares functions or classes. Use auto_prepend_file instead.');
        \Kestiro\Protect\Loader::prepare('');
    }
}
