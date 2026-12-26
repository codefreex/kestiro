<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

if (!class_exists(Protector::class, false)) {
    foreach (['Rules', 'Config', 'Ed25519', 'Request', 'Protector', 'Loader', 'Calls', 'databases'] as $name) {
        require __DIR__ . '/' . $name . '.php';
    }

    /**
     * Starts the library in a program that serves many requests, such as
     * Octane, RoadRunner, Swoole or FrankenPHP workers. Call begin() with each
     * request and end() after it. A refused call raises Blocked there.
     */
    function worker(array $options = []): Protector
    {
        return Protector::$on = new Protector($options + ['throw' => true]);
    }

    /** Names the signed-in user of this request, for the record of an attack. */
    function user(string $name): void
    {
        if (Protector::$on && Protector::$on->request) {
            Protector::$on->request->user = $name;
        }
    }
}
