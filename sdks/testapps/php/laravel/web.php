<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// The same shop as routes of a new Laravel app.

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;

Route::any('/{what}', function (Request $r, string $what) {
    $name = fn ($rows) => implode("\n", array_map(fn ($x) => $x->name, $rows));
    $out = match ($what) {
        'hello' => 'Hello ' . $r->input('name'),
        'items' => $name(DB::select('SELECT name FROM items WHERE id = ' . $r->input('id'))),
        'find' => $name(DB::select('SELECT name FROM items WHERE name = ?', [$r->input('name')])),
        'ping' => Process::run('echo pinging ' . $r->input('host'))->output(),
        'file' => file_get_contents(getenv('DOCS') . '/' . $r->input('name')),
        'fetch' => Http::timeout(5)->get($r->input('url'))->body(),
        'partners' => Http::timeout(5)->get(getenv('INSIDE') . '/partners')->body(),
        'greet' => Blade::render('Hello ' . $r->input('name')),
        'load' => print_r(unserialize($r->input('data')), true),
        'note' => 'saved ' . strlen($r->input('text')),
    };
    return response($out)->header('Content-Type', 'text/plain');
})->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class, \Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class]);
