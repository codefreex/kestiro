<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

declare(strict_types=1);

namespace App;

use PDO;

final class Work
{
    public static function sql(string $v)
    {
        $db = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $db->exec("CREATE TABLE items(name TEXT, secret TEXT); INSERT INTO items VALUES ('O''Brien & sons','s1'),('select','s2')");
        return json_encode($db->query("SELECT name FROM items WHERE name = '$v'", PDO::FETCH_ASSOC)->fetchAll());
    }

    public static function bound(string $v)
    {
        $db = new PDO('sqlite::memory:');
        $db->exec("CREATE TABLE items(name TEXT); INSERT INTO items VALUES ('O''Brien & sons')");
        $q = $db->prepare('SELECT name FROM items WHERE name = ?');
        $q->execute([$v]);
        return json_encode($q->fetchAll(PDO::FETCH_COLUMN));
    }

    public static function shell(string $v)
    {
        exec('echo hello ' . $v, $out);
        return implode("\n", $out);
    }

    public static function quoted(string $v)
    {
        return `echo hello "$v"`;
    }

    public static function file(string $v)
    {
        return file_get_contents(__DIR__ . '/docs/' . $v);
    }

    public static function page(string $v)
    {
        return include __DIR__ . '/docs/' . $v;
    }

    public static function web(string $v)
    {
        return file_get_contents($v) . '|' . ($http_response_header[0] ?? 'no headers');
    }

    public static function curl(string $v)
    {
        $c = curl_init();
        curl_setopt_array($c, [CURLOPT_URL => $v, CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_TIMEOUT => 3]);
        return curl_exec($c) . '|' . curl_getinfo($c, CURLINFO_RESPONSE_CODE);
    }

    public static function data(string $v)
    {
        return json_encode(unserialize($v));
    }

    public static function where(string $v)
    {
        return basename(__FILE__) . ':' . __LINE__ . ':' . basename((new \ReflectionClass(self::class))->getFileName()) . ':' . basename(debug_backtrace()[0]['file']);
    }
}
