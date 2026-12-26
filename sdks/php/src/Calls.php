<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

/**
 * What the app's dangerous calls pass their arguments through. Each method
 * gives its argument back unchanged, or does not return.
 */
final class Calls
{
    /** What the app has set on its curl handles: [follow redirects, return the answer, other output]. */
    private static ?\WeakMap $curl = null;

    private static function check(string $kind, array $call): void
    {
        if (Protector::$on && Protector::$on->request) {
            Protector::$on->check($kind, $call);
        }
    }

    // ------------------------------------------------------- shell and files

    public static function shell($command)
    {
        $windows = PHP_OS_FAMILY === 'Windows';
        self::check('shell', is_array($command) ? ['args' => array_map('strval', array_values($command))] : ['text' => (string) $command, 'platform' => $windows ? 'windows' : '']);
        return $command;
    }

    public static function pcntl_exec(string $path, array $args = [], array $env = [])
    {
        self::check('shell', ['args' => array_merge([$path], array_map('strval', array_values($args)))]);
        return $env ? \pcntl_exec($path, $args, $env) : \pcntl_exec($path, $args);
    }

    /** A file name, which in PHP may also be a web address. */
    public static function file($path)
    {
        if (is_string($path) && Protector::$on && Protector::$on->request) {
            if (preg_match('/\A[a-zA-Z][a-zA-Z0-9+.\-]+:/', $path) && strncasecmp($path, 'file:', 5) !== 0) {
                self::web($path);
                self::follow(stream_context_get_default());
            } else {
                self::check('file', ['text' => $path]);
            }
        }
        return $path;
    }

    /** Looks at each step when PHP itself follows a server elsewhere. */
    private static function follow($context): void
    {
        $from = '';
        stream_context_set_params($context, ['notification' => static function (int $code, $severity, ?string $message) use (&$from) {
            if ($code === STREAM_NOTIFY_REDIRECTED && Protector::$on && $message) {
                Protector::$on->redirected($message);
                self::web($message);
            }
        }]);
    }

    public static function context($context)
    {
        if (is_resource($context) && Protector::$on && Protector::$on->request && empty(stream_context_get_params($context)['notification'])) {
            self::follow($context);
        }
        return $context;
    }

    /** The name of a file that is about to be included. */
    public static function load($path)
    {
        if (is_string($path)) {
            if (Protector::$on && Protector::$on->request) {
                self::file($path);
            }
            $full = $path !== '' && ($path[0] === '/' || PHP_OS_FAMILY === 'Windows' && preg_match('~\A(?:[a-zA-Z]:|[\\\\/])~', $path)) ? $path : (string) stream_resolve_include_path($path);
            Loader::prepare($full);
        }
        return $path;
    }

    public static function code($source)
    {
        self::check('template', ['text' => (string) $source]);
        try {
            return substr(Loader::safely('<?php ' . $source), 6);
        } catch (\Throwable $e) {
            return $source;
        }
    }

    // ----------------------------------------------------- data and templates

    public static function php($data)
    {
        self::check('deserialize', ['text' => (string) $data, 'format' => 'php']);
        return $data;
    }

    public static function yaml($data)
    {
        self::check('deserialize', ['text' => (string) $data, 'format' => 'yaml']);
        return $data;
    }

    public static function template($text)
    {
        if (is_string($text)) {
            self::check('template', ['text' => $text]);
        }
        return $text;
    }

    // -------------------------------------------------------------- databases

    public static function statement($sql, string $dialect)
    {
        if (is_string($sql)) {
            self::check('sql', ['text' => $sql, 'dialect' => $dialect]);
        }
        return $sql;
    }

    public static function sql($sql)
    {
        return self::statement($sql, '');
    }

    public static function mysql($sql)
    {
        return self::statement($sql, 'mysql');
    }

    public static function postgres($sql)
    {
        return self::statement($sql, 'postgres');
    }

    public static function mssql($sql)
    {
        return self::statement($sql, 'mssql');
    }

    /** PDO::connect(), which gives an object of the class for the database. */
    public static function pdo_connect(...$args)
    {
        $dsn = (string) ($args[0] ?? $args['dsn'] ?? '');
        if (!str_contains($dsn, ':')) {
            $dsn = (string) ini_get('pdo.dsn.' . $dsn);
        }
        $class = __NAMESPACE__ . '\Pdo' . ucfirst(strtolower((string) strstr($dsn, ':', true)));
        return class_exists($class, false) ? $class::connect(...$args) : new PDO(...$args);
    }

    public static function mysqli_connect(...$args)
    {
        // The function gives false where the class would raise an error.
        $m = new Mysqli();
        return $m->real_connect(...$args) ? $m : false;
    }

    public static function mysqli_init()
    {
        return new Mysqli();
    }

    // ----------------------------------------------------------- outgoing web

    public static function host($address)
    {
        self::web(str_contains((string) $address, '://') ? (string) $address : 'tcp://' . $address);
        return $address;
    }

    private static function web(string $url): void
    {
        $p = Protector::$on;
        if (!$p || !$p->request || $url === '') {
            return;
        }
        // Only a host that the request chose is looked up here.
        $host = Rules::hostOf($url);
        $ips = $host !== '' && !filter_var($host, FILTER_VALIDATE_IP) && $p->chosen($host) ? (@gethostbynamel($host) ?: []) : [];
        self::check('web', ['text' => $url, 'resolved' => $ips]);
    }

    private static function map(): \WeakMap
    {
        return self::$curl = self::$curl ?? new \WeakMap();
    }

    private static function note($ch, int $option, $value): void
    {
        $o = self::map()[$ch] ?? [false, false, false];
        if ($option === CURLOPT_FOLLOWLOCATION) {
            $o[0] = (bool) $value;
        } elseif ($option === CURLOPT_RETURNTRANSFER) {
            $o[1] = (bool) $value;
        } elseif ($option === CURLOPT_FILE || $option === CURLOPT_WRITEFUNCTION) {
            $o[2] = $value !== null;
        } else {
            return;
        }
        self::map()[$ch] = $o;
    }

    public static function curl_setopt($ch, int $option, $value): bool
    {
        self::note($ch, $option, $value);
        return \curl_setopt($ch, $option, $value);
    }

    public static function curl_setopt_array($ch, array $options): bool
    {
        foreach ($options as $k => $v) {
            self::note($ch, $k, $v);
        }
        return \curl_setopt_array($ch, $options);
    }

    /** The address a curl handle is about to open. */
    public static function curl($ch)
    {
        $url = (string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
        self::web($url === '' || preg_match('~\A[a-z][a-z0-9+.\-]*://~i', $url) ? $url : 'http://' . $url);
        return $ch;
    }

    /** Remembers where the server sent a handle that is finished. */
    public static function curlDone($ch)
    {
        $to = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
        if ($to !== '' && Protector::$on && Protector::$on->chosen(Rules::hostOf((string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL)))) {
            Protector::$on->redirected($to);
        }
        return $ch;
    }

    public static function curl_exec($ch)
    {
        self::curl($ch);
        $p = Protector::$on;
        [$follow, $return, $other] = self::map()[$ch] ?? [false, false, false];
        if (!$p || !$p->request || !$p->chosen(Rules::hostOf((string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL)))) {
            return \curl_exec($ch);
        }
        if (!$follow || $other) {
            $out = \curl_exec($ch);
            self::curlDone($ch);
            if ($follow) {
                self::curl($ch); // where it ended: the app does not get the answer
            }
            return $out;
        }
        // The request chose this server, so each step it sends us to is
        // checked before we go there.
        \curl_setopt_array($ch, [CURLOPT_FOLLOWLOCATION => false, CURLOPT_RETURNTRANSFER => true]);
        try {
            for ($i = 0; $i <= 20; $i++) {
                $out = \curl_exec($ch);
                $to = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
                if ($out === false || $to === '') {
                    break;
                }
                $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
                $p->redirected($to);
                \curl_setopt($ch, CURLOPT_URL, $to);
                if ($code < 304) {
                    \curl_setopt($ch, CURLOPT_HTTPGET, true);
                }
                self::curl($ch);
            }
        } finally {
            \curl_setopt_array($ch, [CURLOPT_FOLLOWLOCATION => true, CURLOPT_RETURNTRANSFER => $return]);
        }
        if ($return || $out === false) {
            return $out;
        }
        echo $out;
        return true;
    }
}
