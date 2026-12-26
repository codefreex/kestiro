<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// Runs a PHP fuzz target with PHP alone. A target calls
// $config->setTarget(function (string $input) { ... }), as for PHP-Fuzzer.
// With phpdbg, the lines that run say which inputs reach new code.

final class KestiroFuzzConfig
{
    public ?Closure $target = null;
    /** @var string[] */
    public array $allowed = [];
    public int $maxLen = 4096;

    public function setTarget(callable $fn): void { $this->target = Closure::fromCallable($fn); }
    public function setAllowedExceptions(array $names): void { $this->allowed = $names; }
    public function setMaxLen(int $n): void { $this->maxLen = $n; }
    public function addDictionary(string $path): void {}
    public function addInstrumentedDir(string $path): void {}
}

final class KestiroFuzz
{
    private const BYTES = "\0\x01\x7f\x80\xff \n\"'\\[{(<-09,:=";
    private const NUMBERS = ['0', '-1', '255', '256', '65536', '2147483648', '4294967296', '18446744073709551616', '1e999'];

    public static string $root;
    public static KestiroFuzzConfig $config;
    public static string $current = '';
    public static ?string $keep = null;
    public static bool $done = false;

    public static function load(string $path): void
    {
        self::$root = getcwd();
        $map = is_file('composer.json') ? json_decode((string) file_get_contents('composer.json'), true) : [];
        if (is_file('vendor/autoload.php')) {
            require_once self::$root . '/vendor/autoload.php';
        }
        $psr4 = $map['autoload']['psr-4'] ?? [];
        spl_autoload_register(static function (string $class) use ($psr4): void {
            foreach ($psr4 as $prefix => $dirs) {
                if ($prefix === '' || str_starts_with($class, $prefix)) {
                    foreach ((array) $dirs as $dir) {
                        $f = self::$root . '/' . rtrim($dir, '/') . '/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
                        if (is_file($f)) {
                            require_once $f;
                            return;
                        }
                    }
                }
            }
        });
        self::$config = new KestiroFuzzConfig();
        (static function (KestiroFuzzConfig $config, string $path): void {
            require self::$root . '/' . $path;
        })(self::$config, $path);
        if (self::$config->target === null) {
            fwrite(STDERR, "the target never calls \$config->setTarget(...)\n");
            exit(2);
        }
        // A fatal error (memory, time, endless recursion) ends PHP: say where.
        register_shutdown_function(static function (): void {
            $e = error_get_last();
            if (!self::$done && $e !== null && in_array($e['type'], [E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR, E_RECOVERABLE_ERROR], true)) {
                self::keep();
                self::say('FatalError', $e['message'], [['function' => '', 'file' => $e['file'], 'line' => $e['line']]]);
            } elseif (!self::$done) {
                self::keep();
                self::say('UnexpectedExit', 'the code under test ended the program', []);
            }
        });
    }

    public static function keep(): void
    {
        if (self::$keep !== null) {
            file_put_contents(self::$keep, self::$current);
        }
    }

    /** @param array<int, array<string, mixed>> $frames */
    private static function say(string $type, string $message, array $frames): void
    {
        self::$done = true;
        echo 'KESTIRO-CRASH ', $type, ': ', substr(preg_replace('/\s+/', ' ', $message), 0, 300), "\n";
        foreach (array_slice($frames, 0, 30) as $f) {
            $file = str_starts_with($f['file'], self::$root . '/') ? substr($f['file'], strlen(self::$root) + 1) : $f['file'];
            echo '  at ', str_replace(' ', '', $f['function'] === '' ? basename($file) : $f['function']), ' ', $file, ':', $f['line'], "\n";
        }
        echo "KESTIRO-CRASH-END\n";
        flush();
    }

    /** Runs one input; false when it crashed. */
    public static function one(string $data): bool
    {
        self::$current = $data;
        @set_time_limit(15);
        ob_start();
        try {
            (self::$config->target)($data);
        } catch (Throwable $e) {
            foreach (self::$config->allowed as $name) {
                if ($e instanceof $name) {
                    return true;
                }
            }
            ob_end_clean();
            $frames = [];
            $at = ['file' => $e->getFile(), 'line' => $e->getLine()];
            foreach ([...$e->getTrace(), []] as $t) {
                $fn = ($t['class'] ?? '') . ($t['type'] ?? '') . ($t['function'] ?? '');
                $builtin = $fn !== '' && !isset($t['class']) && function_exists($fn) && (new ReflectionFunction($fn))->isInternal();
                if (!$builtin && $at['file'] !== __FILE__ && $at['file'] !== '') {
                    $frames[] = ['function' => str_contains($fn, '{closure') ? '{closure}' : $fn] + $at;
                }
                $at = ['file' => $t['file'] ?? '', 'line' => $t['line'] ?? 0];
            }
            self::keep();
            self::say($e::class, $e->getMessage(), $frames);
            return false;
        } finally {
            if (ob_get_level() > 0) {
                ob_end_clean();
            }
        }
        return true;
    }

    /** @param string[] $corpus @param string[] $words */
    public static function mutate(string $base, array $corpus, array $words): string
    {
        $d = $base;
        for ($k = 1 + mt_rand(0, 3); $k > 0; $k--) {
            $n = strlen($d);
            $at = mt_rand(0, $n);
            $op = mt_rand(0, 10);
            if ($op === 0 && $n) {
                $i = mt_rand(0, $n - 1);
                $d[$i] = chr(ord($d[$i]) ^ (1 << mt_rand(0, 7)));
            } elseif ($op === 1 && $n) {
                $d[mt_rand(0, $n - 1)] = self::BYTES[mt_rand(0, strlen(self::BYTES) - 1)];
            } elseif ($op === 2) {
                $d = substr($d, 0, $at) . random_bytes(1 + mt_rand(0, 7)) . substr($d, $at);
            } elseif ($op === 3 && $n) {
                $d = substr_replace($d, '', mt_rand(0, $n - 1), 1 + mt_rand(0, 15));
            } elseif ($op === 4 && $n) {
                $d = substr_replace($d, substr($d, mt_rand(0, $n - 1), 1 + mt_rand(0, 31)), $at, 0);
            } elseif (($op === 5 || $op === 6) && $words) {
                $d = substr_replace($d, $words[array_rand($words)], $at, 0);
            } elseif ($op === 7 && $words) {
                $w = $words[array_rand($words)];
                $d = substr_replace($d, $w, $at, strlen($w));
            } elseif ($op === 8 && $corpus) {
                $o = $corpus[array_rand($corpus)];
                $d = substr($d, 0, $at) . substr($o, mt_rand(0, strlen($o)));
            } elseif ($op === 9) {
                $d = substr_replace($d, self::NUMBERS[array_rand(self::NUMBERS)], $at, strspn($d, '0123456789', $at));
            } elseif ($op === 10 && mt_rand(0, 39) === 0) {
                $w = $words && mt_rand(0, 1) ? $words[array_rand($words)] : self::BYTES[mt_rand(0, strlen(self::BYTES) - 1)];
                return substr_replace($d, str_repeat($w, 1 + mt_rand(0, intdiv(60000, strlen($w)))), $at, 0);
            }
        }
        return substr($d, 0, max(self::$config->maxLen, strlen($base)));
    }

    public static function run(string $state, float $limit): void
    {
        $words = array_values(array_filter(array_map('hex2bin', file($state . '/dict', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES)), 'strlen'));
        $first = array_map('hex2bin', file($state . '/first', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
        $todo = array_merge(array_reverse($words), $first, ['']);
        foreach (array_reverse(array_values(array_diff(scandir($state . '/corpus'), ['.', '..']))) as $name) {
            if (is_file("$state/corpus/$name")) {
                $todo[] = (string) file_get_contents("$state/corpus/$name");
            }
        }
        $log = function_exists('phpdbg_start_oplog');
        $corpus = [];
        $seen = [];
        $n = 0;
        $start = $said = microtime(true);
        $last = fopen($state . '/last', 'wb');
        stream_set_write_buffer($last, 0);
        while (true) {
            $data = array_pop($todo);
            if ($data === null) {
                $from = mt_rand(0, 2) === 0 ? $corpus : array_slice($corpus, -8);
                $data = self::mutate($from[array_rand($from)], $corpus, $words);
            }
            rewind($last);
            fwrite($last, $data);
            ftruncate($last, strlen($data));
            $n++;
            self::$keep = "$state/art/crash-$n";
            if ($log) {
                phpdbg_start_oplog();
            }
            $ok = self::one($data);
            $lines = $log ? phpdbg_end_oplog() : [];
            if (!$ok) {
                echo "#$n cov: ", count($seen), "\nstat::number_of_executed_units: $n\n";
                exit(77);
            }
            $fresh = false;
            foreach ($lines as $file => $hits) {
                if ($file === __FILE__) {
                    continue;
                }
                foreach ($hits as $line => $count) {
                    $k = $file . ':' . $line . ($count > 1 ? '+' : '');
                    if (!isset($seen[$k])) {
                        $seen[$k] = $fresh = true;
                    }
                }
            }
            if ($fresh || !$corpus || (!$log && count($corpus) < 200 && mt_rand(0, 99) === 0)) {
                $corpus[] = $data;
                file_put_contents(sprintf('%s/corpus/in-%d-%d', $state, getmypid(), $n), $data);
            }
            $now = microtime(true);
            if ($now - $said > 2) {
                $said = $now;
                echo "#$n cov: ", count($seen), "\n";
                flush();
            }
            if ($now - $start > $limit) {
                break;
            }
        }
        self::$done = true;
        echo "#$n cov: ", count($seen), "\nstat::number_of_executed_units: $n\n";
    }
}

error_reporting(E_ALL & ~E_WARNING & ~E_NOTICE & ~E_DEPRECATED & ~E_USER_DEPRECATED & ~E_USER_NOTICE & ~E_USER_WARNING);
ini_set('display_errors', '0');
ini_set('memory_limit', '512M');
$kestiroArgs = array_slice($argv, -4);
if ($kestiroArgs[0] === 'replay') {
    KestiroFuzz::load($kestiroArgs[1]);
    $kestiroOk = KestiroFuzz::one((string) file_get_contents($kestiroArgs[2]));
    KestiroFuzz::$done = true;
    exit($kestiroOk ? 0 : 77);
}
KestiroFuzz::load($kestiroArgs[1]);
KestiroFuzz::run($kestiroArgs[2], (float) $kestiroArgs[3]);
