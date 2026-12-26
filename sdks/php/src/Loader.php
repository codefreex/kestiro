<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

/**
 * Puts the checks into the app's own calls while its files are loaded, so no
 * PHP extension is needed. exec($x) becomes exec(Calls::shell($x)). Files keep
 * their names and line numbers. The opcode cache keeps the result, so a file
 * is changed once and not on every request.
 *
 * It takes the place of PHP's file reader only for the moment in which an
 * include opens its file. All other file work of the app is untouched.
 */
final class Loader
{
    private const ME = '\Kestiro\Protect\Calls::';

    // For each function: which argument is checked, and by which check.
    private const FUNCTIONS = [
        'exec' => [0 => 'shell'], 'shell_exec' => [0 => 'shell'], 'system' => [0 => 'shell'], 'passthru' => [0 => 'shell'], 'popen' => [0 => 'shell'], 'proc_open' => [0 => 'shell'],
        'fopen' => [0 => 'file', 3 => 'context'], 'file_get_contents' => [0 => 'file', 2 => 'context'], 'file' => [0 => 'file', 2 => 'context'], 'readfile' => [0 => 'file', 2 => 'context'],
        'file_put_contents' => [0 => 'file'], 'unlink' => [0 => 'file'], 'copy' => [0 => 'file', 1 => 'file', 2 => 'context'], 'rename' => [0 => 'file', 1 => 'file'],
        'move_uploaded_file' => [1 => 'file'], 'opendir' => [0 => 'file'], 'scandir' => [0 => 'file'], 'dir' => [0 => 'file'], 'mkdir' => [0 => 'file'], 'rmdir' => [0 => 'file'],
        'symlink' => [0 => 'file', 1 => 'file'], 'link' => [0 => 'file', 1 => 'file'], 'touch' => [0 => 'file'], 'chmod' => [0 => 'file'], 'parse_ini_file' => [0 => 'file'],
        'highlight_file' => [0 => 'file'], 'show_source' => [0 => 'file'], 'php_strip_whitespace' => [0 => 'file'], 'gzopen' => [0 => 'file'], 'gzfile' => [0 => 'file'], 'readgzfile' => [0 => 'file'],
        'simplexml_load_file' => [0 => 'file'], 'getimagesize' => [0 => 'file'], 'exif_read_data' => [0 => 'file'], 'md5_file' => [0 => 'file'], 'hash_file' => [1 => 'file'],
        'imagecreatefromjpeg' => [0 => 'file'], 'imagecreatefrompng' => [0 => 'file'], 'imagecreatefromgif' => [0 => 'file'], 'imagecreatefromwebp' => [0 => 'file'],
        'get_headers' => [0 => 'file', 2 => 'context'], 'fsockopen' => [0 => 'host'], 'pfsockopen' => [0 => 'host'], 'stream_socket_client' => [0 => 'host'],
        'unserialize' => [0 => 'php'], 'yaml_parse' => [0 => 'yaml'],
        'mysqli_query' => [1 => 'mysql'], 'mysqli_real_query' => [1 => 'mysql'], 'mysqli_multi_query' => [1 => 'mysql'], 'mysqli_prepare' => [1 => 'mysql'], 'mysqli_execute_query' => [1 => 'mysql'],
        'mysqli_stmt_prepare' => [1 => 'mysql'],
        'pg_query' => [0 => 'postgres', 1 => 'postgres'], 'pg_query_params' => [0 => 'postgres', 1 => 'postgres'], 'pg_send_query' => [1 => 'postgres'],
        'pg_send_query_params' => [1 => 'postgres'], 'pg_prepare' => [2 => 'postgres'],
        'sqlsrv_query' => [1 => 'mssql'], 'sqlsrv_prepare' => [1 => 'mssql'], 'odbc_exec' => [1 => 'sql'], 'odbc_prepare' => [1 => 'sql'], 'oci_parse' => [1 => 'sql'],
        'curl_multi_add_handle' => [1 => 'curl'], 'curl_multi_remove_handle' => [1 => 'curlDone'],
    ];
    // These need more than a look at an argument.
    private const REPLACED = ['curl_exec' => 1, 'curl_setopt' => 1, 'curl_setopt_array' => 1, 'pcntl_exec' => 1, 'mysqli_connect' => 1, 'mysqli_init' => 1];
    // Methods of template engines that compile text.
    private const METHODS = ['createtemplate' => 'template', 'renderstring' => 'template', 'compilestring' => 'template'];
    private const CLASSES = ['pdo' => 'PDO', 'mysqli' => 'Mysqli', 'sqlite3' => 'SQLite3',
        'pdo\\mysql' => 'PdoMysql', 'pdo\\pgsql' => 'PdoPgsql', 'pdo\\sqlite' => 'PdoSqlite', 'pdo\\dblib' => 'PdoDblib', 'pdo\\odbc' => 'PdoOdbc', 'pdo\\firebird' => 'PdoFirebird'];
    private const FILE_CLASSES = ['splfileobject' => 'file', 'directoryiterator' => 'file', 'filesystemiterator' => 'file', 'recursivedirectoryiterator' => 'file', 'soapclient' => 'file'];

    /** @var resource|null set by PHP */
    public $context;
    private static bool $armed = false;
    private static ?string $quick = null;
    /** @var resource|null */
    private $handle = null;
    private string $source = '';
    private int $at = 0;
    private array $stat = [];

    // -------------------------------------------------------- loading a file

    /** Called with the name of each file right before it is included. */
    public static function prepare(string $path): void
    {
        if (!self::$armed && !(function_exists('opcache_is_script_cached') && @opcache_is_script_cached($path))) {
            self::$armed = true;
            stream_wrapper_unregister('file');
            stream_wrapper_register('file', self::class);
        }
    }

    private static function release(): void
    {
        if (self::$armed) {
            self::$armed = false;
            stream_wrapper_restore('file');
        }
    }

    public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
    {
        self::release();
        $quiet = !($options & STREAM_REPORT_ERRORS);
        if (!($options & 128)) { // not an include: PHP does it as always
            $args = [$path, $mode, (bool) ($options & STREAM_USE_PATH)];
            if ($this->context) {
                $args[] = $this->context;
            }
            $this->handle = ($quiet ? @fopen(...$args) : fopen(...$args)) ?: null;
            return $this->handle !== null;
        }
        $h = $quiet ? @fopen($path, 'rb') : fopen($path, 'rb');
        if (!$h) {
            return false;
        }
        $this->stat = fstat($h);
        $this->source = (string) stream_get_contents($h);
        fclose($h);
        $this->source = self::safely($this->source);
        $this->stat[7] = $this->stat['size'] = strlen($this->source);
        $opened = $path;
        return true;
    }

    public function stream_read(int $n)
    {
        if ($this->handle) {
            return fread($this->handle, $n);
        }
        $s = substr($this->source, $this->at, $n);
        $this->at += strlen($s);
        return $s;
    }

    public function stream_eof(): bool
    {
        return $this->handle ? feof($this->handle) : $this->at >= strlen($this->source);
    }

    public function stream_stat()
    {
        return $this->handle ? fstat($this->handle) : $this->stat;
    }

    public function stream_write(string $s)
    {
        return fwrite($this->handle, $s);
    }

    public function stream_seek(int $to, int $whence): bool
    {
        if ($this->handle) {
            return fseek($this->handle, $to, $whence) === 0;
        }
        $this->at = $to + ($whence === SEEK_CUR ? $this->at : ($whence === SEEK_END ? strlen($this->source) : 0));
        return true;
    }

    public function stream_tell(): int
    {
        return $this->handle ? (int) ftell($this->handle) : $this->at;
    }

    public function stream_flush(): bool
    {
        return !$this->handle || fflush($this->handle);
    }

    public function stream_lock(int $op): bool
    {
        return $this->handle && ($op === 0 || flock($this->handle, $op));
    }

    public function stream_truncate(int $size): bool
    {
        return $this->handle && ftruncate($this->handle, $size);
    }

    public function stream_cast(int $as)
    {
        return $this->handle ?? false;
    }

    public function stream_set_option(int $option, int $a, ?int $b): bool
    {
        return $this->handle && $option === STREAM_OPTION_BLOCKING && stream_set_blocking($this->handle, (bool) $a);
    }

    public function stream_metadata(string $path, int $option, $value): bool
    {
        self::release();
        switch ($option) {
            case STREAM_META_TOUCH:
                return touch($path, ...(array) $value);
            case STREAM_META_ACCESS:
                return chmod($path, $value);
            case STREAM_META_OWNER:
            case STREAM_META_OWNER_NAME:
                return chown($path, $value);
            default:
                return chgrp($path, $value);
        }
    }

    public function stream_close(): void
    {
        if ($this->handle) {
            fclose($this->handle);
        }
    }

    public function url_stat(string $path, int $flags)
    {
        self::release();
        $f = $flags & STREAM_URL_STAT_LINK ? 'lstat' : 'stat';
        return $flags & STREAM_URL_STAT_QUIET ? @$f($path) : $f($path);
    }

    public function unlink(string $path): bool
    {
        self::release();
        return unlink($path);
    }

    public function rename(string $from, string $to): bool
    {
        self::release();
        return rename($from, $to);
    }

    public function mkdir(string $path, int $mode, int $options): bool
    {
        self::release();
        return mkdir($path, $mode, (bool) ($options & STREAM_MKDIR_RECURSIVE));
    }

    public function rmdir(string $path, int $options): bool
    {
        self::release();
        return rmdir($path);
    }

    public function dir_opendir(string $path, int $options): bool
    {
        self::release();
        $this->handle = opendir($path) ?: null;
        return $this->handle !== null;
    }

    public function dir_readdir()
    {
        return readdir($this->handle);
    }

    public function dir_rewinddir(): bool
    {
        rewinddir($this->handle);
        return true;
    }

    public function dir_closedir(): bool
    {
        closedir($this->handle);
        $this->handle = null;
        return true;
    }

    // ----------------------------------------------------- changing its calls

    /** The changed file, or the file as it is when PHP would not accept the change. */
    public static function safely(string $source): string
    {
        try {
            $new = self::rewrite($source);
            if ($new !== $source) {
                \PhpToken::tokenize($new, TOKEN_PARSE);
            }
            return $new;
        } catch (\Throwable $e) {
            return $source;
        }
    }

    /** The sign that a token is, or nothing: a bracket inside a text is no bracket. */
    private static function sign(?\PhpToken $t): string
    {
        return $t !== null && $t->id < 256 ? $t->text : '';
    }

    public static function rewrite(string $source): string
    {
        if (self::$quick === null) {
            $names = array_merge(array_keys(self::FUNCTIONS), array_keys(self::REPLACED), array_keys(self::METHODS), array_keys(self::CLASSES), array_keys(self::FILE_CLASSES),
                ['include', 'include_once', 'require', 'require_once', 'eval']);
            self::$quick = '/\b(?:' . implode('|', array_map('preg_quote', $names)) . ')\b|`/i';
        }
        if (!preg_match(self::$quick, $source)) {
            return $source;
        }
        $all = \PhpToken::tokenize($source);
        $t = []; // without space and comments
        foreach ($all as $x) {
            if (!$x->isIgnorable()) {
                $t[] = $x;
            }
        }
        $edits = []; // place => [length to drop, text to put there]
        $wrap = static function (int $a, int $b, string $check) use (&$edits, $t): void {
            if (self::fixed($t, $a, $b)) {
                return;
            }
            $from = $t[$a]->pos;
            $to = $t[$b]->pos + strlen($t[$b]->text);
            $edits[$from] = [$edits[$from][0] ?? 0, self::ME . $check . '(' . ($edits[$from][1] ?? '')];
            // An inner call that ends at the same place closes first.
            $edits[$to] = [$edits[$to][0] ?? 0, ($edits[$to][1] ?? '') . ')'];
        };
        [$inSpace, $uses] = self::names($t);
        $global = static function (\PhpToken $x) use ($inSpace, $uses): string {
            $n = strtolower($x->text);
            if ($x->id === T_NAME_FULLY_QUALIFIED) {
                return substr($n, 1);
            }
            if ($x->id === T_NAME_QUALIFIED) {
                $first = substr($n, 0, strpos($n, '\\'));
                return isset($uses[$first]) ? $uses[$first] . substr($n, strlen($first)) : ($inSpace ? '' : $n);
            }
            return $x->id !== T_STRING ? '' : ($uses[$n] ?? ($inSpace ? '' : $n));
        };
        $n = count($t);
        // Backwards, so that inner calls are done before the calls around them.
        for ($i = $n - 1; $i >= 0; $i--) {
            $x = $t[$i];
            $before = $t[$i - 1] ?? null;
            if ($x->is([T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE, T_EVAL]) && self::isName($t, $i)) {
                continue;
            } elseif ($x->is([T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE])) {
                $end = self::endOf($t, $i + 1, true);
                $from = $t[$i + 1]->pos;
                $to = $t[$end]->pos + strlen($t[$end]->text);
                $edits[$from] = [$edits[$from][0] ?? 0, ' ' . self::ME . 'load(' . ($edits[$from][1] ?? '')];
                $edits[$to] = [$edits[$to][0] ?? 0, ($edits[$to][1] ?? '') . ')'];
            } elseif ($x->id === T_EVAL) {
                $wrap($i + 2, self::endOf($t, $i + 2), 'code');
            } elseif ($x->is([T_STRING, T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED]) && self::sign($t[$i + 1] ?? null) === '(') {
                $name = ltrim(strtolower($x->text), '\\');
                if ($name === 'connect' && $before && $before->is(T_DOUBLE_COLON) && isset($t[$i - 2]) && str_starts_with(self::CLASSES[$global($t[$i - 2])] ?? '', 'P')) {
                    // PDO::connect() makes an object of PHP's own class for the database.
                    $from = $t[$i - 2]->pos;
                    $edits[$from] = [$x->pos + strlen($x->text) - $from, self::ME . 'pdo_connect'];
                    continue;
                }
                if ($before && $before->is([T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON])) {
                    if (isset(self::METHODS[$name]) && self::sign($t[$i + 2]) !== ')') {
                        $wrap($i + 2, self::endOf($t, $i + 2), self::METHODS[$name]);
                    }
                    continue;
                }
                if ($before && ($before->is([T_FUNCTION, T_NEW]) || $before->text === '&' && ($t[$i - 2] ?? $before)->is(T_FUNCTION))) {
                    if ($before->is(T_NEW) && isset(self::FILE_CLASSES[$global($x)]) && self::sign($t[$i + 2]) !== ')') {
                        $wrap($i + 2, self::endOf($t, $i + 2), 'file');
                    } elseif ($before->is(T_NEW)) {
                        self::classAt($x, $global($x), $edits);
                    }
                    continue;
                }
                if (isset(self::REPLACED[$name])) {
                    $edits[$x->pos] = [strlen($x->text), self::ME . $name];
                } elseif (isset(self::FUNCTIONS[$name])) {
                    foreach (self::arguments($t, $i + 2) as $k => [$a, $b]) {
                        if (isset(self::FUNCTIONS[$name][$k])) {
                            $wrap($a, $b, self::FUNCTIONS[$name][$k]);
                        }
                    }
                }
            } elseif ($x->is([T_STRING, T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED]) && $before && $before->is([T_EXTENDS, T_NEW])) {
                self::classAt($x, $global($x), $edits);
            } elseif (self::sign($x) === '`') {
                $i = self::backticks($t, $i, $edits);
            }
        }
        if (!$edits) {
            return $source;
        }
        krsort($edits);
        foreach ($edits as $at => [$drop, $text]) {
            $source = substr_replace($source, $text, $at, $drop);
        }
        return $source;
    }

    /**
     * Whether a word such as "include" is the name of a method, a constant or
     * an argument here.
     *
     * @param \PhpToken[] $t
     */
    private static function isName(array $t, int $i): bool
    {
        $before = $t[$i - 1] ?? null;
        $after = $t[$i + 1] ?? null;
        return !$after || $after->is([T_AS, T_INSTEADOF, T_DOUBLE_COLON]) || in_array(self::sign($after), ['=', ';', ':', ',', ')', '}'], true)
            || $before && ($before->is([T_FUNCTION, T_CONST, T_DOUBLE_COLON, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_AS])
                || $before->text === '&' && ($t[$i - 2] ?? $before)->is(T_FUNCTION));
    }

    private static function classAt(\PhpToken $x, string $name, array &$edits): void
    {
        if (isset(self::CLASSES[$name]) && class_exists($name, false)) {
            $edits[$x->pos] = [strlen($x->text), '\Kestiro\Protect\\' . self::CLASSES[$name]];
        }
    }

    /**
     * Whether the file has a namespace, and what it calls classes of PHP.
     *
     * @param \PhpToken[] $t
     */
    private static function names(array $t): array
    {
        $space = false;
        $uses = [];
        foreach ($t as $i => $x) {
            if ($x->id === T_NAMESPACE && isset($t[$i + 1]) && $t[$i + 1]->is([T_STRING, T_NAME_QUALIFIED])) {
                $space = true;
            } elseif ($x->id === T_USE && self::sign($t[$i + 1] ?? null) !== '(') {
                for ($j = $i + 1; isset($t[$j]) && self::sign($t[$j]) !== ';' && self::sign($t[$j]) !== '{'; $j++) {
                    if ($t[$j]->is([T_STRING, T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED]) && !$t[$j - 1]->is(T_AS)) {
                        $full = ltrim(strtolower($t[$j]->text), '\\');
                        $alias = ($t[$j + 1]->id ?? 0) === T_AS ? $t[$j + 2]->text : (strrpos($full, '\\') === false ? $full : substr($full, strrpos($full, '\\') + 1));
                        $uses[strtolower($alias)] = $full;
                    }
                }
            } elseif ($x->is([T_CLASS, T_TRAIT, T_INTERFACE])) {
                break; // "use" from here on takes in traits
            }
        }
        return [$space, $uses];
    }

    /**
     * The last token of the expression that starts at $i.
     *
     * @param \PhpToken[] $t
     */
    private static function endOf(array $t, int $i, bool $statement = false): int
    {
        $depth = $choices = 0;
        for ($n = count($t); $i < $n; $i++) {
            $x = $t[$i];
            if (in_array(self::sign($x), ['(', '[', '{'], true) || $x->is([T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES, T_ATTRIBUTE])) {
                $depth++;
            } elseif (in_array(self::sign($x), [')', ']', '}'], true)) {
                if ($depth-- === 0) {
                    return $i - 1;
                }
            } elseif ($depth === 0) {
                if (self::sign($x) === ',' || self::sign($x) === ';' || $x->is(T_CLOSE_TAG) || $statement && $x->is([T_LOGICAL_AND, T_LOGICAL_OR, T_LOGICAL_XOR])) {
                    return $i - 1;
                }
                $choices += self::sign($x) === '?' ? 1 : 0;
                if (self::sign($x) === ':' && $choices-- === 0) {
                    return $i - 1;
                }
            }
        }
        return $n - 1;
    }

    /**
     * The first and last token of each argument. Empty for calls whose
     * arguments cannot be told apart here, such as f(...$all).
     *
     * @param \PhpToken[] $t
     */
    private static function arguments(array $t, int $i): array
    {
        $out = [];
        while (isset($t[$i]) && self::sign($t[$i]) !== ')') {
            if ($t[$i]->is(T_ELLIPSIS) || $t[$i]->is(T_STRING) && self::sign($t[$i + 1] ?? null) === ':') {
                return $out;
            }
            $end = self::endOf($t, $i);
            if ($end < $i) {
                return []; // the file has a syntax error, which PHP reports
            }
            $out[] = [$i, $end];
            $i = $end + (self::sign($t[$end + 1] ?? null) === ',' ? 2 : 1);
        }
        return $out;
    }

    /**
     * Whether the expression is made of fixed text alone.
     *
     * @param \PhpToken[] $t
     */
    private static function fixed(array $t, int $a, int $b): bool
    {
        for ($i = $a; $i <= $b; $i++) {
            if (!$t[$i]->is([T_CONSTANT_ENCAPSED_STRING, T_DIR, T_FILE, T_LNUMBER]) && $t[$i]->text !== '.') {
                return false;
            }
        }
        return true;
    }

    /**
     * `ls $x` becomes shell_exec(Calls::shell("ls $x")).
     *
     * @param \PhpToken[] $t
     */
    private static function backticks(array $t, int $end, array &$edits): int
    {
        $i = $end - 1;
        while ($i >= 0 && self::sign($t[$i]) !== '`') {
            $i--;
        }
        if ($i < 0) {
            return $end;
        }
        for ($j = $i + 1; $j < $end; $j++) {
            if ($t[$j]->is(T_ENCAPSED_AND_WHITESPACE)) {
                $edits[$t[$j]->pos] = [strlen($t[$j]->text), str_replace(['\`', '"'], ['`', '\"'], $t[$j]->text)];
            }
        }
        $edits[$t[$i]->pos] = [1, '\shell_exec(' . self::ME . 'shell("'];
        $edits[$t[$end]->pos] = [1, '"))'];
        return $i;
    }
}
