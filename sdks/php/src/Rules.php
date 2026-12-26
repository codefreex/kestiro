<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

/** One value of a request: where it came from, its name and the value. */
final class Input
{
    public string $where;
    public string $name;
    public string $value;

    public function __construct(string $where, string $name, string $value)
    {
        $this->where = $where;
        $this->name = $name;
        $this->value = $value;
    }
}

final class Hit
{
    public string $rule;
    public string $category;
    public string $severity;
    public string $title;
    public string $where;
    public string $name;
    public string $sample;
    public string $call;
    public bool $monitorOnly;
    public string $tempRule;

    public function __construct(array $rule, string $where = '', string $name = '', string $sample = '', string $call = '', bool $monitorOnly = false, string $tempRule = '')
    {
        [$this->rule, $this->category, $this->severity, $this->title] = [$rule['id'], $rule['category'], $rule['severity'], $rule['title']];
        [$this->where, $this->name, $this->sample] = [$where, $name, substr($sample, 0, 200)];
        [$this->call, $this->monitorOnly, $this->tempRule] = [$call, $monitorOnly, $tempRule];
    }
}

/** One value in the forms the rules read. */
final class Norm
{
    public string $decoded = '';
    public string $lower = '';
    public string $sql = '';
    public string $compact = '';
    public string $path = '';
    public bool $hadNul = false;
    public ?array $address = null;
}

/**
 * The checks every Kestiro library shares. The rules come from
 * sdks/spec/rules.json, and the shared cases in sdks/spec prove that every
 * language gives the same answers.
 */
final class Rules
{
    public const FORMAT = 'kestiro-app-rules/1';

    private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    private const LOWER = 'abcdefghijklmnopqrstuvwxyz';
    private const WIDE = ["\u{ff0e}" => '.', "\u{ff0f}" => '/', "\u{ff3c}" => '\\', "\u{2215}" => '/', "\u{2216}" => '\\'];
    // Old path decoders accepted these long forms of . / and \.
    private const LONG = ["\xc0\xae" => '.', "\xe0\x80\xae" => '.', "\xc0\xaf" => '/', "\xe0\x80\xaf" => '/', "\xc1\x9c" => '\\'];
    private const METADATA_HOSTS = ['metadata' => 1, 'metadata.google.internal' => 1, 'metadata.goog' => 1, 'instance-data' => 1, 'instance-data.ec2.internal' => 1];
    private const METADATA = ['169.254.169.254', '169.254.170.2', '169.254.170.23', '100.100.100.200', 'fd00:ec2::254', 'fd00:ec2::23'];
    private const INTERNAL = [
        ['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['198.18.0.0', 15], ['127.0.0.0', 8], ['169.254.0.0', 16],
        ['0.0.0.0', 8], ['192.0.0.0', 24], ['224.0.0.0', 3], ['::1', 128], ['::', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
    ];
    private const STATEMENT = [
        'union' => 1, 'select' => 1, 'insert' => 1, 'update' => 1, 'delete' => 1, 'drop' => 1, 'alter' => 1, 'create' => 1, 'truncate' => 1,
        'exec' => 1, 'execute' => 1, 'or' => 1, 'and' => 1, 'xor' => 1, 'into' => 1,
    ];
    private const NUMBER = '/\A[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:e[+-]?[0-9]+)?\z/';
    private const PLAIN = '/\A[A-Za-z0-9_-]*\z/';
    private const BASE64 = '~\A[A-Za-z0-9+/_-]{8,}={0,2}\z~';

    public int $version;
    /** @var array<string, array> */
    public array $strict;
    private array $request;
    private array $calls = [];
    private array $lists;
    private array $sets = [];
    private array $patterns;
    private array $entities;
    private array $limits;
    private ?string $sensitive = null;

    public function __construct(array $doc)
    {
        if (($doc['format'] ?? '') !== self::FORMAT) {
            throw new \RuntimeException('read rules: unknown format');
        }
        $this->limits = $doc['limits'] ?? [];
        if (empty($doc['request']) || empty($doc['calls']) || empty($this->limits['value']) || empty($this->limits['total'])) {
            throw new \RuntimeException('read rules: the file is not complete');
        }
        $this->version = (int) $doc['version'];
        [$this->request, $this->lists, $this->patterns, $this->strict, $this->entities] = [$doc['request'], $doc['lists'], $doc['patterns'], $doc['strict'], $doc['entities']];
        foreach ($doc['calls'] as $c) {
            $this->calls[$c['id']] = $c;
        }
        foreach ($doc['lists'] as $k => $v) {
            $this->sets[$k] = array_fill_keys($v, true);
        }
        foreach ($this->request as &$q) {
            $q['in'] = array_fill_keys($q['in'] ?? [], true);
            $q['headers'] = array_fill_keys($q['headers'] ?? [], true);
            if ($q['id'] === 'traversal.sensitive_file') {
                $this->sensitive = $q['re'][0];
            }
        }
    }

    /** Lower case for A to Z only, so every language agrees. */
    public static function lower(string $s): string
    {
        return strtr($s, self::UPPER, self::LOWER);
    }

    public static function re(string $p): string
    {
        return "\x01" . $p . "\x01";
    }

    private static function utf8(int $v): string
    {
        if ($v < 0x80) {
            return chr($v);
        }
        if ($v < 0x800) {
            return chr(0xc0 | $v >> 6) . chr(0x80 | $v & 63);
        }
        if ($v < 0x10000) {
            return chr(0xe0 | $v >> 12) . chr(0x80 | $v >> 6 & 63) . chr(0x80 | $v & 63);
        }
        return chr(0xf0 | $v >> 18) . chr(0x80 | $v >> 12 & 63) . chr(0x80 | $v >> 6 & 63) . chr(0x80 | $v & 63);
    }

    public static function percentDecode(string $s): string
    {
        if (!str_contains($s, '%')) {
            return $s;
        }
        $s = preg_replace_callback('/%(?:[uU]([0-9a-fA-F]{4})|([0-9a-fA-F]{2}))/', static function ($m) {
            return isset($m[2]) ? chr((int) hexdec($m[2])) : self::utf8((int) hexdec($m[1]));
        }, $s);
        return strtr($s, self::LONG);
    }

    private static function collapse(string $s): string
    {
        $s = preg_replace('/(?:[ \t-\r]|\xc2\xa0)+/', ' ', $s);
        $s = $s !== '' && $s[0] === ' ' ? substr($s, 1) : $s;
        return $s !== '' && $s[-1] === ' ' ? substr($s, 0, -1) : $s;
    }

    private static function stripSqlComments(string $s): string
    {
        $out = '';
        while (true) {
            $a = strpos($s, '/*');
            if ($a === false) {
                return $out . $s;
            }
            $out .= substr($s, 0, $a) . ' ';
            $b = strpos($s, '*/', $a + 2);
            $body = $b === false ? substr($s, $a + 2) : substr($s, $a + 2, $b - $a - 2);
            $s = $b === false ? '' : substr($s, $b + 2);
            if ($body !== '' && $body[0] === '!') {
                $out .= ltrim(substr($body, 1), '0123456789') . ' '; // MySQL runs /*!50000 select */.
            }
        }
    }

    public function normalize(string $s): Norm
    {
        $s = substr($s, 0, $this->limits['value']);
        $d = $s;
        for ($i = 0; $i < 3; $i++) {
            $after = strtr(self::percentDecode($d), self::WIDE);
            if (str_contains($after, '&')) {
                $after = preg_replace_callback('/&(?:#([0-9]{1,7});?|#[xX]([0-9a-fA-F]{1,6});?|([A-Za-z]{2,8});)/', function ($m) {
                    if (isset($m[3])) {
                        return $this->entities[self::lower($m[3])] ?? $m[0];
                    }
                    $v = isset($m[2]) ? (int) hexdec($m[2]) : (int) $m[1];
                    return $v > 0x10ffff || $v >= 0xd800 && $v <= 0xdfff ? $m[0] : self::utf8($v);
                }, $after);
            }
            if ($after === $d) {
                break;
            }
            $d = $after;
        }
        $n = new Norm();
        $n->hadNul = str_contains($d, "\0") || str_contains($s, '%00');
        if ($n->hadNul) {
            $d = str_replace("\0", '', $d);
        }
        $low = self::lower($d);
        $n->decoded = $d;
        $n->lower = self::collapse($low);
        $n->compact = preg_replace('/(?:[\0- \x7f]|\xc2\xa0)+/', '', $low);
        $n->path = str_replace('\\', '/', $low);
        $n->sql = str_contains($n->lower, '/*') ? self::collapse(self::stripSqlComments($n->lower)) : $n->lower;
        return $n;
    }

    // --------------------------------------------------------------- requests

    /**
     * @param Input[] $inputs
     * @return Hit[]
     */
    public function scanRequest(array $inputs): array
    {
        $hits = [];
        $total = 0;
        foreach (array_slice($inputs, 0, $this->limits['inputs']) as $x) {
            if ($total >= $this->limits['total']) {
                break;
            }
            if ($x->value === '' || preg_match(self::PLAIN, $x->value)) {
                continue;
            }
            $total += min(strlen($x->value), $this->limits['value']);
            $n = null;
            foreach ($this->request as $q) {
                if ($x->where === 'header' ? !isset($q['headers']['*']) && !isset($q['headers'][$x->name]) : !isset($q['in'][$x->where])) {
                    continue;
                }
                $n = $n ?? $this->normalize($x->value);
                $m = $this->match($q, $x, $n);
                if ($m !== null) {
                    $hits[] = new Hit($q, $x->where, $x->name, $m, '', !empty($q['monitor_only']));
                }
            }
        }
        return $hits;
    }

    private function match(array $q, Input $x, Norm $n): ?string
    {
        $text = $n->{$q['form'] ?? 'lower'};
        if (!empty($q['needs'])) {
            $found = false;
            foreach ($q['needs'] as $s) {
                if (str_contains($text, $s)) {
                    $found = true;
                    break;
                }
            }
            if (!$found) {
                return null;
            }
        }
        switch ($q['check'] ?? '') {
            case '':
                break;
            case 'sql_tautology':
                return $this->tautology($n->sql);
            case 'null_byte':
                return $n->hadNul ? '%00' : null;
            case 'command_chain':
                return $this->chain($n->decoded);
            case 'command_substitution':
                return $this->substitution($n->decoded);
            case 'scanner_agent':
                foreach ($this->lists['scanner_agents'] as $s) {
                    if (str_contains($n->lower, $s)) {
                        return $s;
                    }
                }
                return null;
            case 'address_metadata':
            case 'address_scheme':
            case 'address_internal':
                $n->address = $n->address ?? $this->addressIn($x->name, $n->decoded);
                return 'address_' . $n->address[0] === $q['check'] ? $n->address[1] : null;
            default:
                return null; // a check of a later version
        }
        foreach ($q['re'] ?? [] as $p) {
            if (preg_match(self::re($p), $text, $m) && $m[0] !== '') {
                return empty($q['also']) || preg_match(self::re($q['also']), $text) ? $m[0] : null;
            }
        }
        return null;
    }

    private function tautology(string $s): ?string
    {
        $quoted = static fn ($v) => $v[0] === "'" || $v[0] === '"';
        $at = 0;
        for ($i = 0; $i < 8 && preg_match(self::re($this->patterns['sql_comparison']), $s, $m, PREG_OFFSET_CAPTURE, $at); $i++) {
            $at = $m[0][1] + max(1, strlen($m[0][0]));
            [$all, $a, $op, $b] = [$m[0][0], $m[1][0], $m[2][0], $m[3][0]];
            $litA = $quoted($a) || preg_match(self::NUMBER, $a);
            $litB = $quoted($b) || preg_match(self::NUMBER, $b);
            $left = strlen($a) > 1 && $quoted($a) ? substr($a, 1, -1) : $a;
            $right = strlen($b) > 1 && $quoted($b) ? substr($b, 1, -1) : $b;
            if ($op === '=' || $op === 'like') {
                if ($left === $right && $litA == $litB) {
                    return $all;
                }
            } elseif ($op === '<>' || $op === '!=') {
                if ($litA && $litB && $left !== $right) {
                    return $all;
                }
            } elseif (preg_match(self::NUMBER, $left) && preg_match(self::NUMBER, $right)) {
                [$x, $y] = [(float) $left, (float) $right];
                if ($op === '>' && $x > $y || $op === '<' && $x < $y || $op === '>=' && $x >= $y || $op === '<=' && $x <= $y) {
                    return $all;
                }
            }
        }
        return null;
    }

    private static function commandWord(string $w): string
    {
        $w = trim($w, "\"'");
        $p = max(strrpos($w, '/') === false ? -1 : strrpos($w, '/'), strrpos($w, '\\') === false ? -1 : strrpos($w, '\\'));
        $w = substr($w, $p + 1);
        return str_ends_with($w, '.exe') ? substr($w, 0, -4) : $w;
    }

    private static function splitWord(string $s): array
    {
        $s = ltrim($s, " \t");
        $n = strcspn($s, " \t;|&`\n\r)$<>");
        return [substr($s, 0, $n), substr($s, $n)];
    }

    private function looksArgument(string $cmd, string $arg): bool
    {
        if ($arg === '') {
            return false;
        }
        if (strpbrk($arg[0], '-/~$\\%><`') !== false || str_contains($arg, '/') || preg_match('/\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?::[0-9]+)?\z/', $arg)) {
            return true;
        }
        return isset($this->sets['number_commands'][$cmd]) && preg_match('/\A[+-]?[0-9]+\z/', $arg)
            || isset($this->sets['file_commands'][$cmd]) && preg_match('/\.[a-z0-9]{1,5}\z/', $arg)
            || isset($this->sets['net_commands'][$cmd]) && preg_match('/\A[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::[0-9]+)?\z/', $arg);
    }

    private function chain(string $decoded): ?string
    {
        $s = str_replace(["\r", "\t"], ["\n", ' '], self::lower($decoded));
        $len = strlen($s);
        for ($i = strcspn($s, ";|&\n`"); $i < $len; $i += 1 + strcspn($s, ";|&\n`", $i + 1)) {
            $rest = ltrim(ltrim(substr($s, $i + 1), '|&;'), ' ');
            if (str_starts_with($rest, 'sudo ')) {
                $rest = ltrim(substr($rest, 5), ' ');
            }
            [$w, $after] = self::splitWord($rest);
            $tok = self::commandWord($w);
            if ($tok === '') {
                continue;
            }
            if (isset($this->sets['no_arg_commands'][$tok])) {
                $a = ltrim($after, ' ');
                if ($a === '' || strpbrk($a[0], ";|&#`\n)-") !== false) {
                    return substr($s, $i, 60);
                }
            }
            if (isset($this->sets['arg_commands'][$tok]) && $this->looksArgument($tok, self::splitWord($after)[0])) {
                return substr($s, $i, 60);
            }
        }
        return null;
    }

    private function substitution(string $decoded): ?string
    {
        preg_match_all(self::re($this->patterns['shell_substitution']), self::lower($decoded), $all, PREG_SET_ORDER);
        foreach (array_slice($all, 0, 4) as $m) {
            $tok = ($m[1] ?? '') !== '' ? $m[1] : ($m[2] ?? '');
            if ($tok === '') {
                return $m[0];
            }
            $t = self::commandWord($tok);
            if (isset($this->sets['no_arg_commands'][$t]) || isset($this->sets['arg_commands'][$t]) || $tok[0] === '/') {
                return $m[0];
            }
        }
        return null;
    }

    // -------------------------------------------------------------- addresses

    private static function strictIp(string $h): ?string
    {
        $h = explode('%', $h, 2)[0];
        if (!str_contains($h, ':')) {
            return filter_var($h, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && !preg_match('/(?:^|\.)0[0-9]/', $h) ? inet_pton($h) : null;
        }
        $b = filter_var($h, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? inet_pton($h) : null;
        return $b && str_starts_with($b, "\0\0\0\0\0\0\0\0\0\0\xff\xff") ? substr($b, 12) : ($b ?: null);
    }

    /** Reads the forms inet_aton accepts: 2130706433, 0x7f000001, 127.1. */
    private static function looseIpv4(string $h): ?string
    {
        $parts = explode('.', $h);
        $last = count($parts) - 1;
        if ($last > 3) {
            return null;
        }
        $out = 0;
        foreach ($parts as $i => $p) {
            if (!preg_match('/\A(?:0x[0-9a-f]+|0[0-7]+|0|[1-9][0-9]*)\z/', $p) || strlen($p) > 20) {
                return null;
            }
            $v = str_starts_with($p, '0x') ? hexdec($p) : ($p[0] === '0' ? octdec($p) : +$p);
            if ($v > ($i === $last ? (1 << (32 - 8 * $i)) - 1 : 255)) {
                return null;
            }
            $out |= $i === $last ? (int) $v : (int) $v << (24 - 8 * $i);
        }
        return pack('N', $out);
    }

    private static function parseIp(string $h): ?string
    {
        return self::strictIp($h) ?? self::looseIpv4($h);
    }

    private static function addressClass(string $b): string
    {
        foreach (self::METADATA as $a) {
            if (inet_pton($a) === $b) {
                return 'metadata';
            }
        }
        if (strlen($b) === 16) {
            $v4 = str_starts_with($b, "\x00\x64\xff\x9b") ? substr($b, 12, 4) : (str_starts_with($b, "\x20\x02") ? substr($b, 2, 4) : '');
            if ($v4 !== '' && ($c = self::addressClass($v4)) !== '') {
                return $c;
            }
        }
        foreach (self::INTERNAL as [$net, $bits]) {
            $n = inet_pton($net);
            if (strlen($n) !== strlen($b)) {
                continue;
            }
            $whole = $bits >> 3;
            $rest = $bits & 7;
            if (strncmp($n, $b, $whole) === 0 && ($rest === 0 || (ord($n[$whole]) ^ ord($b[$whole])) >> (8 - $rest) === 0)) {
                return 'internal';
            }
        }
        return '';
    }

    /** The host of an address that names its scheme. */
    public static function hostOf(string $address): string
    {
        $p = strpos($address, ':');
        $s = ltrim(str_replace('\\', '/', $p === false ? $address : substr($address, $p + 1)), '/');
        $s = substr($s, 0, strcspn($s, '/?#'));
        $at = strrpos($s, '@');
        $s = $at === false ? $s : substr($s, $at + 1);
        if ($s !== '' && $s[0] === '[' && ($e = strpos($s, ']')) > 0) {
            return self::lower(substr($s, 1, $e - 1));
        }
        $s = self::lower(rawurldecode(explode(':', $s, 2)[0]));
        return str_ends_with($s, '.') ? substr($s, 0, -1) : $s;
    }

    private static function hostPort(string $u): string
    {
        $p = strpos($u, '://');
        $u = $p === false ? $u : substr($u, $p + 3);
        $u = substr($u, 0, strcspn($u, '/?#\\'));
        $at = strrpos($u, '@');
        return $at === false ? $u : substr($u, $at + 1);
    }

    public function hostClass(string $host): string
    {
        $h = self::lower(trim($host));
        $h = str_ends_with($h, '.') ? substr($h, 0, -1) : $h;
        $h = str_starts_with($h, '[') ? substr($h, 1) : $h;
        $h = explode('%', str_ends_with($h, ']') ? substr($h, 0, -1) : $h, 2)[0];
        if ($h === '') {
            return '';
        }
        if (isset(self::METADATA_HOSTS[$h])) {
            return 'metadata';
        }
        foreach ($this->lists['loopback_names'] as $name) {
            if ($h === $name || str_ends_with($h, '.' . $name)) {
                return 'internal';
            }
        }
        foreach ($this->lists['wildcard_dns'] as $d) {
            if (str_ends_with($h, '.' . $d)) {
                $p = preg_split('/[.-]/', substr($h, 0, -strlen($d) - 1), -1, PREG_SPLIT_NO_EMPTY);
                if (count($p) >= 4) {
                    $h = implode('.', array_slice($p, -4));
                }
            }
        }
        $a = self::parseIp($h);
        if ($a !== null) {
            return self::addressClass($a);
        }
        foreach ($this->lists['internal_suffixes'] as $s) {
            if (str_ends_with($h, $s)) {
                return 'internal';
            }
        }
        return '';
    }

    private function fetchName(string $name): bool
    {
        $n = self::lower($name);
        if (str_ends_with($n, 'url') || str_ends_with($n, 'uri')) {
            return true;
        }
        foreach ($this->lists['fetch_names'] as $f) {
            if ($n === $f || str_ends_with($n, '_' . $f) || str_ends_with($n, '-' . $f) || str_ends_with($n, '.' . $f) || str_starts_with($n, $f . '_')) {
                return true;
            }
        }
        return false;
    }

    /** Looks for an internal address in a request value. */
    public function addressIn(string $name, string $decoded): array
    {
        $none = ['', ''];
        $v = trim($decoded);
        if ($v === '' || strlen($v) > 4096) {
            return $none;
        }
        $lv = self::lower(str_replace('\\', '/', $v));
        $scheme = preg_match('/\A([a-z][a-z0-9+.\-]{1,15}):/', $lv, $m) ? $m[1] : '';
        if ($scheme !== '' && !isset($this->sets['dangerous_schemes'][$scheme]) && !isset($this->sets['web_schemes'][$scheme])) {
            if (!preg_match('/\A[0-9]/', substr($lv, strlen($m[0])))) {
                return $none;
            }
            $scheme = ''; // host:port, not a scheme
        }
        if ($scheme !== '' && isset($this->sets['dangerous_schemes'][$scheme])) {
            return ['scheme', substr($v, 0, 80)];
        }
        if ($scheme !== '') {
            $host = self::hostOf($lv);
        } elseif (str_starts_with($lv, '//')) {
            $host = self::hostOf('http:' . $lv);
        } elseif ($this->fetchName($name) && preg_match('~\A(?:\[[0-9a-f:.]+\]|[a-z0-9.\-]+)(?::[0-9]{1,5})?(?:[/?#]|$)~', $lv) && strpbrk($lv, '.:[') !== false) {
            $host = self::hostOf('http://' . $lv);
        } else {
            return $none;
        }
        $c = $this->hostClass($host);
        return $c === 'metadata' || $c === 'internal' && !isset($this->sets['redirect_names'][self::lower($name)]) ? [$c, substr($v, 0, 80)] : $none;
    }

    // --------------------------------------------------------- dangerous calls

    private function hit(string $rule, string $call, ?Input $x, string $sample, bool $monitor = false): ?Hit
    {
        $c = $this->calls[$rule] ?? null;
        return $c === null ? null : new Hit($c, $x->where ?? '', $x->name ?? '', $sample, $call, $monitor || !empty($c['monitor_only']));
    }

    /** The forms in which an app may use a request value. */
    public static function variants(string $v): array
    {
        $out = [$v => true];
        $add = static function (string $s) use (&$out) {
            if (strlen($s) >= 2) {
                $out[$s] = true;
            }
        };
        $add(trim($v));
        if (str_contains($v, '%')) {
            $add(self::percentDecode($v));
        }
        if (str_contains($v, '+')) {
            $add(self::percentDecode(str_replace('+', ' ', $v)));
        }
        if (preg_match(self::BASE64, $v)) {
            $s = base64_decode(strtr(rtrim($v, '='), '-_', '+/'), true);
            if ($s !== false && preg_match('//u', $s) && !preg_match('/[\0-\x08\x0b\x0c\x0e-\x1f\x7f]/', $s)) {
                $add($s);
            }
        }
        return array_map('strval', array_keys($out));
    }

    /**
     * Reports whether a request value changed the meaning of a dangerous call.
     * $call holds text, and by kind: args, dialect, platform, format, resolved
     * and allow_hosts.
     *
     * @param Input[] $inputs
     */
    public function checkCall(array $inputs, string $kind, array $call): ?Hit
    {
        $text = $call['text'] ?? '';
        $format = $call['format'] ?? '';
        if ($kind === 'deserialize' && $this->badClass($format, $text)) {
            return $this->hit('app.deserialize', $kind, null, $text);
        }
        $low = $kind === 'sql' ? self::lower($text) : '';
        $tokens = null;
        $path = null;
        $weak = null;
        foreach (array_slice($inputs, 0, $this->limits['inputs']) as $x) {
            $s = $x->value;
            if (strlen($s) < 2 || strlen($s) > 1 << 20) {
                continue;
            }
            // A framework opens hundreds of files for one request, so what a
            // value may mean is worked out once.
            [$simple, $all] = $this->known[$s] ?? $this->learn($s);
            if ($simple && $kind !== 'shell' && $kind !== 'web') {
                continue;
            }
            foreach ($all as $v) {
                switch ($kind) {
                    case 'sql':
                        $f = $this->sql($v, $text, $low, $call['dialect'] ?? '', $tokens);
                        break;
                    case 'shell':
                        $f = !empty($call['args']) ? $this->program($v, $call['args']) : $this->shell($v, $text, $call['platform'] ?? '');
                        break;
                    case 'file':
                        $path ??= self::plainPath($text);
                        $f = $path === '' ? null : $this->file($v, $path);
                        break;
                    case 'web':
                        $f = $this->web($v, $text, $call['resolved'] ?? [], $call['allow_hosts'] ?? []);
                        break;
                    case 'deserialize':
                        $f = $this->data($v, $text, $format);
                        break;
                    case 'template':
                        $f = str_contains($text, $v) && preg_match(self::re($this->patterns['template_code']), $v) ? ['app.template', false] : null;
                        break;
                    default:
                        return null;
                }
                $h = $f === null ? null : $this->hit($f[0], $kind, $x, $v, $f[1]);
                if ($h === null) {
                    continue;
                }
                if (!$h->monitorOnly) {
                    return $h;
                }
                $weak = $weak ?? $h;
            }
        }
        return $weak;
    }

    /** Returns [start, end, kind] of each token. An end past the text: not closed. */
    private static function sqlTokens(string $s, string $dialect): array
    {
        $out = [];
        $mysql = $dialect === 'mysql';
        $n = strlen($s);
        $quoted = static function (int $i, string $q, bool $escape) use ($s, $n): int {
            for ($j = $i + 1; $j < $n;) {
                $c = $s[$j];
                if ($escape && $c === '\\') {
                    $j += 2;
                } elseif ($c === $q) {
                    if (($s[$j + 1] ?? '') !== $q) {
                        return $j + 1;
                    }
                    $j += 2;
                } else {
                    $j++;
                }
            }
            return $n + 1;
        };
        $until = static function (string $mark, int $start, int $extra, int $missing) use ($s, $n): int {
            $j = $start <= $n ? strpos($s, $mark, $start) : false;
            return $j === false ? $missing : $j + $extra;
        };
        for ($i = 0; $i < $n;) {
            $c = $s[$i];
            if ($c === ' ' || $c >= "\t" && $c <= "\r") {
                $i++;
                continue;
            }
            $start = $i;
            $kind = 'p';
            $two = substr($s, $i, 2);
            $last = end($out);
            if ($c === "'") {
                $escape = $mysql || $last && $last[2] === 'w' && $last[1] === $i && $last[1] - $last[0] === 1 && ($s[$i - 1] === 'e' || $s[$i - 1] === 'E');
                [$kind, $i] = ['s', $quoted($i, "'", $escape)];
            } elseif ($c === '"') {
                [$kind, $i] = [$mysql ? 's' : 'q', $quoted($i, '"', $mysql)];
            } elseif ($c === '`') {
                [$kind, $i] = ['q', $quoted($i, '`', false)];
            } elseif ($c === '[' && $dialect === 'mssql') {
                [$kind, $i] = ['q', $until(']', $i, 1, $n + 1)];
            } elseif ($two === '--' || $c === '#' && $mysql) {
                [$kind, $i] = ['c', $until("\n", $i, 0, $n)];
            } elseif ($two === '/*') {
                [$kind, $i] = ['c', $until('*/', $i + 2, 2, $n)];
            } elseif ($c === '$' && $dialect === 'postgres' && preg_match('/\G\$[A-Za-z_]{0,30}\$/', $s, $m, 0, $i)) {
                [$kind, $i] = ['s', $until($m[0], $i + strlen($m[0]), strlen($m[0]), $n + 1)];
            } elseif ($c >= '0' && $c <= '9') {
                preg_match('/\G[a-zA-Z0-9_$@.\x80-\xff]+/', $s, $m, 0, $i);
                [$kind, $i] = ['n', $i + strlen($m[0])];
            } elseif (preg_match('/\G[a-zA-Z0-9_$@\x80-\xff]+/', $s, $m, 0, $i)) {
                [$kind, $i] = ['w', $i + strlen($m[0])];
            } else {
                $i++;
            }
            $out[] = [$start, $i, $kind];
        }
        return $out;
    }

    /**
     * A value inside one string, name or number is data. A value that spans
     * several tokens became part of the statement.
     */
    private function sql(string $v, string $sql, string $ls, string $dialect, ?array &$tokens): ?array
    {
        $lv = self::lower($v);
        $a = strpos($ls, $lv);
        if ($a === false) {
            return null;
        }
        $tokens = $tokens ?? self::sqlTokens($sql, $dialect);
        $weak = null;
        for ($i = 0; $i < 16 && $a !== false; $i++) {
            $r = $this->span($ls, $tokens, $a, $a + strlen($lv));
            if ($r === 2) {
                return ['app.sql', trim($lv) === trim($ls)];
            }
            if ($r === 1) {
                $weak = ['app.sql', true];
            }
            $a = strpos($ls, $lv, $a + 1);
        }
        return $weak;
    }

    /** Rates a part of a statement: 0 data, 1 unusual, 2 attack. */
    private function span(string $s, array $tokens, int $a, int $b): int
    {
        $t = [];
        foreach ($tokens as $x) {
            if ($x[0] >= $b) {
                break;
            }
            if ($x[1] > $a) {
                $t[] = $x;
            }
        }
        if (!$t) {
            return 0;
        }
        $n = count($t);
        if ($n === 1) {
            return $t[0][2] === 'c' && $a <= $t[0][0] ? 2 : 0;
        }
        $crossing = $comment = $semi = $word = $statement = $call = $compare = $logic = $value = false;
        $words = 0;
        $left = $right = null;
        foreach ($t as $i => [$start, $end, $kind]) {
            $after = $t[$i + 1] ?? null;
            if ($kind === 's' || $kind === 'q') {
                if ($start < $a || $end > $b) {
                    $crossing = true;
                } elseif ($kind === 's') {
                    $value = true;
                }
            } elseif ($kind === 'c') {
                if ($start >= $a) {
                    $comment = true;
                } else {
                    $crossing = true;
                }
            } elseif ($kind === 'n') {
                $value = true;
            } elseif ($kind === 'w') {
                $words++;
                $w = substr($s, $start, $end - $start);
                if (isset($this->sets['sql_words'][$w])) {
                    $word = true;
                    $statement = $statement || isset(self::STATEMENT[$w]);
                }
                if ($after && $s[$after[0]] === '(' && $after[0] < $b) {
                    $call = true;
                }
            } else {
                $c = $s[$start];
                if ($c === ';') {
                    $semi = $semi || $after !== null;
                } elseif ($c === '=' || $c === '<' || $c === '>') {
                    $compare = true;
                    if ($i > 0 && $after) {
                        $left = substr($s, $t[$i - 1][0], $t[$i - 1][1] - $t[$i - 1][0]);
                        $right = substr($s, $after[0], $after[1] - $after[0]);
                    }
                } elseif ($c === '|' || $c === '&') {
                    if ($after && $after[0] === $start + 1 && $s[$after[0]] === $c) {
                        $logic = true;
                    }
                } elseif ($crossing && strpbrk($c, '+*/%-^!~') !== false) {
                    $compare = true;
                }
            }
        }
        if ($crossing) {
            return $comment || $semi || $word || $call || $compare || $logic ? 2 : 1;
        }
        if ($comment || $semi || $logic) {
            return 2;
        }
        if ($word && $words === $n) {
            return $n <= 2 ? 0 : ($statement ? 2 : 1);
        }
        if ($word || $compare && ($value || $left !== null && $left !== '' && $left === $right)) {
            return 2;
        }
        return $compare || $call ? 1 : 0;
    }

    private function dangerousOption(string $v): bool
    {
        foreach (preg_split('/\s+/', self::lower($v), -1, PREG_SPLIT_NO_EMPTY) as $w) {
            if ($w[0] !== '-') {
                continue;
            }
            foreach ($this->lists['dangerous_options'] as $o) {
                if ($w === $o || str_starts_with($w, $o . '=') || (str_ends_with($o, '.') || str_starts_with($o, '-o')) && str_starts_with($w, $o)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** "a=1&b=2" ends in an assignment, which runs nothing. */
    private static function startsCommand(string $s): bool
    {
        $s = ltrim($s, " \t\r\n;|&");
        if ($s === '') {
            return false;
        }
        $n = strcspn($s, " \t\r\n;|&");
        $w = substr($s, 0, $n);
        $rest = ltrim(substr($s, $n), " \t");
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*=/', $w)) {
            return $rest !== '' && strpbrk($rest[0], "\r\n;|&") === false || strpbrk($w, '`(') !== false;
        }
        return true;
    }

    /**
     * Finds where the value sits in a shell command and whether it could start
     * another command there.
     */
    private function shell(string $v, string $cmd, string $platform): ?array
    {
        if ($v === '' || !str_contains($cmd, $v)) {
            return null;
        }
        $n = strlen($cmd);
        $lead = $n - strlen(ltrim($cmd, " \t\r\n"));
        $first = substr($cmd, $lead, strlen($v)) === $v;
        if (preg_match('~\A[A-Za-z0-9_@%+=:,./]+\z~', $v)) {
            $after = $cmd[$lead + strlen($v)] ?? '';
            return $first && ($after === '' || strpbrk($after, " \t\r\n") !== false) ? ['app.shell_whole', false] : null;
        }
        $windows = $platform === 'windows' || $platform === 'win32';
        if ($windows && preg_match('~(?:^|[\s"\\\\/])cmd(?:\.exe)?"?\s+(?:/[a-z:]+\s+)*/[ck]\s+"~i', $cmd, $m, PREG_OFFSET_CAPTURE)) {
            // cmd /c "...": the outer quotes only hold the command together.
            $inner = substr($cmd, $m[0][1] + strlen($m[0][0]));
            $end = strrpos($inner, '"');
            return $this->shell($v, $end === false ? $inner : substr($inner, 0, $end), $platform);
        }
        if (!$windows && preg_match('~(?:^|[\s;|&/])(?:ba|da|z|k|a)?sh\s+-[a-z]*c\s+([\'"])~', $cmd, $m, PREG_OFFSET_CAPTURE)) {
            // sh -c '...': the quoted part is a command of its own.
            $inner = substr($cmd, $m[0][1] + strlen($m[0][0]));
            $end = strrpos($inner, $m[1][0]);
            $f = $this->shell($v, $end === false ? $inner : substr($inner, 0, $end), $platform);
            if ($f && $f[0] === 'app.shell') {
                return $f;
            }
        }
        // $state[$i] is the quoting before character $i: 0 none, 1 in '',
        // 2 in "", 3 behind a backslash.
        $state = [];
        $q = 0;
        for ($i = 0; $i < $n; $i++) {
            $state[$i] = $q;
            $c = $cmd[$i];
            if ($windows) {
                $q = $c === '"' ? 2 - $q : $q;
            } elseif ($q === 1) {
                $q = $c === "'" ? 0 : 1;
            } elseif ($c === '\\') {
                if ($i + 1 < $n) {
                    $state[++$i] = 3;
                }
            } elseif ($q === 2) {
                $q = $c === '"' ? 0 : 2;
            } elseif ($c === "'") {
                $q = 1;
            } elseif ($c === '"') {
                $q = 2;
            }
        }
        $weak = null;
        $a = strpos($cmd, $v);
        for ($k = 0; $k < 16 && $a !== false; $k++) {
            $crossed = false;
            for ($j = $a, $to = $a + strlen($v); $j < $to; $j++) {
                [$c, $st] = [$cmd[$j], $state[$j]];
                if ($st === 3) {
                    continue;
                }
                $next = $cmd[$j + 1] ?? '';
                $sub = !$windows && ($c === '`' || $c === '$' && ($next === '(' || $next === '{'));
                $bad = false;
                if ($st === 1) {
                    $crossed = $crossed || $c === "'";
                } elseif ($st === 2) {
                    $crossed = $crossed || $c === '"';
                    $bad = $sub;
                } elseif ($c === ';' && !$windows || $c === '|' || $c === '&' || $c === "\n") {
                    $bad = self::startsCommand(substr($cmd, $j + 1));
                } else {
                    $bad = $c === '<' || $c === '>' || $sub;
                }
                if ($bad) {
                    return ['app.shell', false];
                }
            }
            if ($state[$a] === 0 && $this->dangerousOption($v)) {
                return ['app.program_option', false];
            }
            if ($crossed) {
                $weak = ['app.shell', true];
            }
            $a = strpos($cmd, $v, $a + 1);
        }
        return $weak ?? ($first ? ['app.shell_whole', false] : null);
    }

    /** Checks a program started with a list of arguments. */
    private function program(string $v, array $args): ?array
    {
        $prog = self::commandWord(self::lower($args[0]));
        if (isset($this->sets['shells'][$prog])) {
            for ($i = 1; $i < count($args) - 1; $i++) {
                $f = self::lower($args[$i]);
                if ($prog === 'cmd' ? $f === '/c' || $f === '/k' : strlen($f) > 1 && $f[0] === '-' && $f[1] !== '-' && str_contains($f, 'c')) {
                    return $this->shell($v, implode(' ', array_slice($args, $i + 1)), $prog === 'cmd' ? 'windows' : '');
                }
            }
        }
        if (strlen($v) > 1 && trim($args[0]) === $v) {
            return ['app.shell_whole', false];
        }
        foreach (array_slice($args, 1) as $a) {
            if (strlen($a) > 1 && $a[0] === '-' && str_starts_with($a, $v) && $this->dangerousOption($a)) {
                return ['app.program_option', false];
            }
        }
        return null;
    }

    /** What remains of a path, and whether .. left the starting folder. */
    private static function climb(string $p): array
    {
        $stack = [];
        $out = false;
        foreach (explode('/', $p) as $s) {
            if ($s === '..') {
                $out = !$stack || $out;
                array_pop($stack);
            } elseif ($s !== '' && $s !== '.') {
                $stack[] = $s;
            }
        }
        return [implode('/', $stack), $out];
    }

    private function file(string $v, string $pn): ?array
    {
        $x = $this->paths[$v] ?? null;
        if ($x === null) {
            $vn = self::plainPath($v);
            [$tail, $out] = str_contains($vn, '..') ? self::climb($vn) : ['', false];
            $rel = ltrim($vn, '/');
            $x = [$vn, strlen($vn) >= 2, str_contains($vn, "\0"), $out, $tail,
                $rel !== '' && $this->sensitive && preg_match(self::re($this->sensitive), self::lower('/' . $rel)) ? $rel : ''];
            if (strlen($v) < 8192) {
                $this->paths[$v] = $x;
            }
        }
        [$vn, $long, $nul, $out, $tail, $rel] = $x;
        if (!$long) {
            return null;
        }
        if ($nul && str_contains($pn, $vn)) {
            return ['app.file', false];
        }
        if ($out && (str_contains($pn, $vn) || $tail !== '' && ($pn === $tail || str_ends_with($pn, '/' . $tail)))) {
            return ['app.file', false];
        }
        return $rel !== '' && ($pn === $rel || str_ends_with($pn, '/' . $rel)) ? ['app.file_sensitive', false] : null;
    }

    private static function plainPath(string $s): string
    {
        $s = str_replace('\\', '/', $s);
        return strncasecmp($s, 'file://', 7) === 0 ? substr($s, 7) : $s;
    }

    /** @var array<string, array> what values may mean, and which paths they are */
    private array $known = [];
    private array $paths = [];

    private function learn(string $s): array
    {
        $x = [preg_match(self::PLAIN, $s) && !preg_match(self::BASE64, $s), self::variants($s)];
        if (strlen($s) < 8192) {
            if (count($this->known) > 500) {
                $this->known = $this->paths = [];
            }
            $this->known[$s] = $x;
        }
        return $x;
    }

    /**
     * Whether the value chose the host: as a whole name, or an address that
     * means the same one.
     */
    public static function hostFrom(string $v, string $host): bool
    {
        if ($host === '') {
            return false;
        }
        $part = static fn (string $c): bool => preg_match('/\A[a-z0-9._-]\z/', $c) === 1;
        for ($a = strpos($v, $host); $a !== false; $a = strpos($v, $host, $a + 1)) {
            $b = $a + strlen($host);
            if (($a === 0 || !$part($v[$a - 1])) && ($b === strlen($v) || !$part($v[$b]))) {
                return true;
            }
        }
        $want = self::parseIp(trim($host, '[]'));
        if ($want === null) {
            return false;
        }
        $i = strpos($v, '//');
        return self::parseIp(trim(self::hostOf($i === false ? 'http://' . $v : substr($v, $i)), '[]')) === $want;
    }

    private function web(string $v, string $url, array $resolved, array $allow): ?array
    {
        [$u, $lv] = [trim(self::lower($url)), trim(self::lower($v))];
        if (strlen($lv) < 2) {
            return null;
        }
        if (preg_match('/\A([a-z][a-z0-9+.\-]{1,15}):/', $u, $m) && isset($this->sets['dangerous_schemes'][$m[1]])) {
            return str_starts_with($lv, $m[0]) ? ['app.web_scheme', false] : null;
        }
        $host = self::hostOf($u);
        if ($host === '') {
            return null;
        }
        foreach ($allow as $a) {
            if (self::lower($a) === $host || self::lower($a) === self::hostPort($u)) {
                return null;
            }
        }
        $c = $this->hostClass($host);
        foreach ($resolved as $ip) {
            if ($c !== '') {
                break;
            }
            $a = self::strictIp($ip);
            $c = $a === null ? '' : self::addressClass($a);
        }
        return $c !== '' && self::hostFrom($lv, $host) ? ['app.web', false] : null;
    }

    /** Checks a class a deserialiser is about to create. */
    private function badClass(string $format, string $text): bool
    {
        if ($format === 'dotnet') {
            return $this->dotnet($text);
        }
        $end = ['pickle' => '.*', 'java' => '.', 'ruby' => '::'][$format] ?? null;
        $list = ['pickle' => 'pickle_globals', 'java' => 'java_classes', 'ruby' => 'ruby_classes'][$format] ?? '';
        foreach ($end === null ? [] : $this->lists[$list] ?? [] as $g) {
            if ($text === $g || str_ends_with($g, $end) && str_starts_with($text, $format === 'pickle' ? substr($g, 0, -1) : $g)) {
                return true;
            }
        }
        return false;
    }

    private function dotnet(string $name): bool
    {
        $n = trim(self::lower($name));
        foreach ($this->lists['dotnet_types'] as $t) {
            if (str_starts_with($n, $t)) {
                return true;
            }
        }
        return false;
    }

    private function data(string $v, string $text, string $format): ?array
    {
        if (strlen($v) < 4 || !str_contains($text, $v) && !str_contains($v, $text)) {
            return null;
        }
        $hit = false;
        if ($format === 'php') {
            $hit = preg_match(self::re($this->patterns['php_object']), $text);
        } elseif ($format === 'yaml') {
            $hit = preg_match(self::re($this->patterns['yaml_object']), self::lower($text));
        } elseif ($format === 'node') {
            $hit = preg_match(self::re($this->patterns['node_function']), $text);
        } elseif ($format === 'json') {
            preg_match_all(self::re($this->patterns['json_type']), $text, $m);
            foreach ($m[1] as $t) {
                $hit = $hit || $this->dotnet($t);
            }
        }
        return $hit ? ['app.deserialize', false] : null;
    }
}
