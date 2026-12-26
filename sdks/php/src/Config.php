<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

/** The signed set of choices a customer made in Kestiro. */
final class Config
{
    public const FORMAT = 'kestiro-app-config/1';

    public int $version;
    public string $app;
    public string $mode;
    public string $onLoss;
    public int $lossAfter;
    public int $maxBody;
    public bool $stopped;
    public bool $off;
    public array $stoppedAgents;
    public array $allowHosts;
    private array $calls;
    private array $routes;
    private array $rules;
    private array $temp;

    public function __construct(array $d)
    {
        if (($d['format'] ?? '') !== self::FORMAT) {
            throw new \RuntimeException('read settings: unknown format');
        }
        $this->version = (int) ($d['version'] ?? 0);
        $this->app = $d['app'] ?? '';
        $this->mode = in_array($d['mode'] ?? '', ['block', 'off'], true) ? $d['mode'] : 'monitor';
        $this->calls = $d['calls'] ?? [];
        $this->routes = $d['routes'] ?? [];
        $this->rules = $d['rules'] ?? [];
        $this->allowHosts = $d['allow_hosts'] ?? [];
        $this->maxBody = ($d['max_body'] ?? 0) ?: 1 << 20;
        $this->onLoss = ($d['on_loss'] ?? '') ?: 'keep';
        $this->lossAfter = ($d['loss_after'] ?? 0) ?: 60;
        $this->stopped = !empty($d['stopped']);
        $this->stoppedAgents = $d['stopped_agents'] ?? [];
        $this->off = !empty($d['off']);
        $this->temp = $d['temp_rules'] ?? [];
    }

    private static function covers(string $route, string $path): bool
    {
        $r = str_ends_with($route, '/') ? substr($route, 0, -1) : $route;
        return $r === '' || $route === $path || $path === $r || str_starts_with($path, $r . '/');
    }

    /**
     * The mode for a rule on a route. $call is empty for a check of the
     * request itself. The most specific choice wins: this kind of call on this
     * route, the route, this kind of call, the rule, its category, then the
     * default. Turning a kind of call off applies everywhere except where a
     * route says otherwise for that same kind.
     */
    public function modeFor(string $method, string $path, string $call, string $rule, string $category): string
    {
        if ($this->off) {
            return 'off';
        }
        $mode = $forCall = '';
        $bestMode = $bestCall = -1;
        foreach ($this->routes as $r) {
            if (!empty($r['method']) && strcasecmp($r['method'], $method) !== 0 || !self::covers($r['path'], $path)) {
                continue;
            }
            $size = strlen($r['path']);
            if (!empty($r['mode']) && $size > $bestMode) {
                [$mode, $bestMode] = [$r['mode'], $size];
            }
            if ($call !== '' && !empty($r['calls'][$call]) && $size > $bestCall) {
                [$forCall, $bestCall] = [$r['calls'][$call], $size];
            }
        }
        if ($forCall !== '') {
            return $forCall;
        }
        $m = $call !== '' ? $this->calls[$call] ?? '' : '';
        if ($m === 'off') {
            return 'off';
        }
        return $mode ?: $m ?: ($this->rules[$rule] ?? '') ?: ($this->rules[$category] ?? '') ?: $this->mode;
    }

    /**
     * The temporary block rules the request breaks.
     *
     * @param Input[] $inputs
     * @return Hit[]
     */
    public function matchTemp(Rules $rules, string $method, string $path, array $inputs): array
    {
        $out = [];
        foreach ($this->temp as $t) {
            if ($t['mode'] === 'off' || !empty($t['expires_at']) && time() >= strtotime($t['expires_at']) || !empty($t['method']) && strcasecmp($t['method'], $method) !== 0) {
                continue;
            }
            if (($t['path_match'] ?? '') === 'exact' ? $path !== $t['path'] && $path !== rtrim($t['path'], '/') : !self::covers($t['path'], $path)) {
                continue;
            }
            $hit = static fn (string $where = 'path', string $name = '', string $sample = '') => new Hit(
                ['id' => 'temporary:' . $t['id'], 'category' => 'temporary_rule', 'severity' => 'high', 'title' => $t['title']],
                $where, $name, $sample, '', $t['mode'] !== 'block', $t['id']
            );
            if ($t['attack'] === 'all') {
                $out[] = $hit();
                continue;
            }
            if (empty($t['param'])) {
                foreach ($rules->scanRequest($inputs) as $h) {
                    if ($h->category === $t['attack']) {
                        $out[] = $hit($h->where, $h->name, $h->sample);
                        break;
                    }
                }
                continue;
            }
            $param = Rules::lower($t['param']);
            foreach ($inputs as $x) {
                $name = Rules::lower($x->name);
                if (in_array($x->where, ['header', 'path', 'query_name', 'body'], true) || $name !== $param && !str_ends_with($name, '.' . $param)) {
                    continue;
                }
                $bad = !empty($t['allow_pattern']) && !preg_match("\x01\\A(?:" . $t['allow_pattern'] . ")\\z\x01", $x->value);
                if (!$bad) {
                    $n = $rules->normalize($x->value);
                    $strict = $rules->strict[$t['attack']] ?? null;
                    if ($strict) {
                        $bad = preg_match(Rules::re($strict['re']), $n->{$strict['form']}) || $t['attack'] === 'path_traversal' && $n->hadNul;
                    } elseif ($t['attack'] === 'server_side_request_forgery') {
                        $bad = $rules->addressIn($x->name, $n->decoded)[0] !== '';
                    }
                }
                if ($bad) {
                    $out[] = $hit($x->where, $x->name, $x->value);
                    break;
                }
            }
        }
        return $out;
    }

    /**
     * Checks the signature and returns the signed text. The purpose is part of
     * what is signed, so rules can never be passed off as settings.
     *
     * @param string[] $keys
     */
    public static function open(array $envelope, string $purpose, array $keys): string
    {
        $b = base64_decode($envelope['payload'] ?? '', true);
        $sig = base64_decode($envelope['sig'] ?? '', true);
        foreach ($b === false || $sig === false ? [] : $keys as $k) {
            if (Ed25519::verify($k, $purpose . "\n" . $b, $sig)) {
                return $b;
            }
        }
        throw new \RuntimeException('read signed file: the signature does not match');
    }

    /** Reads kapp1.<id>.<secret>.<public key>. */
    public static function token(string $s): array
    {
        $p = explode('.', trim($s));
        if (count($p) !== 4 || $p[0] !== 'kapp1' || $p[1] === '' || $p[2] === '' || !preg_match('/\A[0-9a-fA-F]{64}\z/', $p[3])) {
            throw new \RuntimeException('the Kestiro app token is not complete');
        }
        return [$p[1], $p[2], hex2bin($p[3])];
    }
}
