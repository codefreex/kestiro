<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

/** Raised by a dangerous call that must not happen, in programs that serve many requests. */
final class Blocked extends \RuntimeException
{
    public array $event;

    public function __construct(array $event)
    {
        parent::__construct('This request was blocked. Reference: ' . $event['id'], 403);
        $this->event = $event;
    }
}

/** The connection to Kestiro, the checks and the events. */
final class Protector
{
    public const VERSION = '0.1.0';
    // Only Kestiro can sign rule updates.
    private const RELEASE_KEY = 'gazl74dkDGJOyKHAA7qAl87BcCk/51W+M9h5x+ow3F4=';
    // Settings older than this many seconds are asked for again.
    private const FRESH = 0.8;
    // Stop agents must reach an agent's requests sooner than that.
    private const FRESH_AGENT = 0.25;
    private const RETRY = 5.0;
    private const HIDDEN = '/pass|secret|token|key|auth|card|cvv|ssn|pin/';

    public static ?self $on = null;

    public ?Request $request = null;
    private Rules $rules;
    private Config $config;
    private ?array $token = null;
    private string $url = '';
    private string $dir = '';
    private array $keys;
    private bool $throw;
    private bool $off;
    private bool $busy = false;
    /** @var callable|null */
    private $log;
    /** @var callable|null */
    private $onEvent;
    private array $queue = [];
    private array $count = ['requests' => 0, 'calls' => 0, 'blocked' => 0, 'dropped' => 0, 'micros' => 0];
    private float $contact = 0.0;
    private float $tried = 0.0;
    private int $misses = 0;

    /**
     * Options: url, token, mode, cache (a folder only this user can read),
     * rule_keys, throw (raise Blocked instead of ending the request), log and
     * on_event. What is not given comes from the environment, or from a
     * constant of the same name.
     */
    public function __construct(array $o = [])
    {
        $env = static fn (string $k): string => (string) (getenv($k) ?: $_SERVER[$k] ?? (defined($k) ? constant($k) : ''));
        $this->log = $o['log'] ?? null;
        $this->onEvent = $o['on_event'] ?? null;
        $this->throw = $o['throw'] ?? false;
        $this->keys = $o['rule_keys'] ?? [base64_decode(self::RELEASE_KEY)];
        $this->off = Rules::lower($env('KESTIRO_APP_PROTECT')) === 'off';
        $this->rules = new Rules(require __DIR__ . '/ruledata.php');
        $this->config = new Config(['format' => Config::FORMAT, 'mode' => $o['mode'] ?? $env('KESTIRO_APP_MODE')]);
        $token = $o['token'] ?? $env('KESTIRO_APP_TOKEN');
        if ($this->off || $token === '') {
            return;
        }
        $this->token = Config::token($token);
        $this->url = rtrim($o['url'] ?? $env('KESTIRO_APP_URL'), '/');
        if ($this->url === '') {
            throw new \RuntimeException('set KESTIRO_APP_URL to the address Kestiro listens on');
        }
        $user = function_exists('posix_geteuid') ? posix_geteuid() : get_current_user();
        $this->dir = ($o['cache'] ?? $env('KESTIRO_APP_CACHE')) ?: sys_get_temp_dir() . '/kestiro-' . substr(hash('sha256', $this->token[0] . '|' . $user), 0, 16);
        if (!is_dir($this->dir) && !@mkdir($this->dir, 0700, true) && !is_dir($this->dir)) {
            $this->log('the settings folder could not be made');
        }
        $this->load();
    }

    private function log(string $message): void
    {
        if ($this->log) {
            ($this->log)('kestiro: ' . $message);
        }
    }

    // ------------------------------------------------------------- connection

    /**
     * Reads what an earlier request of this app kept. The mark at the front
     * needs the secret of this app, so nobody else can plant settings here.
     */
    private function load(): void
    {
        $t = explode(' ', (string) @file_get_contents($this->dir . '/contact'));
        [$this->contact, $this->tried, $this->misses] = [(float) $t[0], (float) ($t[1] ?? 0), (int) ($t[2] ?? 0)];
        $s = (string) @file_get_contents($this->dir . '/settings');
        if (strlen($s) < 64 || !hash_equals(substr($s, 0, 64), $this->mark(substr($s, 64)))) {
            return;
        }
        try {
            $kept = json_decode(substr($s, 64), true, 64, JSON_THROW_ON_ERROR);
            if (!empty($kept['config'])) {
                $this->config = new Config($kept['config']);
            }
            if (!empty($kept['rules']) && $kept['rules']['version'] > $this->rules->version) {
                $this->rules = new Rules($kept['rules']);
            }
        } catch (\Throwable $e) {
            $this->log('the saved settings were not used: ' . $e->getMessage());
        }
    }

    private function mark(string $s): string
    {
        return hash_hmac('sha256', $s, 'kestiro-app-cache ' . $this->token[1]);
    }

    private function save(string $name, string $s): void
    {
        $new = $this->dir . '/' . $name . '.' . getmypid();
        if (@file_put_contents($new, $s) === strlen($s)) {
            @chmod($new, 0600);
            @rename($new, $this->dir . '/' . $name);
        }
    }

    /** Asks Kestiro for newer settings when the last answer is too old. */
    private function refresh(float $age): void
    {
        $now = microtime(true);
        if ($this->token === null || $now - $this->contact < $age || $this->tried > $this->contact && $now - $this->tried < min(self::RETRY, 2 ** $this->misses / 2)) {
            return; // one slow answer costs a second, and Kestiro being away at most one short wait every few seconds
        }
        // One worker asks at a time. The others go on with what they have.
        $lock = @fopen($this->dir . '/lock', 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            return;
        }
        $first = $this->config->version === 0;
        try {
            [$status, $b] = $this->call('GET', '/v1/app/config?after=' . $this->config->version . '&wait=0&rules_after=' . $this->rules->version, null, $first ? 1.0 : 0.3);
            if ($status === 200) {
                $this->apply(json_decode($b, true, 64, JSON_THROW_ON_ERROR));
            } elseif ($status !== 204) {
                throw new \RuntimeException('answer ' . $status);
            }
            $this->contact = microtime(true);
            $this->misses = 0;
        } catch (\Throwable $e) {
            $this->misses = min($this->misses + 1, 10);
            $this->log('could not read the settings: ' . $e->getMessage());
        }
        $this->tried = max($this->contact, $now);
        $this->save('contact', sprintf('%.3F %.3F %d', $this->contact, $this->tried, $this->misses));
        flock($lock, LOCK_UN);
        fclose($lock);
    }

    /** Checks and takes over new settings and rules. An older version is never accepted. */
    private function apply(array $a): void
    {
        $kept = [];
        $rules = empty($a['rules']) ? null : json_decode(Config::open($a['rules'], Rules::FORMAT, $this->keys), true);
        $doc = empty($a['config']) ? null : json_decode(Config::open($a['config'], Config::FORMAT, [$this->token[2]]), true);
        $config = $doc ? new Config($doc) : null;
        if ($config && $config->app !== '' && $config->app !== $this->token[0]) {
            throw new \RuntimeException('the settings are for another app');
        }
        if ($rules && $rules['version'] > $this->rules->version) {
            $this->rules = new Rules($rules);
            $kept['rules'] = $rules;
        }
        if ($config && $config->version >= $this->config->version) {
            $this->config = $config;
            $kept['config'] = $doc;
        }
        if ($kept) {
            $old = (string) @file_get_contents($this->dir . '/settings');
            $old = strlen($old) > 64 && hash_equals(substr($old, 0, 64), $this->mark(substr($old, 64))) ? json_decode(substr($old, 64), true) : [];
            $s = json_encode($kept + $old);
            $this->save('settings', $this->mark($s) . $s);
        }
    }

    private function call(string $method, string $path, ?string $body, float $timeout): array
    {
        $headers = ['Authorization: Bearer ' . $this->token[0] . '.' . $this->token[1], 'Kestiro-Library: php/' . self::VERSION, 'Content-Type: application/json'];
        if (function_exists('curl_init')) {
            $c = curl_init($this->url . $path);
            curl_setopt_array($c, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => array_merge($headers, ['Expect:']), CURLOPT_RETURNTRANSFER => true, CURLOPT_NOSIGNAL => true,
                CURLOPT_CONNECTTIMEOUT_MS => (int) min(300, $timeout * 1000), CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000)] + ($body === null ? [] : [CURLOPT_POSTFIELDS => $body]));
            $b = curl_exec($c);
            if ($b === false) {
                throw new \RuntimeException(curl_error($c));
            }
            return [curl_getinfo($c, CURLINFO_RESPONSE_CODE), $b];
        }
        $b = @file_get_contents($this->url . $path, false, stream_context_create(['http' => [
            'method' => $method, 'header' => $headers, 'content' => (string) $body, 'timeout' => $timeout, 'ignore_errors' => true, 'follow_location' => 0]]));
        if ($b === false) {
            throw new \RuntimeException('no answer');
        }
        return [(int) substr($http_response_header[0] ?? '', 9, 3), $b];
    }

    /** Sends the events, and now and then the counts of all workers together. */
    private function flush(): void
    {
        $h = @fopen($this->dir . '/counts', 'c+');
        if (!$h || !flock($h, LOCK_EX)) {
            return;
        }
        $kept = json_decode((string) stream_get_contents($h), true) ?: [];
        foreach ($this->count as $k => $v) {
            $kept[$k] = ($kept[$k] ?? 0) + $v;
            $this->count[$k] = 0;
        }
        // Events wait here while Kestiro is away. When there are too many,
        // new ones are counted and dropped.
        $events = array_merge($kept['events'] ?? [], $this->queue);
        $kept['dropped'] += max(0, count($events) - 1000);
        $kept['events'] = array_slice($events, 0, 1000);
        $this->queue = [];
        $now = microtime(true);
        if (($kept['events'] || $now - ($kept['sent'] ?? 0) > 15) && $now - ($kept['failed'] ?? 0) > self::RETRY) {
            try {
                $body = json_encode(['library' => 'php/' . self::VERSION, 'pid' => getmypid(), 'instance' => 'workers', 'program' => basename($_SERVER['SCRIPT_FILENAME'] ?? 'php'),
                    'events' => array_slice($kept['events'], 0, 200)] + $kept, JSON_INVALID_UTF8_SUBSTITUTE);
                [$status] = $this->call('POST', '/v1/app/events', $body, 1.0);
                if ($status >= 500) {
                    throw new \RuntimeException('answer ' . $status);
                }
                $kept['events'] = array_slice($kept['events'], 200);
                $kept['sent'] = $now;
                $kept['failed'] = 0;
            } catch (\Throwable $e) {
                $kept['failed'] = $now; // Kestiro is away: try again later.
            }
        }
        rewind($h);
        ftruncate($h, 0);
        fwrite($h, json_encode($kept, JSON_INVALID_UTF8_SUBSTITUTE));
        fflush($h);
        flock($h, LOCK_UN);
        fclose($h);
    }

    // ----------------------------------------------------------------- checks

    /** Starts a request: checks it, and answers it here when it must not run. */
    public function begin(?Request $rq = null): void
    {
        if ($this->off) {
            return;
        }
        $rq = $rq ?? $this->read();
        $this->refresh($rq && $rq->agentId !== '' ? self::FRESH_AGENT : self::FRESH);
        $start = hrtime(true);
        $stop = null;
        if (!$rq) {
            return;
        }
        $this->request = $rq;
        try {
            if ($rq->agentId === '' || !$this->config->stopped && !in_array($rq->agentId, $this->config->stoppedAgents, true)) {
                $hits = array_merge($this->config->matchTemp($this->rules, $rq->method, $rq->path, $rq->inputs), $this->rules->scanRequest($rq->inputs));
                $stop = $this->decide($rq, '', $hits);
            } else {
                $stop = [];
            }
        } catch (\Throwable $e) {
            // A fault in this library must never break the app.
            $this->log('a check failed: ' . $e->getMessage());
        }
        $this->count['requests']++;
        $this->count['micros'] += (int) ((hrtime(true) - $start) / 1000);
        if ($stop) {
            $this->refuse($stop);
        } elseif ($stop === []) {
            $this->answer('text/plain; charset=utf-8', "Stop agents is on. This agent's request was not run.", null);
        }
    }

    private function read(): ?Request
    {
        $start = hrtime(true);
        try {
            return Request::current($this->config->maxBody);
        } catch (\Throwable $e) {
            // A fault in this library must never break the app.
            $this->log('the request was not read: ' . $e->getMessage());
            return null;
        } finally {
            $this->count['micros'] += (int) ((hrtime(true) - $start) / 1000);
        }
    }

    /** Ends a request: sends its events and gets newer settings, after the visitor has the answer. */
    public function end(): void
    {
        if ($this->token === null || $this->request === null) {
            $this->request = null;
            return;
        }
        $user = $this->request->user ?: $this->frameworkUser();
        foreach ($this->queue as &$e) {
            $e['user'] = $e['user'] ?: $user;
        }
        unset($e);
        $this->request = null;
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
        } elseif (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();
        }
        $this->flush();
        $this->refresh(self::FRESH / 2);
    }

    private function frameworkUser(): string
    {
        try {
            if ($this->queue && class_exists('Illuminate\Support\Facades\Auth', false) && \Illuminate\Support\Facades\Auth::hasUser()) {
                return (string) \Illuminate\Support\Facades\Auth::id();
            }
            if ($this->queue && function_exists('wp_get_current_user') && did_action('set_current_user')) {
                return (string) wp_get_current_user()->user_login;
            }
        } catch (\Throwable $e) {
            // Nobody is signed in.
        }
        return '';
    }

    /** Whether blocking falls back to watching because Kestiro has been away too long. */
    private function lost(): bool
    {
        return $this->token !== null && $this->config->onLoss === 'monitor' && microtime(true) - $this->contact > $this->config->lossAfter;
    }

    /**
     * Records hits and returns the event of the first one that blocks.
     *
     * @param Hit[] $hits
     */
    private function decide(Request $rq, string $call, array $hits): ?array
    {
        $stop = null;
        foreach ($hits as $h) {
            $mode = $h->tempRule !== '' ? ($this->config->off ? 'off' : ($h->monitorOnly ? 'monitor' : 'block'))
                : $this->config->modeFor($rq->method, $rq->path, $call, $h->rule, $h->category);
            if ($mode === 'off') {
                continue;
            }
            $block = $mode === 'block' && !$h->monitorOnly && !$this->lost();
            // One request often opens the same file or sends the same
            // statement twice. That is one event.
            $same = $h->rule . "\0" . $h->where . "\0" . $h->name . "\0" . $h->sample;
            if (!isset($rq->seen[$same])) {
                [$whole, $part] = explode('.', sprintf('%.6F', microtime(true)));
                $e = $rq->seen[$same] = [
                    'id' => 'evt_' . bin2hex(random_bytes(9)), 'at' => gmdate('Y-m-d\TH:i:s', (int) $whole) . '.' . $part . 'Z',
                    'rule' => $h->rule, 'category' => $h->category, 'severity' => $h->severity, 'title' => $h->title, 'action' => $block ? 'blocked' : 'logged',
                    'mode' => $mode, 'call' => $call, 'method' => $rq->method, 'host' => $rq->host, 'path' => $rq->path, 'where' => $h->where, 'param' => $h->name,
                    'sample' => preg_match(self::HIDDEN, Rules::lower($h->name)) ? '[hidden]' : $h->sample, 'client_ip' => $rq->clientIp, 'user_agent' => $rq->userAgent,
                    'agent_id' => $rq->agentId, 'session_id' => $rq->sessionId, 'user' => $rq->user, 'credential' => $rq->credential, 'request_id' => $rq->id,
                    'temp_rule' => $h->tempRule];
                $this->count['blocked'] += $block ? 1 : 0;
                if ($this->onEvent) {
                    ($this->onEvent)($e);
                }
                if ($this->token) {
                    $this->queue[] = $e;
                }
            }
            if ($block && $stop === null) {
                $stop = $rq->seen[$same];
            }
        }
        return $stop;
    }

    /**
     * Looks at one dangerous call made while a request is handled. It does not
     * return when the call must not happen. A call that belongs to no request
     * is not checked.
     */
    public function check(string $kind, array $call): void
    {
        $rq = $this->request;
        if ($rq === null || $this->busy || $this->off || $this->config->off) {
            return;
        }
        $start = hrtime(true);
        $this->busy = true;
        $stop = null;
        try {
            $h = $this->rules->checkCall($rq->inputs, $kind, $call + ['allow_hosts' => $this->config->allowHosts]);
            $stop = $h ? $this->decide($rq, $kind, [$h]) : null;
        } catch (\Throwable $e) {
            // A fault in this library must never break the app.
            $this->log('a check failed: ' . $e->getMessage());
        }
        $this->busy = false;
        $this->count['calls']++;
        $this->count['micros'] += (int) ((hrtime(true) - $start) / 1000);
        if ($stop) {
            $this->refuse($stop);
        }
    }

    /** Whether a value of the request chose this host. */
    public function chosen(string $host): bool
    {
        foreach ($this->request->inputs ?? [] as $x) {
            if (strlen($x->value) > 1 && Rules::hostFrom(Rules::lower($x->value), Rules::lower($host))) {
                return true;
            }
        }
        return false;
    }

    /** Remembers where a server that the request chose sends us. */
    public function redirected(string $location): void
    {
        if ($this->request) {
            $this->request->inputs[] = new Input('redirect', 'location', $location);
        }
    }

    /** @return never */
    private function refuse(array $e): void
    {
        if (str_contains($this->request->accept, 'text/html')) {
            $this->answer('text/html; charset=utf-8', '<!doctype html><title>Request blocked</title><h1>Request blocked</h1><p>This request looked like an attack, '
                . 'so it was stopped. Reference: ' . $e['id'] . '</p>', $e);
        }
        $this->answer('application/json', json_encode(['error' => 'This request was blocked.', 'reference' => $e['id']]), $e);
    }

    /** @return never */
    private function answer(string $type, string $body, ?array $e): void
    {
        if ($this->throw) {
            throw new Blocked($e ?? ['id' => '', 'title' => $body, 'action' => 'blocked']);
        }
        // Ending the request here, and not raising an error, means that no
        // part of the app can catch it and go on.
        if (!headers_sent()) {
            while (ob_get_level() > 0 && @ob_end_clean()) {
                // Drop what the app has written so far.
            }
            header_remove();
            http_response_code(403);
            header('Content-Type: ' . $type);
            header('Cache-Control: no-store');
            echo $body;
        }
        exit;
    }
}
