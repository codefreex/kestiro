<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

/** What the library remembers while a request is handled. */
final class Request
{
    public string $method;
    public string $path;
    public string $host;
    public string $clientIp;
    public string $userAgent;
    public string $agentId;
    public string $sessionId;
    public string $id;
    public string $user = '';
    public string $accept;
    public ?array $credential;
    /** @var Input[] */
    public array $inputs = [];
    /** Events already made for this request. */
    public array $seen = [];

    /**
     * @param array<string, string> $headers lower-case names
     * @param array<string, mixed>|null $form fields PHP has read already
     * @param array<string, mixed> $files as in $_FILES
     */
    public function __construct(string $method, string $uri, array $headers, string $clientIp, string $body = '', ?array $form = null, array $files = [])
    {
        [$raw, $query] = explode('?', $uri, 2) + ['', ''];
        $this->method = $method;
        $this->path = rawurldecode($raw);
        $this->host = $headers['host'] ?? '';
        $this->clientIp = $clientIp;
        $this->userAgent = substr($headers['user-agent'] ?? '', 0, 300);
        $this->agentId = $headers['x-kestiro-agent-id'] ?? '';
        $this->sessionId = $headers['x-kestiro-session-id'] ?? '';
        $this->id = $headers['x-request-id'] ?? '';
        $this->accept = $headers['accept'] ?? '';
        $this->add('path', '', $raw);
        $this->form('query', $query);
        $cookies = [];
        foreach (explode(';', $headers['cookie'] ?? '') as $part) {
            $kv = explode('=', $part, 2);
            if (isset($kv[1])) {
                $cookies[] = [trim($kv[0]), urldecode(trim(trim($kv[1]), '"'))];
            }
        }
        foreach ($cookies as [$k, $v]) {
            $this->add('cookie', $k, $v);
        }
        foreach ($headers as $k => $v) {
            if ($k !== 'cookie' && $k !== 'authorization' && $k !== 'proxy-authorization') {
                $this->add('header', $k, $v);
            }
        }
        $this->credential = self::credentialOf($headers, $cookies);
        if ($form !== null) {
            $this->walk('multipart', $form, '', 0);
            foreach ($files as $name => $f) {
                foreach ((array) ($f['full_path'] ?? $f['name'] ?? []) as $n) {
                    if (is_string($n)) {
                        $this->add('multipart_filename', (string) $name, $n);
                    }
                }
            }
        } else {
            $this->body($headers['content-type'] ?? '', $body);
        }
    }

    /** The request PHP is handling now. */
    public static function current(int $maxBody): self
    {
        $h = [];
        foreach ($_SERVER as $k => $v) {
            if (is_string($v) && (strncmp($k, 'HTTP_', 5) === 0 || $k === 'CONTENT_TYPE')) {
                $h[strtr(Rules::lower($k === 'CONTENT_TYPE' ? $k : substr($k, 5)), '_', '-')] = $v;
            }
        }
        $h += array_filter(['authorization' => $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '']);
        if (!isset($h['authorization']) && function_exists('getallheaders')) {
            // Apache does not put this one into $_SERVER.
            foreach (getallheaders() as $k => $v) {
                if (strcasecmp((string) $k, 'authorization') === 0) {
                    $h['authorization'] = (string) $v;
                }
            }
        }
        if (isset($_SERVER['PHP_AUTH_USER']) && !isset($h['authorization'])) {
            $h['authorization'] = 'Basic ' . base64_encode($_SERVER['PHP_AUTH_USER'] . ':');
        }
        $multipart = strncasecmp($h['content-type'] ?? '', 'multipart/', 10) === 0;
        $body = $multipart || empty($h['content-type']) && empty($_SERVER['CONTENT_LENGTH']) ? '' : (string) file_get_contents('php://input', false, null, 0, $maxBody);
        return new self($_SERVER['REQUEST_METHOD'] ?? 'GET', $_SERVER['REQUEST_URI'] ?? '/', $h, $_SERVER['REMOTE_ADDR'] ?? '', $body, $multipart ? $_POST : null, $_FILES);
    }

    private function add(string $where, string $name, string $value): void
    {
        if ($value !== '' && count($this->inputs) < 2000) {
            $this->inputs[] = new Input($where, $name, $value);
        }
    }

    private function form(string $where, string $s): void
    {
        foreach ($s === '' ? [] : explode('&', $s) as $pair) {
            [$k, $v] = array_map('urldecode', explode('=', $pair, 2) + ['', '']);
            $this->add('query_name', $k, $k);
            $this->add($where, $k, $v);
        }
    }

    /** @param mixed $v */
    private function walk(string $where, $v, string $name, int $depth): void
    {
        if (is_string($v)) {
            $this->add($where, $name, $v);
        } elseif (is_array($v) && $v && $depth <= 32) {
            $list = array_keys($v) === range(0, count($v) - 1);
            foreach ($v as $k => $x) {
                if (!$list) {
                    $this->add('query_name', (string) $k, (string) $k);
                }
                $this->walk($where, $x, $list ? $name : ($name === '' ? (string) $k : $name . '.' . $k), $depth + 1);
            }
        }
    }

    private function body(string $type, string $body): void
    {
        if ($body === '') {
            return;
        }
        $ct = Rules::lower(trim(explode(';', $type)[0]));
        if ($ct === 'application/x-www-form-urlencoded') {
            $this->form('form', $body);
            return;
        }
        $first = ltrim($body)[0] ?? '';
        $json = $ct === 'application/json' || str_ends_with($ct, '+json');
        if ($json || $first === '{' || $first === '[') {
            $v = json_decode($body, true);
            if ($v !== null) {
                $this->walk('json', $v, '', 0);
                return;
            }
        }
        if ($json || !str_contains($body, "\0")) {
            $this->add('body', '', $body);
        }
    }

    private static function fingerprint(string $s): string
    {
        return substr(hash('sha256', $s), 0, 12);
    }

    /** Says which credential a request used, never the credential. */
    private static function credentialOf(array $headers, array $cookies): ?array
    {
        $a = $headers['authorization'] ?? '';
        if ($a !== '') {
            [$kind, $v] = explode(' ', $a, 2) + ['', ''];
            [$kind, $v] = [Rules::lower($kind), trim($v)];
            if ($kind === 'bearer') {
                $c = ['kind' => $kind, 'fingerprint' => self::fingerprint($v)];
                $p = explode('.', $v);
                $sub = count($p) === 3 ? json_decode((string) base64_decode(strtr($p[1], '-_', '+/')), true)['sub'] ?? null : null;
                return is_string($sub) ? $c + ['subject' => substr($sub, 0, 100)] : $c;
            }
            if ($kind === 'basic') {
                return ['kind' => $kind, 'subject' => substr(explode(':', (string) base64_decode($v), 2)[0], 0, 100)];
            }
            return ['kind' => substr($kind, 0, 20), 'fingerprint' => self::fingerprint($a)];
        }
        foreach (['x-api-key', 'api-key', 'x-auth-token'] as $h) {
            if (!empty($headers[$h])) {
                return ['kind' => 'api_key', 'fingerprint' => self::fingerprint($headers[$h])];
            }
        }
        foreach ($cookies as [$name, $v]) {
            if (preg_match('/sess|auth|token|logged_in|\Asid\z|\.sid\z/', Rules::lower($name))) {
                return ['kind' => 'session', 'fingerprint' => self::fingerprint($v)];
            }
        }
        return null;
    }
}
