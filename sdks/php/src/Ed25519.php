<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

namespace Kestiro\Protect;

/**
 * Checks Ed25519 signatures (RFC 8032). The sodium extension does it where it
 * is loaded. Elsewhere this does it in plain PHP: it handles no secret, so it
 * needs no constant-time arithmetic, and it runs only when settings change.
 */
final class Ed25519
{
    // Numbers below 2^255-19 as 16 parts of 16 bits, lowest first.
    private const ZERO = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    private const ONE = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    private const D = 'a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352';
    private const D2 = '59f1b226949bd6eb56b183829a14e00030d1f3eef2808e19e7fcdf56dcd90624';
    private const I = 'b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b';
    private const BASE = '5866666666666666666666666666666666666666666666666666666666666666';
    private const ORDER = '1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed';

    public static function verify(string $key, string $message, string $sig): bool
    {
        if (strlen($key) !== 32 || strlen($sig) !== 64) {
            return false;
        }
        return function_exists('sodium_crypto_sign_verify_detached') ? sodium_crypto_sign_verify_detached($sig, $message, $key) : self::plain($key, $message, $sig);
    }

    /** The same check without the extension. */
    public static function plain(string $key, string $message, string $sig): bool
    {
        [$r, $s] = str_split($sig, 32);
        if (strcmp(strrev($s), hex2bin(self::ORDER)) >= 0) {
            return false;
        }
        $a = self::point($key);
        if ($a === null) {
            return false;
        }
        // R = sB - hA
        $a[0] = self::sub(self::ZERO, $a[0]);
        $a[3] = self::sub(self::ZERO, $a[3]);
        $p = self::add(self::times($s, self::point(hex2bin(self::BASE))), self::times(hash('sha512', $r . $key . $message, true), $a));
        $z = self::invert($p[2]);
        $out = self::pack(self::mul($p[1], $z));
        $out[31] = chr(ord($out[31]) | (ord(self::pack(self::mul($p[0], $z))[0]) & 1) << 7);
        return hash_equals($out, $r);
    }

    private static function unpack(string $b): array
    {
        $n = array_values(unpack('v16', $b));
        $n[15] &= 0x7fff;
        return $n;
    }

    private static function carry(array $o): array
    {
        for ($i = 0; $i < 16; $i++) {
            $c = $o[$i] >> 16;
            $o[$i] -= $c << 16;
            $o[$i < 15 ? $i + 1 : 0] += $i < 15 ? $c : 38 * $c;
        }
        return $o;
    }

    private static function pack(array $n): string
    {
        $n = self::carry(self::carry(self::carry($n)));
        for ($k = 0; $k < 2; $k++) {
            $m = [$n[0] - 0xffed];
            for ($i = 1; $i < 16; $i++) {
                $m[$i] = $n[$i] - ($i < 15 ? 0xffff : 0x7fff) - ($m[$i - 1] >> 16 & 1);
                $m[$i - 1] &= 0xffff;
            }
            if (($m[15] >> 16 & 1) === 0) {
                $n = $m;
            }
        }
        return pack('v16', ...$n);
    }

    private static function plus(array $a, array $b): array
    {
        foreach ($b as $i => $v) {
            $a[$i] += $v;
        }
        return $a;
    }

    private static function sub(array $a, array $b): array
    {
        foreach ($b as $i => $v) {
            $a[$i] -= $v;
        }
        return $a;
    }

    private static function mul(array $a, array $b): array
    {
        $t = array_fill(0, 31, 0);
        for ($i = 0; $i < 16; $i++) {
            $x = $a[$i];
            for ($j = 0; $j < 16; $j++) {
                $t[$i + $j] += $x * $b[$j];
            }
        }
        for ($i = 0; $i < 15; $i++) {
            $t[$i] += 38 * $t[$i + 16];
        }
        return self::carry(self::carry(array_slice($t, 0, 16)));
    }

    /** Raises to 2^$ones - 1, then takes in the $more low bits of $last. */
    private static function power(array $a, int $ones, int $more, int $last): array
    {
        $r = $a;
        for ($i = 1; $i < $ones; $i++) {
            $r = self::mul(self::mul($r, $r), $a);
        }
        for ($i = $more - 1; $i >= 0; $i--) {
            $r = self::mul($r, $r);
            if ($last >> $i & 1) {
                $r = self::mul($r, $a);
            }
        }
        return $r;
    }

    private static function invert(array $a): array
    {
        return self::power($a, 250, 5, 0b01011); // p - 2
    }

    private static function point(string $b): ?array
    {
        $y = self::unpack($b);
        $sign = ord($b[31]) >> 7;
        $canon = $b;
        $canon[31] = chr(ord($b[31]) & 127);
        if (self::pack($y) !== $canon) {
            return null;
        }
        $yy = self::mul($y, $y);
        $xx = self::mul(self::sub($yy, self::ONE), self::invert(self::plus(self::mul(self::unpack(hex2bin(self::D)), $yy), self::ONE)));
        $x = self::power($xx, 251, 1, 0); // (p + 3) / 8
        if (self::pack(self::mul($x, $x)) !== self::pack($xx)) {
            $x = self::mul($x, self::unpack(hex2bin(self::I)));
            if (self::pack(self::mul($x, $x)) !== self::pack($xx)) {
                return null;
            }
        }
        $px = self::pack($x);
        if (trim($px, "\0") === '' && $sign) {
            return null;
        }
        if ((ord($px[0]) & 1) !== $sign) {
            $x = self::carry(self::sub(self::ZERO, $x));
        }
        return [$x, $y, self::ONE, self::mul($x, $y)];
    }

    private static function add(array $p, array $q): array
    {
        static $d2;
        $d2 = $d2 ?? self::unpack(hex2bin(self::D2));
        $a = self::mul(self::sub($p[1], $p[0]), self::sub($q[1], $q[0]));
        $b = self::mul(self::plus($p[1], $p[0]), self::plus($q[1], $q[0]));
        $c = self::mul(self::mul($p[3], $q[3]), $d2);
        $d = self::mul($p[2], $q[2]);
        $d = self::plus($d, $d);
        [$e, $f, $g, $h] = [self::sub($b, $a), self::sub($d, $c), self::plus($d, $c), self::plus($b, $a)];
        return [self::mul($e, $f), self::mul($g, $h), self::mul($f, $g), self::mul($e, $h)];
    }

    private static function times(string $k, array $p): array
    {
        $r = [self::ZERO, self::ONE, self::ONE, self::ZERO];
        for ($i = 8 * strlen($k) - 1; $i >= 0; $i--) {
            $r = self::add($r, $r);
            if (ord($k[$i >> 3]) >> ($i & 7) & 1) {
                $r = self::add($r, $p);
            }
        }
        return $r;
    }
}
