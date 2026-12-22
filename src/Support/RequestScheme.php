<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

/**
 * The scheme of the request a `$_SERVER`-shaped array describes, for every URL
 * this SDK puts together, so an error and an event of one request name the same
 * URL.
 *
 * Only what the web server itself sets is read, in this order: `HTTPS`, then
 * `REQUEST_SCHEME`, then the port. A client can set `X-Forwarded-Proto`, and
 * this SDK has no trusted-proxy configuration to judge it by, so a host behind
 * a proxy that ends TLS sets `HTTPS`, as every mainstream setup does.
 */
final class RequestScheme
{
    /**
     * @param  array<array-key, mixed>  $server
     */
    public static function of(array $server): string
    {
        $https = self::value($server, 'HTTPS');

        if ($https !== '' && $https !== 'off') {
            return 'https';
        }

        $scheme = self::value($server, 'REQUEST_SCHEME');

        if ($scheme !== '') {
            return $scheme;
        }

        return self::value($server, 'SERVER_PORT') === '443' ? 'https' : 'http';
    }

    /**
     * One value in lower case, or an empty string when it is absent or not
     * scalar.
     *
     * @param  array<array-key, mixed>  $server
     */
    private static function value(array $server, string $key): string
    {
        $value = $server[$key] ?? null;

        return is_scalar($value) ? mb_strtolower((string) $value, encoding: 'UTF-8') : '';
    }
}
