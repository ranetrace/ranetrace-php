<?php

declare(strict_types=1);

namespace Ranetrace\Php\JavaScript;

use Ranetrace\Php\Config;

/**
 * The `javascript_errors.ignored_errors` list as both of its readers apply it.
 *
 * The relay drops a report whose message holds one of the patterns, and the
 * browser script does the same before it sends one. Both take the list from
 * here, so a misconfigured entry cannot mean one thing on the server and
 * another in the browser: there an empty string is found in every message,
 * which silences every error, and anything that is not a string throws inside
 * the script's own capture path. A relay asks {@see matches()}, so the server
 * side of the match is written once for both SDKs.
 */
final class IgnoredErrors
{
    /**
     * Whether the message holds one of the {@see patterns()}, in any case: the
     * match the browser script makes before it sends a report.
     */
    public static function matches(mixed $configured, string $message): bool
    {
        return array_any(
            self::patterns($configured),
            static fn (string $pattern): bool => mb_stripos($message, $pattern, encoding: 'UTF-8') !== false,
        );
    }

    /**
     * The entries that can be matched against a message: the non-empty
     * strings, in their configured order. Every other entry is passed over,
     * a number included: `404` is not read as `'404'`.
     *
     * A value that is not a list at all, such as `false` or a number, is a
     * mistake and not a wish to ignore nothing, which an empty list says. It
     * is read as not configured, so the built-in patterns apply.
     *
     * @return list<string>
     */
    public static function patterns(mixed $configured): array
    {
        if (! is_array($configured)) {
            return Config::DEFAULT_IGNORED_JAVASCRIPT_ERRORS;
        }

        return array_values(array_filter(
            $configured,
            static fn (mixed $pattern): bool => is_string($pattern) && $pattern !== '',
        ));
    }
}
