<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use UnexpectedValueException;

/**
 * The PCRE calls of the secret redactors, which throw when PCRE gives up. The
 * plain functions return false or null then, and code that reads that as "no
 * match" sends the text as it is. {@see SecretScrubber} catches what is thrown
 * here and redacts the whole value.
 *
 * Each method holds the check itself: they run several times per source line,
 * where one more call for a shared check is measurable.
 *
 * @internal
 */
final class Pcre
{
    /**
     * The first match of $pattern from $offset on, each group with its offset,
     * or null when there is none.
     *
     * @return array<int|string, array{0: string, 1: int}>|null
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public static function match(string $pattern, string $text, int $offset = 0): ?array
    {
        $found = preg_match($pattern, $text, $matches, PREG_OFFSET_CAPTURE, $offset);

        if ($found === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $found === 1 ? $matches : null;
    }

    /**
     * What $pattern matches at $offset, where `\G` anchors it, or `''`.
     *
     * A pattern with a literal that every match needs after its first one
     * starts with `(*NO_START_OPT)`. Otherwise PCRE2's JIT first looks for
     * that literal from $offset to the end of $text, on every call.
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public static function matchAt(string $pattern, string $text, int $offset = 0): string
    {
        $found = preg_match($pattern, $text, $matches, 0, $offset);

        if ($found === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $found === 1 ? $matches[0] : '';
    }

    /**
     * Every match of $pattern, as `preg_match_all()` gives them for $flags. In
     * the types below 1 is PREG_PATTERN_ORDER, 2 is PREG_SET_ORDER, and 258 is
     * that with PREG_OFFSET_CAPTURE, without PREG_UNMATCHED_AS_NULL.
     *
     * @return ($flags is 1 ? array<int|string, list<string>> : ($flags is 2 ? list<array<int|string, string>> : ($flags is 258 ? list<array<int|string, array{0: string, 1: int}>> : list<array<int|string, array{0: string|null, 1: int}>>)))
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public static function matchAll(string $pattern, string $text, int $flags = PREG_PATTERN_ORDER): array
    {
        if (preg_match_all($pattern, $text, $matches, $flags) === false) {
            throw new UnexpectedValueException(preg_last_error_msg());
        }

        return $matches;
    }

    /**
     * $text with every match of each pattern replaced, in the order given, and
     * how many there were in $count.
     *
     * @param  array<non-empty-string, string>  $replacements  Pattern => replacement.
     *
     * @param-out int $count
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public static function replace(array $replacements, string $text, ?int &$count = null): string
    {
        return preg_replace(array_keys($replacements), array_values($replacements), $text, -1, $count) ?? throw new UnexpectedValueException(preg_last_error_msg());
    }

    /**
     * @param  callable(array<int|string, string>): string  $callback
     *
     * @throws UnexpectedValueException when PCRE gives up
     */
    public static function replaceCallback(string $pattern, callable $callback, string $text): string
    {
        return preg_replace_callback($pattern, $callback, $text) ?? throw new UnexpectedValueException(preg_last_error_msg());
    }
}
