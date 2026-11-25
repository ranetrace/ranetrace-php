<?php

declare(strict_types=1);

namespace Ranetrace\Php\JavaScript;

/**
 * `javascript_errors.sample_rate` as every one of its readers applies it.
 *
 * The browser script draws against the rate before it sends a report, and the
 * relay stores nothing at a rate of zero. Both take the rate from here, and
 * so do the view and the route of the Laravel SDK, so a value that is not a
 * rate cannot switch capture off in one place and leave it on in another.
 */
final class SampleRate
{
    /**
     * The share of errors to send, from 0.0 to 1.0.
     *
     * A value that is not a number is read as not configured, so every error
     * is sent: an environment variable left empty arrives as an empty string,
     * which a cast to float would turn into zero and so into "send nothing".
     * Zero or less is the off switch, and more than one is every error.
     */
    public static function of(mixed $configured): float
    {
        if (! is_numeric($configured)) {
            return 1.0;
        }

        return max(0.0, min(1.0, (float) $configured));
    }

    /**
     * Whether the rate asks for no JavaScript errors at all.
     */
    public static function isOff(mixed $configured): bool
    {
        return self::of($configured) === 0.0;
    }
}
