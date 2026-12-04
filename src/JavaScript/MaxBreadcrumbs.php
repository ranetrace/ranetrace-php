<?php

declare(strict_types=1);

namespace Ranetrace\Php\JavaScript;

/**
 * `javascript_errors.max_breadcrumbs` as the browser script and the relay
 * apply it.
 *
 * The script keeps that many breadcrumbs, and the relay keeps that many of the
 * ones it is sent. {@see CaptureScript::withConfig()} reads the value here for
 * every host and {@see ErrorItemBuilder} reads it here for the relay, so the
 * same setting keeps the same number of breadcrumbs wherever it is read.
 */
final class MaxBreadcrumbs
{
    /**
     * The count when none is configured, and the setting's default in both
     * SDKs.
     */
    public const int DEFAULT = 20;

    /**
     * The number of breadcrumbs the script keeps.
     *
     * A value that is not a number is read as not configured: an environment
     * variable left empty arrives as an empty string, which a cast to int would
     * turn into zero and so into "keep no breadcrumbs".
     */
    public static function of(mixed $configured): int
    {
        return is_numeric($configured) ? (int) $configured : self::DEFAULT;
    }
}
