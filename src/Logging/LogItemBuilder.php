<?php

declare(strict_types=1);

namespace Ranetrace\Php\Logging;

use Ranetrace\Php\Config;
use Ranetrace\Php\Support\DataSanitizer;
use Ranetrace\Php\Support\EnvironmentName;
use Ranetrace\Php\Support\PayloadSizer;
use Ranetrace\Php\Support\ProjectRootStripper;
use Ranetrace\Php\Support\Scrubber;
use Ranetrace\Php\Support\StringLimit;
use Ranetrace\Php\Support\TraceText;
use Ranetrace\Php\Support\Utf8;

/**
 * Shapes one log record into the six-key log item the Ranetrace API accepts.
 *
 * Shared with `ranetrace/ranetrace-laravel`, which shapes its records here too:
 * the caps, the `_truncated` marker wording and the environment vocabulary
 * attached to `extra` are the wire contract and must not drift between the two.
 *
 * Per-field caps bound the size of a SINGLE captured item. They do not by
 * themselves keep a 1000-item batch under the API's 5MB request limit; that is
 * the byte limit each SDK holds a batch to. NOT user-tunable: raising any of
 * them widens per-item size and the 413 risk.
 *
 * Every string, array keys included, passes through {@see Utf8} before it is
 * scrubbed or capped, so an invalid byte becomes U+FFFD inside the caps rather
 * than failing the JSON encode of the item.
 *
 * The message and every string value of the context and the extra lose the
 * project root from the paths they name, through {@see ProjectRootStripper},
 * as an error item's free-form fields do: a logged throwable arrives as its
 * string form, which holds its file and its whole text trace. The arguments in
 * that trace are left out, and in one that is part of the message, which is
 * what logging a throwable as the message makes of it: see {@see TraceText}.
 */
final class LogItemBuilder
{
    private const int MAX_MESSAGE_LENGTH = 50_000;

    private const int MAX_CONTEXT_BYTES = 51_200;

    private const int MAX_EXTRA_BYTES = 10_240;

    /**
     * The backend's bound on `channel`, in characters. A channel is a name,
     * so it is cut to its first characters with no suffix.
     */
    private const int MAX_CHANNEL_LENGTH = 255;

    private readonly ProjectRootStripper $projectRoot;

    public function __construct(
        private readonly Config $config,
        private readonly Scrubber $scrubber,
    ) {
        $this->projectRoot = new ProjectRootStripper($config);
    }

    /**
     * @param  array<array-key, mixed>  $context  The record's own context, free-shape and untrusted.
     * @param  array<array-key, mixed>  $extra  The record's own extra, free-shape and untrusted.
     * @param  string  $timestamp  ISO 8601, from the record's own clock.
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitivePathValues  Path segment values to redact from any URL hiding in $context or $extra: a fixed list, or a per-URL resolver for a host with a router. Null means query-only scrubbing.
     * @return array{
     *     level: string,
     *     message: string,
     *     context: array<array-key, mixed>,
     *     channel: string,
     *     timestamp: string,
     *     extra: array<string, mixed>,
     * }
     */
    public function build(
        string $level,
        string $message,
        array $context,
        string $channel,
        string $timestamp,
        array $extra,
        array|callable|null $sensitivePathValues = null,
    ): array {
        return [
            'level' => mb_strtolower(Utf8::repair($level), encoding: 'UTF-8'),
            'message' => $this->message($message),
            'context' => PayloadSizer::capBytes(
                (array) $this->scrubber->scrubDeep($this->withoutProjectRoot($context), $sensitivePathValues),
                self::MAX_CONTEXT_BYTES,
                'Context exceeded 50KB limit and was removed',
            ),
            'channel' => StringLimit::cut(Utf8::repair($channel), self::MAX_CHANNEL_LENGTH),
            'timestamp' => Utf8::repair($timestamp),
            'extra' => $this->extra($extra, $sensitivePathValues),
        ];
    }

    /**
     * Scrub key=value secrets BEFORE truncating, so a secret cannot survive by
     * being split across the length boundary. The root is stripped from the
     * raw message, before the repair, so a root holding invalid bytes still
     * matches the paths that share them.
     */
    private function message(string $message): string
    {
        return StringLimit::cutWithSuffix($this->freeText($message), self::MAX_MESSAGE_LENGTH);
    }

    private function freeText(string $text): string
    {
        return $this->scrubber->scrubString(Utf8::repair($this->projectRoot->strip(TraceText::withoutArguments($text))));
    }

    /**
     * Free-form record data made serializable, with the project root off the
     * paths in its string values, then made valid UTF-8, ready to be scrubbed.
     * The text of a throwable among it is scrubbed here as the message is.
     * The root is stripped before the repair, as in {@see message()}.
     *
     * @param  array<array-key, mixed>  $data
     */
    private function withoutProjectRoot(array $data): mixed
    {
        return Utf8::repairDeep($this->projectRoot->stripDeep(DataSanitizer::sanitizeForSerialization($data, $this->freeText(...))));
    }

    /**
     * The record's own extra, capped, plus the environment vocabulary.
     *
     * Only the user-supplied part is capped, and the vocabulary is attached
     * afterwards, so the triage metadata survives even when the user extra is
     * dropped wholesale for being oversized. `framework` and `framework_version`
     * appear only when the host configured them: `extra` is not
     * strict-field-validated, so an absent key costs nothing, while a null one
     * would read as "no framework" rather than "not said".
     *
     * @param  array<array-key, mixed>  $extra
     * @param  array<int, string>|(callable(string): (array<int, string>|null))|null  $sensitivePathValues
     * @return array<string, mixed>
     */
    private function extra(array $extra, array|callable|null $sensitivePathValues): array
    {
        $capped = PayloadSizer::capBytes(
            (array) $this->scrubber->scrubDeep($this->withoutProjectRoot($extra), $sensitivePathValues),
            self::MAX_EXTRA_BYTES,
            'Extra data exceeded 10KB limit and was removed',
        );

        $vocabulary = [
            'environment' => EnvironmentName::fromConfig($this->config->get('environment')),
            'php_version' => (string) phpversion(),
        ];

        foreach (['framework', 'framework_version'] as $key) {
            $value = $this->config->get($key);

            if (is_string($value) && $value !== '') {
                $vocabulary[$key] = Utf8::repair($value);
            }
        }

        return array_merge($capped, $vocabulary);
    }
}
