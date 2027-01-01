<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use BackedEnum;
use Closure;
use DateTimeInterface;
use stdClass;
use Throwable;
use UnitEnum;

/**
 * Flattens arbitrary user data into something JSON can carry. A backed enum
 * becomes its value, any other enum its name, a date its ISO 8601 text with
 * offset, a `stdClass` its fields, and an object that offers an array or string
 * form that form. A closure, a resource and any other object become a
 * descriptive string. A float JSON has no spelling for (INF, -INF, NAN) becomes
 * the string PHP spells it as, `"INF"`, `"-INF"` or `"NAN"`.
 *
 * `json_encode` refuses the whole value when one float in it is not finite, so
 * a single ratio divided by zero in a log context or an event property would
 * otherwise cost its item, or in a host whose buffer does not encode, the batch
 * it is sent in. Every shared item builder runs its free-shape fields through
 * here, and only those: a field whose wire type is a number never does, because
 * a string there would refuse the item.
 *
 * Shared with `ranetrace/ranetrace-laravel`, which reaches it through the
 * shared item builders and keeps no copy of its own. The markers it emits
 * (`[Closure]`, `[Resource: …]`, `[Object: …]`, `[Max depth exceeded]`,
 * `[Max values exceeded]`) show up in captured payloads, so their wording and
 * the two ceilings are part of what both SDKs send. Pure static, no
 * configuration.
 */
final class DataSanitizer
{
    /**
     * What a value past a depth ceiling becomes. Public so a caller with a
     * tighter ceiling of its own marks the cut in the same words.
     */
    public const string MAX_DEPTH_MARKER = '[Max depth exceeded]';

    /**
     * What stands where {@see MAX_VALUES} ran out.
     */
    private const string MAX_VALUES_MARKER = '[Max values exceeded]';

    /**
     * Hard recursion ceiling. Bounds how deep an object or array graph is
     * followed, so a pathological structure cannot recurse to stack exhaustion,
     * which would be an uncatchable fatal, defeating the capture paths' failure
     * isolation. It does not bound the work: {@see MAX_VALUES} does.
     */
    private const int MAX_DEPTH = 20;

    /**
     * How many values one call reads in all. A graph whose objects link back
     * to each other is walked again along every path through it, so within the
     * depth ceiling alone the work still grows as branches to the power of the
     * depth, until memory runs out, which is an uncatchable fatal too. Every
     * field that is sanitized here is held to 50 KB or less afterwards, which
     * this many values rarely fit.
     */
    private const int MAX_VALUES = 20_000;

    /**
     * Sanitize data for serialization by removing closures and non-serializable
     * values.
     *
     * At most {@see MAX_VALUES} values are read, $data itself and every array
     * and object in it included. An array that is being read when they run out
     * keeps what it has, gets one marker in place of its next value and loses
     * the rest. An object that is not opened yet is replaced by the marker.
     *
     * A trace in what a throwable turns into has no arguments in it, see
     * {@see TraceText}. $scrubText is then called with every string of it. The
     * text of one holds its message, where a secret stands in the middle of a
     * sentence or a statement, and once it is a string like any other nothing
     * says so.
     *
     * @param  (callable(string): string)|null  $scrubText
     */
    public static function sanitizeForSerialization(mixed $data, ?callable $scrubText = null): mixed
    {
        $valuesLeft = self::MAX_VALUES - 1;

        return self::sanitize($data, 0, $valuesLeft, $scrubText);
    }

    /**
     * One value, which the caller has already taken off $valuesLeft.
     *
     * @param  (callable(string): string)|null  $scrubText
     */
    private static function sanitize(mixed $data, int $depth, int &$valuesLeft, ?callable $scrubText): mixed
    {
        if ($depth >= self::MAX_DEPTH) {
            return self::MAX_DEPTH_MARKER;
        }

        if (is_array($data)) {
            return self::sanitizeArray($data, $depth, $valuesLeft, $scrubText);
        }

        if (is_object($data)) {
            $sanitized = self::sanitizeObject($data, $depth, $valuesLeft, $scrubText);

            if (! $data instanceof Throwable) {
                return $sanitized;
            }

            return self::mapStrings(self::withoutFrameArguments($sanitized), static function (string $text) use ($data, $scrubText): string {
                // Its message can hold the text of another exception.
                $text = TraceText::withoutArguments(TraceText::withoutArgumentsOf($data, $text));

                return $scrubText === null ? $text : $scrubText($text);
            });
        }

        // For resources and other non-serializable types.
        if (is_resource($data)) {
            return '[Resource: '.get_resource_type($data).']';
        }

        // A closed handle is no resource to is_resource(), and one that is
        // passed through makes JSON refuse everything around it.
        if (gettype($data) === 'resource (closed)') {
            return '[Resource: closed]';
        }

        if (is_float($data) && ! is_finite($data)) {
            return self::spellNonFinite($data);
        }

        // Return primitive values as-is.
        return $data;
    }

    /**
     * The plain values of an array are read before anything nested in it is
     * opened, so a list that uses up the values left does not cost the figures
     * beside it: a sale with a very long product list keeps its product count.
     *
     * @param  array<array-key, mixed>  $data
     * @param  (callable(string): string)|null  $scrubText
     * @return array<array-key, mixed>
     */
    private static function sanitizeArray(array $data, int $depth, int &$valuesLeft, ?callable $scrubText): array
    {
        $sanitized = [];
        $nestedKeys = [];

        foreach ($data as $key => $value) {
            if ($valuesLeft === 0) {
                $sanitized[$key] = self::MAX_VALUES_MARKER;

                break;
            }

            $valuesLeft--;

            if (is_array($value) || is_object($value)) {
                // Holds the key's place until the value is opened below.
                $sanitized[$key] = null;
                $nestedKeys[] = $key;

                continue;
            }

            $sanitized[$key] = self::sanitize($value, $depth + 1, $valuesLeft, $scrubText);
        }

        foreach ($nestedKeys as $key) {
            $sanitized[$key] = self::sanitize($data[$key], $depth + 1, $valuesLeft, $scrubText);
        }

        return $sanitized;
    }

    /**
     * @param  (callable(string): string)|null  $scrubText
     */
    private static function sanitizeObject(object $data, int $depth, int &$valuesLeft, ?callable $scrubText): mixed
    {
        if ($data instanceof Closure) {
            return '[Closure]';
        }

        // Try to convert objects to arrays, but catch any serialization issues.
        try {
            // Before jsonSerialize(), which a date library writes in its own way.
            if ($data instanceof DateTimeInterface) {
                return $data->format(DateTimeInterface::ATOM);
            }

            // For objects that implement JsonSerializable.
            if (method_exists($data, 'jsonSerialize')) {
                return $valuesLeft === 0
                    ? self::MAX_VALUES_MARKER
                    : self::sanitize($data->jsonSerialize(), $depth + 1, $valuesLeft, $scrubText);
            }

            // Before toArray(), which on an enum is often a static list of its cases.
            if ($data instanceof UnitEnum) {
                return $data instanceof BackedEnum ? $data->value : $data->name;
            }

            // For objects that implement toArray.
            if (method_exists($data, 'toArray')) {
                return $valuesLeft === 0
                    ? self::MAX_VALUES_MARKER
                    : self::sanitize($data->toArray(), $depth + 1, $valuesLeft, $scrubText);
            }

            // For other objects, try to convert to string or return class name.
            if (method_exists($data, '__toString')) {
                return (string) $data;
            }

            if ($data instanceof stdClass) {
                return self::sanitizeArray(get_object_vars($data), $depth, $valuesLeft, $scrubText);
            }

            return '[Object: '.$data::class.']';
        } catch (Throwable) {
            return '[Object: '.$data::class.' - serialization failed]';
        }
    }

    /**
     * $data, what a throwable turned into, without the arguments in the frames
     * its class took from `getTrace()`.
     */
    private static function withoutFrameArguments(mixed $data): mixed
    {
        if (! is_array($data)) {
            return $data;
        }

        if (isset($data['function'])) {
            unset($data['args']);
        }

        return array_map(self::withoutFrameArguments(...), $data);
    }

    /**
     * @param  callable(string): string  $map
     */
    private static function mapStrings(mixed $data, callable $map): mixed
    {
        if (is_array($data)) {
            return array_map(static fn (mixed $value): mixed => self::mapStrings($value, $map), $data);
        }

        return is_string($data) ? $map($data) : $data;
    }

    /**
     * Spelled out rather than cast: PHP 8.5 warns when NAN is cast to a string,
     * and a host that turns warnings into exceptions would lose the item to it.
     */
    private static function spellNonFinite(float $value): string
    {
        if (is_nan($value)) {
            return 'NAN';
        }

        return $value > 0 ? 'INF' : '-INF';
    }
}
