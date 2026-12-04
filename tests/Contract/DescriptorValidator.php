<?php

declare(strict_types=1);

namespace Ranetrace\Php\Tests\Contract;

use Ranetrace\Php\Contract\WireContract;
use UnexpectedValueException;

/**
 * Checks a fixture example against the field descriptors in the same fixture.
 *
 * This lives in the test suite rather than in `src/` on purpose. It answers one
 * question, "is this artifact internally consistent", and nothing on a capture
 * or transport path ever asks it. Shipping it would put a second validator in
 * the package's public surface that the package itself never calls, and the
 * first time it disagreed with the backend's Laravel validator, someone would
 * have to decide which one was the contract. The JSON fixtures are the contract;
 * this is a lint over them.
 *
 * The vocabulary it understands is the one the fixtures use: `required`, `type`
 * (string, integer, number, boolean, array, date), `max`, `min`, `size`, `enum`,
 * `pattern` and `keys`, with Laravel dot syntax (including `*` wildcards) for nested
 * rules. `max`, `min` and `size` follow Laravel's sizing rules: a number is
 * compared by value, an array by count, a string by character length.
 *
 * A `type` may also be a list of those names, for a field that takes any one of
 * them (`["integer", "string"]`). In such a union the bounds describe the string
 * member only, because that is the one the backend limits.
 *
 * `keys` lists the only keys an array may carry, Laravel's `array:id,email`: a
 * key outside it, including a list's numeric index, breaks the rule.
 *
 * `max_depth` and `max_json_bytes` bound a free-shape array the way the
 * backend's custom rules do: how many levels it nests, where a flat `{"a": 1}`
 * is one and an empty array counts as a level of its own, and how many bytes
 * it takes JSON-encoded.
 *
 * Four more describe the error item's structured frames, which the backend
 * checks with rules of its own:
 *
 * - `present`: the key must be there, though it may be null (Laravel's
 *   `present`).
 * - `increasing`, on a list of objects, names a key whose integer values must
 *   be distinct and strictly increasing down the list.
 * - `null_with` names a sibling key: this field is null exactly when that one
 *   is, a missing key counting as null.
 * - `null_when_true` names a sibling key: when that sibling is `true`, this
 *   field must be null.
 *
 * Nested rules reach any depth through `*`, so `previous.*.frames.*.source.lines.*`
 * judges every line of every frame of every previous exception.
 */
final class DescriptorValidator
{
    /**
     * Every way an example breaks its own spec, as human-readable strings. An
     * empty list means the example is valid.
     *
     * @param  array<string, mixed>  $fields  The fixture's `fields` map.
     * @param  array<string, mixed>  $item  The example item.
     * @param  bool  $strictFields  Whether a key outside the spec rejects the item.
     * @return list<string>
     */
    public static function violations(array $fields, array $item, bool $strictFields = false): array
    {
        $violations = [];

        if ($strictFields) {
            $allowed = self::topLevelKeys($fields);

            foreach (array_keys($item) as $key) {
                if (! in_array((string) $key, $allowed, true)) {
                    $violations[] = "unexpected field '{$key}' (the endpoint allow-lists its field set)";
                }
            }
        }

        foreach ($fields as $rule => $descriptor) {
            if (! is_array($descriptor)) {
                continue;
            }

            foreach (self::resolve($item, explode('.', (string) $rule), '') as $resolved) {
                $violations = array_merge($violations, self::check($descriptor, $resolved));
            }
        }

        return $violations;
    }

    /**
     * Every way an item breaks the field spec of its type, a key outside the
     * spec included exactly when the fixture sets `strict_fields`.
     *
     * @param  array<string, mixed>  $item
     * @return list<string>
     */
    public static function violationsOf(string $type, array $item): array
    {
        $spec = WireContract::item($type);

        return self::violations($spec['fields'], $item, self::isStrict($type, $spec));
    }

    /**
     * What a fixture says of an extra key. A fixture that does not say is not
     * read as tolerant: it would then be held and documented as an endpoint
     * that drops the key, on no evidence.
     *
     * @param  array<string, mixed>  $fixture
     *
     * @throws UnexpectedValueException When `strict_fields` is not true or false.
     */
    public static function isStrict(string $name, array $fixture): bool
    {
        if (! is_bool($fixture['strict_fields'] ?? null)) {
            throw new UnexpectedValueException("The {$name} fixture does not say `strict_fields` as true or false.");
        }

        return $fixture['strict_fields'];
    }

    /**
     * Every way an item an SDK emitter built breaks the field spec of its
     * type, a key outside the spec always included.
     *
     * Stricter than {@see violationsOf()} wherever the fixture's
     * `strict_fields` is false: such an endpoint drops a key it has no rule
     * for, so the extra key would cost nothing on the wire. It is held out of
     * what the SDK sends all the same, because the SDK alone builds these
     * items and every key in one should be a key somebody decided to send.
     *
     * @param  array<string, mixed>  $item
     * @return list<string>
     */
    public static function violationsOfEmitted(string $type, array $item): array
    {
        return self::violations(WireContract::item($type)['fields'], $item, true);
    }

    /**
     * The rule keys that name a top-level field, so nested and wildcard rules do
     * not widen the allow-list.
     *
     * @param  array<string, mixed>  $fields
     * @return list<string>
     */
    public static function topLevelKeys(array $fields): array
    {
        $keys = [];

        foreach (array_keys($fields) as $rule) {
            if (! str_contains((string) $rule, '.')) {
                $keys[] = (string) $rule;
            }
        }

        return $keys;
    }

    /**
     * Walk one dot rule into the example, yielding every position it names.
     *
     * A rule only ever judges its own leaf. An absent, null or non-traversable
     * ancestor yields nothing rather than a violation, which is what Laravel
     * does too: `breadcrumbs.*.timestamp` is required for every breadcrumb that
     * is there, and says nothing at all when `breadcrumbs` is absent. The
     * ancestor's own descriptor is what judges the ancestor.
     *
     * @param  list<string>  $segments
     * @param  array<array-key, mixed>  $parent  The array holding $value, for the sibling rules.
     * @return list<array{path: string, exists: bool, value: mixed, parent: array<array-key, mixed>}>
     */
    private static function resolve(mixed $value, array $segments, string $path, array $parent = []): array
    {
        if ($segments === []) {
            return [['path' => $path, 'exists' => true, 'value' => $value, 'parent' => $parent]];
        }

        if (! is_array($value)) {
            return [];
        }

        $segment = array_shift($segments);

        if ($segment === '*') {
            $resolved = [];

            foreach ($value as $key => $child) {
                $resolved = array_merge($resolved, self::resolve($child, $segments, self::join($path, (string) $key), $value));
            }

            return $resolved;
        }

        $childPath = self::join($path, $segment);

        if (! array_key_exists($segment, $value)) {
            return $segments === [] ? [['path' => $childPath, 'exists' => false, 'value' => null, 'parent' => $value]] : [];
        }

        return self::resolve($value[$segment], $segments, $childPath, $value);
    }

    private static function join(string $path, string $segment): string
    {
        return $path === '' ? $segment : $path.'.'.$segment;
    }

    /**
     * @param  array<string, mixed>  $descriptor
     * @param  array{path: string, exists: bool, value: mixed, parent: array<array-key, mixed>}  $resolved
     * @return list<string>
     */
    private static function check(array $descriptor, array $resolved): array
    {
        $path = $resolved['path'];
        $required = ($descriptor['required'] ?? false) === true;
        $violations = self::checkSiblings($descriptor, $resolved);

        if (! $resolved['exists'] && ($descriptor['present'] ?? false) === true) {
            $violations[] = "'{$path}' must be present";
        }

        if (! $resolved['exists'] || $resolved['value'] === null) {
            return $required ? [...$violations, "'{$path}' is required and must not be null"] : $violations;
        }

        $value = $resolved['value'];

        $types = self::declaredTypes($descriptor);
        $type = null;

        foreach ($types as $candidate) {
            if (self::matchesType($value, $candidate)) {
                $type = $candidate;

                break;
            }
        }

        if ($types !== [] && $type === null) {
            return ["'{$path}' must be of type ".implode(' or ', $types).', got '.get_debug_type($value)];
        }

        $bounded = count($types) < 2 || $type === 'string';

        [$size, $unit] = self::measure($value, $type);

        foreach (['max', 'min', 'size'] as $bound) {
            if (! $bounded || ! isset($descriptor[$bound]) || ! is_numeric($descriptor[$bound])) {
                continue;
            }

            $limit = (float) $descriptor[$bound];

            $broken = match ($bound) {
                'max' => $size > $limit,
                'min' => $size < $limit,
                default => $size !== $limit,
            };

            if ($broken) {
                $violations[] = "'{$path}' breaks {$bound} {$descriptor[$bound]}: {$size} {$unit}";
            }
        }

        if (isset($descriptor['keys']) && is_array($descriptor['keys']) && is_array($value)) {
            $unknown = array_diff(array_map(strval(...), array_keys($value)), $descriptor['keys']);

            if ($unknown !== []) {
                $violations[] = "'{$path}' carries keys outside ".implode(', ', $descriptor['keys']).': '.implode(', ', $unknown);
            }
        }

        if (isset($descriptor['max_depth']) && is_int($descriptor['max_depth']) && is_array($value)
            && self::depth($value) > $descriptor['max_depth']) {
            $violations[] = "'{$path}' breaks max_depth {$descriptor['max_depth']}: ".self::depth($value).' levels';
        }

        if (isset($descriptor['max_json_bytes']) && is_int($descriptor['max_json_bytes']) && is_array($value)) {
            $bytes = mb_strlen((string) json_encode($value), '8bit');

            if ($bytes > $descriptor['max_json_bytes']) {
                $violations[] = "'{$path}' breaks max_json_bytes {$descriptor['max_json_bytes']}: {$bytes} bytes";
            }
        }

        if (isset($descriptor['enum']) && is_array($descriptor['enum']) && ! in_array($value, $descriptor['enum'], true)) {
            $violations[] = "'{$path}' is not one of ".implode(', ', array_map(strval(...), $descriptor['enum']));
        }

        if (isset($descriptor['increasing']) && is_string($descriptor['increasing']) && is_array($value)) {
            $violations = array_merge($violations, self::checkIncreasing($path, $descriptor['increasing'], $value));
        }

        if (isset($descriptor['pattern']) && is_string($descriptor['pattern']) && is_string($value)
            && preg_match($descriptor['pattern'], $value) !== 1) {
            $violations[] = "'{$path}' does not match {$descriptor['pattern']}";
        }

        return $violations;
    }

    /**
     * The rules that judge a field against a sibling: `null_with` and
     * `null_when_true`. A missing field or sibling counts as null.
     *
     * @param  array<string, mixed>  $descriptor
     * @param  array{path: string, exists: bool, value: mixed, parent: array<array-key, mixed>}  $resolved
     * @return list<string>
     */
    private static function checkSiblings(array $descriptor, array $resolved): array
    {
        $path = $resolved['path'];
        $isNull = ! $resolved['exists'] || $resolved['value'] === null;
        $violations = [];

        if (isset($descriptor['null_with']) && is_string($descriptor['null_with'])) {
            $sibling = $descriptor['null_with'];
            $siblingIsNull = ($resolved['parent'][$sibling] ?? null) === null;

            if ($isNull !== $siblingIsNull) {
                $violations[] = "'{$path}' must be null exactly when '{$sibling}' is null";
            }
        }

        if (isset($descriptor['null_when_true']) && is_string($descriptor['null_when_true'])
            && ($resolved['parent'][$descriptor['null_when_true']] ?? null) === true && ! $isNull) {
            $violations[] = "'{$path}' must be null when '{$descriptor['null_when_true']}' is true";
        }

        return $violations;
    }

    /**
     * Every way a list's `$key` values fail to be integers that strictly
     * increase.
     *
     * @param  array<array-key, mixed>  $value
     * @return list<string>
     */
    private static function checkIncreasing(string $path, string $key, array $value): array
    {
        $previous = null;

        foreach ($value as $position => $entry) {
            $current = is_array($entry) ? ($entry[$key] ?? null) : null;

            if (! is_int($current)) {
                return ["'{$path}.{$position}.{$key}' must be an integer for the list to be ordered by it"];
            }

            if ($previous !== null && $current <= $previous) {
                return ["'{$path}' must have strictly increasing '{$key}' values: {$current} follows {$previous}"];
            }

            $previous = $current;
        }

        return [];
    }

    /**
     * How many levels an array nests: one for the array itself, plus the
     * deepest of its children.
     *
     * @param  array<array-key, mixed>  $value
     */
    private static function depth(array $value): int
    {
        $deepest = 0;

        foreach ($value as $child) {
            if (is_array($child)) {
                $deepest = max($deepest, self::depth($child));
            }
        }

        return 1 + $deepest;
    }

    /**
     * The type names a descriptor declares: none, one, or the members of a union.
     *
     * @param  array<string, mixed>  $descriptor
     * @return list<string>
     */
    private static function declaredTypes(array $descriptor): array
    {
        $type = $descriptor['type'] ?? null;

        if (is_string($type)) {
            return [$type];
        }

        return is_array($type) ? array_values(array_filter($type, is_string(...))) : [];
    }

    private static function matchesType(mixed $value, string $type): bool
    {
        return match ($type) {
            'string' => is_string($value),
            'integer' => is_int($value),
            'number' => is_int($value) || is_float($value),
            'boolean' => is_bool($value),
            'array' => is_array($value),
            'date' => is_string($value) && strtotime($value) !== false,
            default => true,
        };
    }

    /**
     * The number Laravel's max/min/size rules compare against, and what it
     * counts, for the failure message.
     *
     * @return array{0: float, 1: string}
     */
    private static function measure(mixed $value, ?string $type): array
    {
        if ($type === 'integer' || $type === 'number' || (($type === null || $type === 'date') && (is_int($value) || is_float($value)))) {
            return [is_numeric($value) ? (float) $value : 0.0, 'value'];
        }

        if (is_array($value)) {
            return [(float) count($value), 'items'];
        }

        return [(float) mb_strlen(is_scalar($value) ? (string) $value : ''), 'characters'];
    }
}
