<?php

declare(strict_types=1);

use Ranetrace\Php\Contract\WireContract;

/*
 * `CLAUDE.md` and `AGENTS.md` each say which requests the API refuses for an
 * extra key and which it stores with the key dropped. The fixtures hold the
 * answer as `strict_fields`, per item type and for the heartbeat, and the two
 * files said something else once. These hold each file to the fixtures.
 */

/**
 * How the two files name a request, by the key of its fixture.
 */
const STRICTNESS_DOC_NAMES = [
    'errors' => 'errors',
    'events' => 'events',
    'logs' => 'logs',
    'javascript_errors' => 'JavaScript errors',
    'page_visits' => 'page visits',
    'heartbeat' => 'heartbeat',
];

/**
 * The names of the requests whose fixture has `strict_fields` set to $strict.
 *
 * @return list<string>
 */
function requestsDocumentedAs(bool $strict): array
{
    $fixtures = ['heartbeat' => json_decode((string) file_get_contents(dirname(__DIR__, 2).'/contract/heartbeat.json'), true, 512, JSON_THROW_ON_ERROR)];

    foreach (WireContract::itemTypes() as $type) {
        $fixtures[$type] = WireContract::item($type);
    }

    $fixtures['page_visits'] = json_decode((string) file_get_contents(dirname(__DIR__, 2).'/contract/items/page_visits.json'), true, 512, JSON_THROW_ON_ERROR);

    $names = [];

    foreach ($fixtures as $key => $fixture) {
        if (fixtureIsStrict($key, $fixture) === $strict) {
            $names[] = STRICTNESS_DOC_NAMES[$key];
        }
    }

    sort($names);

    return $names;
}

/**
 * What a fixture says of an extra key. A fixture that does not say is not
 * read as tolerant: it would then be documented as an endpoint that drops the
 * key, on no evidence.
 *
 * @param  array<string, mixed>  $fixture
 */
function fixtureIsStrict(string $key, array $fixture): bool
{
    if (! is_bool($fixture['strict_fields'] ?? null)) {
        throw new UnexpectedValueException("The {$key} fixture does not say `strict_fields` as true or false.");
    }

    return $fixture['strict_fields'];
}

/**
 * The one sentence of $file that holds $marker.
 */
function strictnessDocSentence(string $file, string $marker): string
{
    $sentences = array_values(array_filter(
        preg_split('/(?<=\.)\s+/', (string) file_get_contents(dirname(__DIR__, 2).'/'.$file)) ?: [],
        static fn (string $sentence): bool => str_contains($sentence, $marker),
    ));

    expect($sentences)->toHaveCount(1, "{$file} should hold exactly one sentence with: {$marker}");

    return $sentences[0];
}

/**
 * The names of STRICTNESS_DOC_NAMES that $sentence mentions.
 *
 * @return list<string>
 */
function requestsNamedIn(string $sentence): array
{
    $names = array_values(array_filter(
        STRICTNESS_DOC_NAMES,
        // "errors" alone, not the one inside "JavaScript errors".
        static fn (string $name): bool => preg_match('/(?<!JavaScript )\b'.preg_quote($name, '/').'\b/', $sentence) === 1,
    ));

    sort($names);

    return $names;
}

test('every fixture says whether it is strict, so the lists below are complete', function (): void {
    expect([...requestsDocumentedAs(true), ...requestsDocumentedAs(false)])->toHaveCount(count(STRICTNESS_DOC_NAMES));
});

test('a fixture that does not say whether it is strict is refused, not read as tolerant', function (array $fixture): void {
    expect(fn (): bool => fixtureIsStrict('events', $fixture))->toThrow(UnexpectedValueException::class);
})->with([
    'no key' => [['fields' => []]],
    'null' => [['strict_fields' => null]],
    'a word' => [['strict_fields' => 'yes']],
]);

test('CLAUDE.md names the requests that refuse an extra key and the ones that drop it as the fixtures do', function (): void {
    expect(requestsNamedIn(strictnessDocSentence('CLAUDE.md', '(`strict_fields: true`)')))->toBe(requestsDocumentedAs(true))
        ->and(requestsNamedIn(strictnessDocSentence('CLAUDE.md', '(`strict_fields: false`)')))->toBe(requestsDocumentedAs(false));
});

test('AGENTS.md names the requests that refuse an extra key and the ones that drop it as the fixtures do', function (): void {
    expect(requestsNamedIn(strictnessDocSentence('AGENTS.md', 'An extra key refuses')))->toBe(requestsDocumentedAs(true))
        ->and(requestsNamedIn(strictnessDocSentence('AGENTS.md', 'An extra key is dropped')))->toBe(requestsDocumentedAs(false));
});
