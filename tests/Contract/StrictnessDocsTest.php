<?php

declare(strict_types=1);

use Ranetrace\Php\Contract\WireContract;
use Ranetrace\Php\Tests\Contract\DescriptorValidator;

/*
 * `CLAUDE.md` and `AGENTS.md` each say which requests the API refuses for an
 * extra key and which it stores with the key dropped. The fixtures hold the
 * answer as `strict_fields`, per item type and for the heartbeat. These hold
 * each file to the fixtures.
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
    $fixtures = ['heartbeat' => WireContract::heartbeat()];

    foreach (WireContract::describedItemTypes() as $type) {
        $fixtures[$type] = WireContract::item($type);
    }

    $names = [];

    foreach ($fixtures as $key => $fixture) {
        if (DescriptorValidator::isStrict($key, $fixture) === $strict) {
            $names[] = STRICTNESS_DOC_NAMES[$key];
        }
    }

    sort($names);

    return $names;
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
 * The names of STRICTNESS_DOC_NAMES that $sentence mentions, the words of a
 * name split by any whitespace, so a line wrap inside one still reads.
 *
 * @return list<string>
 */
function requestsNamedIn(string $sentence): array
{
    $names = array_values(array_filter(
        STRICTNESS_DOC_NAMES,
        // "errors" alone, not the one inside "JavaScript errors".
        static fn (string $name): bool => preg_match('/(?<!JavaScript\s)\b'.str_replace(' ', '\s+', preg_quote($name, '/')).'\b/', $sentence) === 1,
    ));

    sort($names);

    return $names;
}

test('every fixture has the name the two files call it by', function (): void {
    expect(array_keys(STRICTNESS_DOC_NAMES))->toEqualCanonicalizing(['heartbeat', ...WireContract::describedItemTypes()]);
});

test('a name is read across a line wrap', function (string $sentence, array $names): void {
    expect(requestsNamedIn($sentence))->toBe($names);
})->with([
    'on one line' => ['The JavaScript errors and page visits endpoints drop it.', ['JavaScript errors', 'page visits']],
    'wrapped inside a name' => ["The JavaScript\nerrors and page\nvisits endpoints drop it.", ['JavaScript errors', 'page visits']],
    'errors alone' => ['The errors endpoint refuses it.', ['errors']],
]);

test('CLAUDE.md names the requests that refuse an extra key and the ones that drop it as the fixtures do', function (): void {
    expect(requestsNamedIn(strictnessDocSentence('CLAUDE.md', '(`strict_fields: true`)')))->toBe(requestsDocumentedAs(true))
        ->and(requestsNamedIn(strictnessDocSentence('CLAUDE.md', '(`strict_fields: false`)')))->toBe(requestsDocumentedAs(false));
});

test('AGENTS.md names the requests that refuse an extra key and the ones that drop it as the fixtures do', function (): void {
    expect(requestsNamedIn(strictnessDocSentence('AGENTS.md', 'An extra key refuses')))->toBe(requestsDocumentedAs(true))
        ->and(requestsNamedIn(strictnessDocSentence('AGENTS.md', 'An extra key is dropped')))->toBe(requestsDocumentedAs(false));
});
