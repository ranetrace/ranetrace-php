<?php

declare(strict_types=1);

use Ranetrace\Php\Errors\ErrorItemShedder;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\ItemByteBudget;
use Ranetrace\Php\Support\PayloadSizer;
use Ranetrace\Php\Support\StringLimit;

/**
 * The budget is the last thing that touches an item before the buffer, and the
 * only place the drop decision is made, so the policy is tested here in full.
 * The capture-path tests next door assert that each of the four handoffs runs
 * it, not that the policy is right.
 */
function itemBudget(string $directory): ItemByteBudget
{
    return new ItemByteBudget(new InternalLogger(testConfig([
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => true, 'level' => 'debug'],
    ])));
}

/**
 * An item comfortably over the per-item budget, built from string fields that
 * are each over the per-field budget, so shrinking them can bring it back
 * inside.
 *
 * @return array<string, mixed>
 */
function shrinkableItem(): array
{
    return [
        'message' => str_repeat('m', 40_000),
        'stack' => str_repeat('s', 40_000),
        'channel' => 'app',
    ];
}

/**
 * `$count` frames in app code, each carrying a source of eleven
 * `$sourceLineLength`-character lines.
 *
 * @return list<array<string, mixed>>
 */
function budgetFrames(int $count, int $sourceLineLength): array
{
    $source = ['start_line' => 1, 'lines' => array_fill(0, 11, str_repeat('s', $sourceLineLength))];

    return array_map(static fn (int $index): array => [
        'index' => $index,
        'file' => "app/Services/Service{$index}.php",
        'line' => 10 + $index,
        'class' => "App\\Services\\Service{$index}",
        'function' => 'handle',
        'type' => '->',
        'is_vendor' => false,
        'source' => $source,
    ], range(0, $count - 1));
}

/**
 * An error item with twenty frames and one previous exception of twenty frames
 * of its own, every frame and the previous exception's throw site carrying a
 * source of eleven `$sourceLineLength`-character lines. It has no `context`.
 *
 * @return array<string, mixed>
 */
function budgetErrorItem(int $sourceLineLength, string $message = 'boom', string $trace = 'trace'): array
{
    $source = ['start_line' => 1, 'lines' => array_fill(0, 11, str_repeat('s', $sourceLineLength))];

    return [
        'message' => $message,
        'file' => 'app/Services/Service0.php',
        'line' => 10,
        'type' => 'RuntimeException',
        'trace' => $trace,
        'frames' => budgetFrames(20, $sourceLineLength),
        'frames_omitted' => 0,
        'previous' => [[
            'type' => 'LogicException',
            'message' => 'inner',
            'file' => 'app/Services/Service1.php',
            'line' => 11,
            'source' => $source,
            'frames' => budgetFrames(20, $sourceLineLength),
            'frames_omitted' => 0,
        ]],
    ];
}

/**
 * The value as the budget cuts a string over the field budget.
 */
function budgetFieldCut(string $value): string
{
    return mb_strcut($value, 0, ItemByteBudget::MAX_ITEM_FIELD_BYTES, encoding: 'UTF-8').StringLimit::SUFFIX;
}

/**
 * Eleven source lines, each starting with its line number and padded to
 * `$length` characters with a character outside ASCII: two bytes in UTF-8,
 * six once JSON escapes it.
 *
 * @return list<string>
 */
function throwSiteLines(int $length): array
{
    return array_map(static fn (int $line): string => mb_str_pad("line {$line} ", $length, 'ж', encoding: 'UTF-8'), range(1, 11));
}

/**
 * An error item with no frames whose throw-site source keeps it over budget
 * once its message is cut: eleven lines of 1,000 characters outside ASCII are
 * about 66 KB as JSON, and the cut message is about 24 KB more.
 *
 * @return array<string, mixed>
 */
function throwSiteItem(string $context, mixed $highlightLine): array
{
    return [
        'message' => str_repeat('ж', 5_000),
        'file' => 'resources/views/orders/show.blade.php',
        'line' => 6,
        'type' => 'ErrorException',
        'trace' => 'trace',
        'context' => $context,
        'highlight_line' => $highlightLine,
        'frames' => [],
        'frames_omitted' => 0,
        'previous' => null,
    ];
}

test('an item within the budget is returned byte for byte', function (): void {
    $directory = tempDirectory();
    $item = ['message' => 'Payment gateway timed out', 'context' => ['order' => 42]];

    expect(itemBudget($directory)->cap('logs', $item))->toBe($item)
        ->and(internalLogContents($directory))->toBe('');
});

test('an oversize string field is cut to the field budget and marked with the truncation suffix', function (): void {
    $directory = tempDirectory();

    $item = itemBudget($directory)->cap('logs', shrinkableItem());

    expect($item)->not->toBeNull()
        ->and($item['message'])->toBe(str_repeat('m', ItemByteBudget::MAX_ITEM_FIELD_BYTES).'... (truncated)')
        ->and($item['stack'])->toBe(str_repeat('s', ItemByteBudget::MAX_ITEM_FIELD_BYTES).'... (truncated)')
        ->and(mb_strlen((string) json_encode($item), '8bit'))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);
});

test('a shrunk item keeps its exact key set, because the API matches field sets strictly', function (): void {
    $item = itemBudget(tempDirectory())->cap('logs', shrinkableItem());

    expect(array_keys((array) $item))->toBe(['message', 'stack', 'channel']);
});

test('a field within the per-field budget is left alone when the item is shrunk', function (): void {
    $item = itemBudget(tempDirectory())->cap('logs', shrinkableItem());

    expect($item['channel'])->toBe('app');
});

test('an oversize array field is replaced wholesale rather than cut mid structure', function (): void {
    $item = itemBudget(tempDirectory())->cap('logs', [
        'message' => 'boom',
        'context' => ['blob' => str_repeat('c', 80_000)],
    ]);

    expect($item['context'])->toBe(['_truncated' => 'Field exceeded the per-item budget and was removed'])
        ->and(json_decode((string) json_encode($item), true))->toBeArray();
});

test('a shrunk item is recorded in the internal log', function (): void {
    $directory = tempDirectory();

    itemBudget($directory)->cap('logs', shrinkableItem());

    expect(internalLogContents($directory))
        ->toContain('Captured item exceeded the per-item byte budget and was shrunk')
        ->toContain('"type":"logs"')
        ->toContain('"max_bytes":71680');
});

test('an irreducibly oversize item is dropped instead of buffered', function (): void {
    $directory = tempDirectory();

    // Twenty fields, each comfortably under the per-field budget, so nothing is
    // shrinkable and the item is still 100 KB after the pass.
    $item = [];

    for ($field = 0; $field < 20; $field++) {
        $item['field_'.$field] = str_repeat('x', 5_000);
    }

    expect(itemBudget($directory)->cap('errors', $item))->toBeNull()
        ->and(internalLogContents($directory))
        ->toContain('Captured item exceeded the per-item byte budget and was dropped')
        ->toContain('"type":"errors"')
        ->not->toContain('was shrunk');
});

test('multibyte strings are measured and cut by bytes, and stay valid UTF-8', function (): void {
    // Ten thousand three-byte characters: 10,000 characters is within every
    // per-field character cap the capture paths apply, and 30,000 bytes is not.
    // This is the case a character cap cannot see and the byte budget can.
    $item = itemBudget(tempDirectory())->cap('logs', [
        'message' => str_repeat('→', 30_000),
        'stack' => str_repeat('→', 30_000),
    ]);

    expect(mb_check_encoding($item['message'], 'UTF-8'))->toBeTrue()
        ->and(mb_strlen($item['message'], '8bit'))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_FIELD_BYTES + 15)
        ->and(json_encode($item))->not->toBeFalse();
});

test('an item JSON cannot encode counts as over budget, so its unencodable array field is marked and the rest kept', function (): void {
    $directory = tempDirectory();

    $item = itemBudget($directory)->cap('logs', [
        'message' => 'Ratio computed',
        'context' => ['ratio' => INF],
        'channel' => 'app',
    ]);

    expect($item)->toBe([
        'message' => 'Ratio computed',
        'context' => ['_truncated' => PayloadSizer::UNENCODABLE_REASON],
        'channel' => 'app',
    ])
        ->and(json_encode($item))->not->toBeFalse()
        ->and(internalLogContents($directory))
        ->toContain('Captured item could not be encoded as JSON and a field was removed')
        ->toContain('"type":"logs"');
});

test('an item still unencodable after the shrink pass is dropped, never measured as zero bytes', function (): void {
    $directory = tempDirectory();

    expect(itemBudget($directory)->cap('javascript_errors', ['message' => 'boom', 'line' => NAN]))->toBeNull()
        ->and(internalLogContents($directory))
        ->toContain('Captured item could not be encoded as JSON and was dropped')
        ->toContain('"type":"javascript_errors"')
        ->not->toContain('byte budget');
});

test('a log item over budget has its oversize arrays replaced even when cutting its strings alone would bring it under', function (): void {
    $item = itemBudget(tempDirectory())->cap('logs', [
        'message' => str_repeat('m', 60_000),
        'context' => ['blob' => str_repeat('c', 20_000)],
        'channel' => 'app',
    ]);

    expect($item)->toBe([
        'message' => str_repeat('m', ItemByteBudget::MAX_ITEM_FIELD_BYTES).StringLimit::SUFFIX,
        'context' => ['_truncated' => 'Field exceeded the per-item budget and was removed'],
        'channel' => 'app',
    ]);
});

test('an error item over budget because of its long strings has them cut and keeps every frame and source', function (): void {
    $directory = tempDirectory();
    $item = budgetErrorItem(60, str_repeat('→', 10_000), str_repeat('t', 5_000));

    expect(PayloadSizer::encodedBytes($item))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_BYTES)
        ->and(PayloadSizer::encodedBytes(budgetErrorItem(60)))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);

    $capped = itemBudget($directory)->cap('errors', $item);

    expect($capped)->not->toBeNull()
        ->and($capped['message'])->toBe(budgetFieldCut($item['message']))
        ->and($capped['trace'])->toBe($item['trace'])
        ->and($capped['frames'])->toBe($item['frames'])
        ->and($capped['frames_omitted'])->toBe($item['frames_omitted'])
        ->and($capped['previous'])->toBe($item['previous'])
        ->and(PayloadSizer::encodedBytes($capped))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES)
        ->and(internalLogContents($directory))
        ->toContain('Captured item exceeded the per-item byte budget and was shrunk')
        ->toContain('"type":"errors"');
});

test('an error item still over budget once its strings are cut sheds frame sources as well', function (): void {
    $item = budgetErrorItem(200, str_repeat('→', 10_000), str_repeat('→', 5_000));
    $cut = [
        ...$item,
        'message' => budgetFieldCut($item['message']),
        'trace' => budgetFieldCut($item['trace']),
    ];

    expect(PayloadSizer::encodedBytes($cut))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_BYTES);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped)->toBe(ErrorItemShedder::shed($cut, ItemByteBudget::MAX_ITEM_BYTES))
        ->and(array_column($capped['frames'], 'index'))->toBe(range(0, 19))
        ->and($capped)->not->toBe($cut)
        ->and(PayloadSizer::encodedBytes($capped))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);
});

/**
 * `context` is the source around the line that threw, as one string, and
 * `highlight_line` points into it. Eleven lines of a compiled Blade view are
 * well over the field budget, and a cut from the end takes the failing line
 * with it. So it is not part of the first cut: a frame's source goes before
 * the throw site's does.
 */
test('an error item over budget keeps the source of its throw site whole and sheds a frame source for it', function (): void {
    $context = implode("\n", array_map(static fn (int $line): string => mb_str_pad("line {$line} ", 1_900, 'x', encoding: 'UTF-8'), range(1, 11)));
    $item = [
        'message' => 'Undefined variable $order',
        'file' => 'resources/views/orders/show.blade.php',
        'line' => 6,
        'type' => 'ErrorException',
        'trace' => 'trace',
        'context' => $context,
        'highlight_line' => 6,
        'frames' => budgetFrames(15, 290),
        'frames_omitted' => 0,
        'previous' => null,
    ];

    expect(PayloadSizer::encodedBytes($item))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_BYTES)
        ->and(mb_strlen($context, '8bit'))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_FIELD_BYTES);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped['context'])->toBe($context)
        ->and(explode("\n", $capped['context'])[$capped['highlight_line'] - 1])->toStartWith('line 6 ')
        ->and($capped)->toBe(ErrorItemShedder::shed($item, ItemByteBudget::MAX_ITEM_BYTES))
        ->and(array_filter(array_column($capped['frames'], 'source')))->toHaveCount(14)
        ->and(PayloadSizer::encodedBytes($capped))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);
});

/**
 * The other direction. `json_encode` writes a character outside ASCII as six
 * bytes, so eleven source lines of 2,000 Cyrillic or CJK characters are about
 * 130 KB on their own: no frame shed can pay for that. Shedding first would
 * give up every frame and still have to cut the source, so the source is cut
 * to the lines around the one that threw, and the frames are kept.
 */
test('an error item whose throw-site source is what does not fit has that source cut and keeps its frames', function (): void {
    $lines = throwSiteLines(2_000);
    $context = implode("\n", $lines);
    $item = [
        'message' => 'Undefined variable $order',
        'file' => 'resources/views/orders/show.blade.php',
        'line' => 6,
        'type' => 'ErrorException',
        'trace' => 'trace',
        'context' => $context,
        'highlight_line' => 6,
        'frames' => budgetFrames(30, 120),
        'frames_omitted' => 0,
        'previous' => null,
    ];

    expect(PayloadSizer::encodedBytes($context))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_BYTES)
        ->and(PayloadSizer::encodedBytes([...$item, 'context' => '']))->toBeLessThan(ItemByteBudget::MAX_ITEM_BYTES - 20_000);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped['frames'])->toBe($item['frames'])
        ->and($capped['frames_omitted'])->toBe(0)
        ->and($capped['context'])->toBe($lines[4]."\n".$lines[5]."\n")
        ->and($capped['highlight_line'])->toBe(2)
        ->and(PayloadSizer::encodedBytes($capped))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);
});

test('a throw-site source cut to fit keeps whole lines from both sides of the line that threw', function (): void {
    $lines = throwSiteLines(1_000);
    $item = throwSiteItem(implode("\n", $lines), 6);

    expect(PayloadSizer::encodedBytes([...$item, 'message' => budgetFieldCut($item['message'])]))
        ->toBeGreaterThan(ItemByteBudget::MAX_ITEM_BYTES);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped['context'])->toBe(implode("\n", array_slice($lines, 3, 4))."\n")
        ->and($capped['highlight_line'])->toBe(3)
        ->and(explode("\n", $capped['context'])[$capped['highlight_line'] - 1])->toBe($lines[5])
        ->and($capped['line'] - $capped['highlight_line'] + 1)->toBe(4)
        ->and(mb_strlen($capped['context'], '8bit'))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_FIELD_BYTES)
        ->and(PayloadSizer::encodedBytes($capped))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);
});

test('a throw-site source cut to fit takes its lines from one side when the line that threw is at an end', function (int $highlightLine, int $firstLine, int $lastLine, int $windowHighlightLine): void {
    $lines = throwSiteLines(1_000);

    $capped = itemBudget(tempDirectory())->cap('errors', throwSiteItem(implode("\n", $lines), $highlightLine));

    expect($capped['context'])->toBe(implode("\n", array_slice($lines, $firstLine - 1, $lastLine - $firstLine + 1)).($lastLine < 11 ? "\n" : ''))
        ->and($capped['highlight_line'])->toBe($windowHighlightLine)
        ->and(explode("\n", $capped['context'])[$windowHighlightLine - 1])->toBe($lines[$highlightLine - 1]);
})->with([
    'the first line' => [1, 1, 4, 1],
    'the last line' => [11, 8, 11, 4],
]);

test('a throw-site source cut to fit keeps taking lines from one side once the other has a line that does not fit', function (): void {
    $lines = throwSiteLines(1_000);
    $lines[4] = 'line 5 '.str_repeat('→', 3_000);

    $capped = itemBudget(tempDirectory())->cap('errors', throwSiteItem(implode("\n", $lines), 6));

    expect($capped['context'])->toBe(implode("\n", array_slice($lines, 5, 4))."\n")
        ->and($capped['highlight_line'])->toBe(1);
});

test('a line that threw too long for the field budget on its own is kept alone and cut', function (): void {
    $lines = throwSiteLines(1_000);
    $lines[5] = 'line 6 '.str_repeat('→', 3_000);

    $capped = itemBudget(tempDirectory())->cap('errors', throwSiteItem(implode("\n", $lines), 6));

    expect($capped['context'])->toBe(budgetFieldCut($lines[5]."\n"))
        ->and($capped['highlight_line'])->toBe(1);
});

test('a throw-site source whose highlight names none of its lines is cut from its end', function (mixed $highlightLine): void {
    $context = implode("\n", throwSiteLines(1_000));

    $capped = itemBudget(tempDirectory())->cap('errors', throwSiteItem($context, $highlightLine));

    expect($capped['context'])->toBe(budgetFieldCut($context))
        ->and($capped['highlight_line'])->toBe($highlightLine);
})->with([
    'null' => [null],
    'a numeric string' => ['6'],
    'zero' => [0],
    'past the last line' => [12],
]);

test('a throw-site source with no highlight is cut from its end, and the item gets no highlight', function (): void {
    $item = throwSiteItem(implode("\n", throwSiteLines(1_000)), 6);
    unset($item['highlight_line']);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped)->toBe([
        ...$item,
        'message' => budgetFieldCut($item['message']),
        'context' => budgetFieldCut($item['context']),
    ]);
});

/**
 * The throw-site source too large to keep and the frames too large as well:
 * the source is cut, and the frames then shed only as far as they have to.
 */
test('an error item still over budget with its throw-site source cut sheds from its frames what is left to shed', function (): void {
    $line = str_repeat('x', 1_999)."\n";
    $item = [
        ...budgetErrorItem(200),
        'context' => str_repeat($line, 40),
        'highlight_line' => 6,
    ];
    $cut = [...$item, 'context' => str_repeat($line, 4), 'highlight_line' => 3];

    expect(PayloadSizer::encodedBytes($cut))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_BYTES);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped)->toBe(ErrorItemShedder::shed($cut, ItemByteBudget::MAX_ITEM_BYTES))
        ->and(array_column($capped['frames'], 'index'))->toBe(range(0, 19))
        ->and(PayloadSizer::encodedBytes($capped))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);
});

test('an error item over budget only because of its frames is shrunk by the shedder alone', function (): void {
    $item = budgetErrorItem(200);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped)->toBe(ErrorItemShedder::shed($item, ItemByteBudget::MAX_ITEM_BYTES))
        ->and($capped)->not->toBe($item);
});

test('an error item JSON cannot encode has its long strings cut once', function (): void {
    $directory = tempDirectory();
    $item = [
        'message' => 'a'.str_repeat('→', 10_000),
        'file' => 'app/Services/Service0.php',
        'line' => 10,
        'type' => 'RuntimeException',
        'trace' => 'trace',
        'exception_context' => ['ratio' => INF],
        'frames' => [],
        'frames_omitted' => 0,
        'previous' => null,
    ];

    $capped = itemBudget($directory)->cap('errors', $item);

    expect($capped)->toBe([
        ...$item,
        'message' => budgetFieldCut($item['message']),
        'exception_context' => ['_truncated' => PayloadSizer::UNENCODABLE_REASON],
    ])
        ->and(internalLogContents($directory))->toContain('Captured item could not be encoded as JSON and a field was removed');
});

/**
 * The bytes JSON cannot encode sit past the cut of the message, so the cut
 * alone makes the item fit, and the throw-site source within it stays whole.
 */
test('an error item that fits once the bytes JSON cannot encode are cut away keeps its throw-site source whole', function (): void {
    $context = str_repeat(str_repeat('x', 999)."\n", 11);
    $item = [
        'message' => 'a'.str_repeat('→', 5_000)."\xFF",
        'file' => 'resources/views/orders/show.blade.php',
        'line' => 6,
        'type' => 'ErrorException',
        'trace' => 'trace',
        'context' => $context,
        'highlight_line' => 6,
        'frames' => [],
        'frames_omitted' => 0,
        'previous' => null,
    ];

    expect(PayloadSizer::encodedBytes($item))->toBeNull()
        ->and(mb_strlen($context, '8bit'))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_FIELD_BYTES);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped)->toBe([
        ...$item,
        'message' => budgetFieldCut($item['message']),
    ]);
});

/**
 * An error item JSON cannot encode is never returned early, so the generic
 * cut runs over it with its frames still in place. A `_truncated` marker
 * inside `frames` or `previous` is refused by the errors endpoint, which
 * would cost the whole error.
 */
test('an error item JSON cannot encode keeps its frames and previous exceptions out of the generic cut', function (): void {
    $item = [...budgetErrorItem(60), 'exception_context' => ['ratio' => INF]];

    expect(PayloadSizer::encodedBytes($item['frames']))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_FIELD_BYTES)
        ->and(PayloadSizer::encodedBytes($item['previous']))->toBeGreaterThan(ItemByteBudget::MAX_ITEM_FIELD_BYTES);

    $capped = itemBudget(tempDirectory())->cap('errors', $item);

    expect($capped)->toBe([...$item, 'exception_context' => ['_truncated' => PayloadSizer::UNENCODABLE_REASON]]);
});

/**
 * `$count` breadcrumbs, each named by its position and carrying `$dataBytes`
 * bytes of data.
 *
 * @return list<array{timestamp: string, category: string, message: string, data: array<string, string>}>
 */
function budgetBreadcrumbs(int $count, int $dataBytes, string $message = 'Fetch completed'): array
{
    return array_map(static fn (int $index): array => [
        'timestamp' => '2026-08-06T10:00:00.000Z',
        'category' => 'http',
        'message' => "{$message} {$index}",
        'data' => ['body' => str_repeat('b', $dataBytes)],
    ], range(1, $count));
}

/**
 * The API holds each breadcrumb to a timestamp, a category and a message, so
 * a marker in place of the list costs the whole error.
 */
test('breadcrumbs over the field budget lose the data of the oldest first and keep every breadcrumb', function (): void {
    $breadcrumbs = budgetBreadcrumbs(20, 4_000);

    $item = itemBudget(tempDirectory())->cap('javascript_errors', ['message' => 'boom', 'breadcrumbs' => $breadcrumbs]);

    expect(array_column($item['breadcrumbs'], 'message'))->toBe(array_column($breadcrumbs, 'message'))
        ->and($item['breadcrumbs'][19])->toBe($breadcrumbs[19])
        ->and($item['breadcrumbs'][18]['data'])->toBe(['_truncated' => 'Field exceeded the per-item budget and was removed'])
        ->and(PayloadSizer::encodedBytes($item['breadcrumbs']))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_FIELD_BYTES);
});

test('breadcrumbs still over the field budget without their data keep the newest that fit', function (): void {
    $breadcrumbs = budgetBreadcrumbs(20, 10, str_repeat('→', 490));

    $item = itemBudget(tempDirectory())->cap('javascript_errors', [
        'message' => 'boom',
        'context' => ['blob' => str_repeat('c', 40_000)],
        'breadcrumbs' => $breadcrumbs,
    ]);

    // Each is a little over 3,000 bytes, its message alone, and its data is
    // smaller than the marker that would replace it.
    expect($item['breadcrumbs'])->toBe(array_slice($breadcrumbs, 18))
        ->and($item['context'])->toBe(['_truncated' => 'Field exceeded the per-item budget and was removed']);
});

test('a breadcrumb JSON cannot encode loses its data, or goes when that does not help', function (): void {
    $breadcrumbs = budgetBreadcrumbs(3, 10);
    $breadcrumbs[0]['data'] = ['ratio' => INF];
    $breadcrumbs[1]['message'] = "\xFF";

    $item = itemBudget(tempDirectory())->cap('javascript_errors', ['message' => 'boom', 'breadcrumbs' => $breadcrumbs]);

    expect($item['breadcrumbs'])->toBe([
        [...$breadcrumbs[0], 'data' => ['_truncated' => PayloadSizer::UNENCODABLE_REASON]],
        $breadcrumbs[2],
    ]);
});

test('headers over the field budget keep the ones that fit', function (): void {
    $headers = ['host' => ['shop.test'], 'x-large' => [str_repeat('x', 9_000)]];

    foreach (range(1, 20) as $index) {
        $headers["x-custom-{$index}"] = [str_repeat('h', 480)];
    }

    $item = itemBudget(tempDirectory())->cap('errors', [...throwSiteItem('', 1), 'message' => 'boom', 'headers' => $headers, 'exception_context' => ['blob' => str_repeat('c', 60_000)]]);

    expect(array_keys($item['headers']))->toBe(['host', ...array_map(static fn (int $index): string => "x-custom-{$index}", range(1, 16))])
        ->and($item['headers']['x-custom-16'])->toBe($headers['x-custom-16'])
        ->and(PayloadSizer::encodedBytes($item['headers']))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_FIELD_BYTES)
        ->and($item['exception_context'])->toBe(['_truncated' => 'Field exceeded the per-item budget and was removed']);
});

test('headers of which none fits become null, which the API takes where it refuses an empty list', function (): void {
    $item = itemBudget(tempDirectory())->cap('errors', [...throwSiteItem('', 1), 'headers' => ['x-large' => [str_repeat('x', 80_000)]]]);

    expect($item['headers'])->toBeNull();
});

test('console arguments over the field budget keep the first that fit, with none left out between them', function (): void {
    $arguments = ['artisan', 'import', str_repeat('→', 500), str_repeat('→', 500), str_repeat('→', 500), '--force'];

    $item = itemBudget(tempDirectory())->cap('errors', [...throwSiteItem('', 1), 'console_arguments' => $arguments, 'exception_context' => ['blob' => str_repeat('c', 70_000)]]);

    expect($item['console_arguments'])->toBe(array_slice($arguments, 0, 4));
});
