<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\FileBuffer;
use Ranetrace\Php\Buffer\SpoolFile;
use Ranetrace\Php\Support\InternalLogger;

function fileBuffer(string $directory, array $overrides = []): FileBuffer
{
    $config = testConfig(array_replace_recursive([
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => true, 'level' => 'debug'],
    ], $overrides));

    return new FileBuffer($config, new InternalLogger($config));
}

it('lists the four buffer types it spools', function (): void {
    expect(fileBuffer(tempDirectory())->types())->toBe(['errors', 'events', 'logs', 'javascript_errors']);
});

it('creates the buffer directory on demand', function (): void {
    $directory = tempDirectory().'/nested/buffer';

    expect(fileBuffer($directory)->addItem('errors', ['message' => 'boom']))->toBeTrue()
        ->and(is_dir($directory))->toBeTrue()
        ->and(is_file($directory.'/errors.jsonl'))->toBeTrue();
});

it('wraps each payload in an id, data and timestamp envelope', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItem('errors', ['message' => 'boom']);

    $taken = $buffer->take('errors', 10);

    expect($taken)->toHaveCount(1)
        ->and(array_keys($taken[0]))->toBe(['id', 'data', 'timestamp'])
        ->and($taken[0]['data'])->toBe(['message' => 'boom'])
        ->and($taken[0]['timestamp'])->toBeInt()
        ->and($taken[0]['id'])->toMatch(UUID_V4_PATTERN);
});

it('gives every envelope its own id', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItems('events', [['event_name' => 'a'], ['event_name' => 'b']]);

    $ids = array_column($buffer->take('events', 10), 'id');

    expect($ids)->toHaveCount(2)->and($ids[0])->not->toBe($ids[1]);
});

it('drains in arrival order and removes what it hands out', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItems('logs', [['message' => 'one'], ['message' => 'two'], ['message' => 'three']]);

    $first = $buffer->take('logs', 2);

    expect(array_column($first, 'data'))->toBe([['message' => 'one'], ['message' => 'two']])
        ->and($buffer->count('logs'))->toBe(1)
        ->and(array_column($buffer->take('logs', 10), 'data'))->toBe([['message' => 'three']])
        ->and($buffer->count('logs'))->toBe(0);
});

it('survives a fresh instance reading what another wrote', function (): void {
    $directory = tempDirectory();

    fileBuffer($directory)->addItem('errors', ['message' => 'persisted']);

    expect(fileBuffer($directory)->count('errors'))->toBe(1);
});

it('says whether a type holds anything', function (): void {
    $buffer = fileBuffer(tempDirectory());

    expect($buffer->isEmpty('errors'))->toBeTrue();

    $buffer->addItem('errors', ['message' => 'boom']);

    expect($buffer->isEmpty('errors'))->toBeFalse()
        ->and($buffer->isEmpty('events'))->toBeTrue()
        ->and($buffer->isEmpty('../escape'))->toBeTrue();

    $buffer->take('errors', 10);

    expect($buffer->isEmpty('errors'))->toBeTrue();
});

it('removes the buffer file once it is fully drained', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'boom']);
    $buffer->take('errors', 10);

    expect(is_file($directory.'/errors.jsonl'))->toBeFalse();
});

it('reports the oldest buffered timestamp', function (): void {
    $buffer = fileBuffer(tempDirectory());

    expect($buffer->oldestTimestamp('errors'))->toBeNull();

    $buffer->addItem('errors', ['message' => 'boom']);

    expect($buffer->oldestTimestamp('errors'))->toBeInt();
});

it('treats an empty add as a success without touching disk', function (): void {
    $directory = tempDirectory();

    expect(fileBuffer($directory)->addItems('errors', []))->toBeTrue()
        ->and(is_file($directory.'/errors.jsonl'))->toBeFalse();
});

it('rejects an unknown buffer type instead of writing an unvalidated path', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);

    expect($buffer->addItem('../escape', ['message' => 'boom']))->toBeFalse()
        ->and($buffer->take('../escape', 10))->toBe([])
        ->and($buffer->count('../escape'))->toBe(0)
        ->and(glob($directory.'/*.json*'))->toBe([]);
});

it('drops the oldest items when the buffer overflows', function (): void {
    $buffer = fileBuffer(tempDirectory(), ['batch' => ['max_buffer_size' => 3]]);

    $buffer->addItems('errors', [
        ['message' => 'one'],
        ['message' => 'two'],
        ['message' => 'three'],
        ['message' => 'four'],
        ['message' => 'five'],
    ]);

    expect(array_column($buffer->take('errors', 10), 'data'))->toBe([
        ['message' => 'three'],
        ['message' => 'four'],
        ['message' => 'five'],
    ]);
});

it('logs an overflow once per cycle and again after a drain reopens it', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['max_buffer_size' => 2]]);

    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two'], ['message' => 'three']]);
    $buffer->addItems('errors', [['message' => 'four']]);

    expect(mb_substr_count(internalLogContents($directory), 'Ranetrace buffer overflow'))->toBe(1)
        ->and(is_file($directory.'/errors.overflow'))->toBeTrue();

    $buffer->take('errors', 10);

    expect(is_file($directory.'/errors.overflow'))->toBeFalse();

    $buffer->addItems('errors', [['message' => 'five'], ['message' => 'six'], ['message' => 'seven']]);

    expect(mb_substr_count(internalLogContents($directory), 'Ranetrace buffer overflow'))->toBe(2);
});

it('records the dropped count and the cap in the overflow log', function (): void {
    $directory = tempDirectory();

    fileBuffer($directory, ['batch' => ['max_buffer_size' => 2]])
        ->addItems('errors', [['message' => 'one'], ['message' => 'two'], ['message' => 'three'], ['message' => 'four']]);

    expect(internalLogContents($directory))->toContain('"type":"errors","dropped":2,"max":2');
});

it('keeps a spool that nothing has touched for a long time', function (int $idleSeconds): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'waiting']);
    $capturedAt = $buffer->oldestTimestamp('errors');

    touch($directory.'/errors.jsonl', time() - $idleSeconds);
    clearstatcache();

    expect($buffer->count('errors'))->toBe(1)
        ->and($buffer->oldestTimestamp('errors'))->toBe($capturedAt)
        ->and(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'waiting']]);
})->with([
    'two hours' => [2 * 3600],
    'a week' => [7 * 86400],
]);

it('ignores a buffer ttl a host still passes', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['buffer_ttl' => 60]]);
    $buffer->addItem('errors', ['message' => 'waiting']);

    touch($directory.'/errors.jsonl', time() - 120);
    clearstatcache();

    expect($buffer->count('errors'))->toBe(1);
});

it('keeps the capture time of an item that was taken and put back', function (): void {
    $directory = tempDirectory();
    $capturedAt = time() - 3600;
    writeSpool($directory, 'errors', [['id' => 'old', 'data' => ['message' => 'boom'], 'timestamp' => $capturedAt]]);
    $buffer = fileBuffer($directory);

    $buffer->settle('errors', $buffer->take('errors', 10));

    expect($buffer->oldestTimestamp('errors'))->toBe($capturedAt);
});

/**
 * The numbers of the items one take hands out.
 *
 * @return list<int>
 */
function takeNumbers(FileBuffer $buffer, int $limit = 1000): array
{
    return array_column(array_column($buffer->take('errors', $limit), 'data'), 'number');
}

/**
 * @return list<string>
 */
function batchesIn(string $directory): array
{
    return array_map(basename(...), glob($directory.'/errors.batch-*') ?: []);
}

it('puts returned items back at the head, unchanged and in the order given', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $taken = $buffer->take('errors', 10);

    $buffer->addItem('errors', ['message' => 'captured meanwhile']);
    $buffer->settle('errors', $taken);

    expect($buffer->take('errors', 10))->toBe($taken)
        ->and(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'captured meanwhile']]);
});

it('drops returned items first when putting them back overflows the buffer', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['max_buffer_size' => 3]]);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $taken = $buffer->take('errors', 10);

    $buffer->addItems('errors', [['message' => 'three'], ['message' => 'four']]);
    $buffer->settle('errors', $taken);

    expect(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'two']])
        ->and(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'three'], ['message' => 'four']])
        ->and(internalLogContents($directory))->toContain('"type":"errors","dropped":1,"max":3');
});

/**
 * A buffer whose internal log lives in its own directory, so a buffer path
 * that cannot be written still leaves a log to read back.
 */
function fileBufferLoggingElsewhere(string $bufferPath, string $logDirectory): FileBuffer
{
    $logging = ['internal_logging' => ['enabled' => true, 'level' => 'debug']];

    return new FileBuffer(
        testConfig(['buffer_path' => $bufferPath, ...$logging]),
        new InternalLogger(testConfig(['buffer_path' => $logDirectory, ...$logging])),
    );
}

it('leaves a buffer file it cannot read alone, and says so when an item is not added', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);

    chmod($directory.'/errors.jsonl', 0000);

    try {
        expect($buffer->addItem('errors', ['message' => 'three']))->toBeFalse()
            ->and($buffer->take('errors', 10))->toBe([]);
    } finally {
        chmod($directory.'/errors.jsonl', 0600);
    }

    expect(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'one'], ['message' => 'two']])
        ->and(internalLogContents($directory))
        ->toContain('ranetrace_internal.WARNING: Could not read the buffer file, items not added {"type":"errors","count":1}');
})->skip(runsAsRoot(...), 'root ignores file modes');

it('keeps what it took until that is settled', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $taken = $buffer->take('errors', 10);

    // Gone without a word, as at the end of a process.
    unset($buffer);

    $next = fileBuffer($directory);

    expect($next->count('errors'))->toBe(2)
        ->and($next->take('errors', 10))->toBe($taken);

    $next->settle('errors');

    expect(fileBuffer($directory)->isEmpty('errors'))->toBeTrue()
        ->and(glob($directory.'/errors.*'))->toBe([$directory.'/errors.lock']);
});

it('puts back only the items named, in the order they were taken', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', [['number' => 1], ['number' => 2], ['number' => 3], ['number' => 4]]);
    $taken = $buffer->take('errors', 3);

    $buffer->settle('errors', [$taken[2], $taken[0]]);

    expect($buffer->count('errors'))->toBe(3)
        ->and(takeNumbers($buffer))->toBe([1, 3])
        ->and(takeNumbers($buffer))->toBe([4]);
});

it('keeps the rest of a returned batch when only its head is taken again', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItems('errors', [['number' => 1], ['number' => 2], ['number' => 3]]);
    $buffer->settle('errors', $buffer->take('errors', 10));

    expect(array_column(array_column($buffer->take('errors', 2), 'data'), 'number'))->toBe([1, 2]);

    $buffer->settle('errors');

    expect(array_column(array_column($buffer->take('errors', 10), 'data'), 'number'))->toBe([3]);
});

it('stops taking at the byte limit, but never takes nothing', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItems('errors', [['message' => str_repeat('a', 5_000)], ['message' => str_repeat('b', 900)], ['message' => str_repeat('c', 900)]]);

    expect($buffer->take('errors', 10, 2_500))->toHaveCount(1)
        ->and($buffer->take('errors', 10, 2_500))->toHaveCount(2);
});

/**
 * A batch that comes back takes nothing of the queue along when it is sent
 * again. Otherwise every failed run would leave one more file, which every
 * capture then has to open.
 */
it('keeps one batch however many runs fail, and sends everything once they succeed', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);

    foreach (range(1, 20) as $number) {
        $buffer->addItem('errors', ['number' => $number]);
        $buffer->settle('errors', $buffer->take('errors', 1000));
    }

    expect(batchesIn($directory))->toBe(['errors.batch-0000000001.jsonl'])
        ->and($buffer->count('errors'))->toBe(20)
        ->and(takeNumbers($buffer))->toBe([1]);

    $buffer->settle('errors');

    expect(takeNumbers($buffer))->toBe(range(2, 20));
});

it('brings the batches that several processes left together, oldest first', function (): void {
    $directory = tempDirectory();

    foreach ([0, 10, 20, 30] as $wave) {
        $senders = [];

        foreach (range(1, 5) as $sender) {
            $senders[$sender] = fileBuffer($directory);
            $senders[$sender]->addItem('errors', ['number' => $wave + $sender]);
            $taken[$sender] = $senders[$sender]->take('errors', 1000);
        }

        foreach ($senders as $sender => $buffer) {
            $buffer->settle('errors', $taken[$sender]);
        }

        expect(count(batchesIn($directory)))->toBeLessThanOrEqual(5);
    }

    $buffer = fileBuffer($directory);
    $all = [];

    expect($buffer->count('errors'))->toBe(20);

    while (($numbers = takeNumbers($buffer, 7)) !== []) {
        $all = [...$all, ...$numbers];
        $buffer->settle('errors');
    }

    expect($all)->toHaveCount(20)
        ->and(array_unique($all))->toHaveCount(20)
        ->and(array_slice($all, 0, 5))->toBe([1, 2, 3, 4, 5])
        ->and(glob($directory.'/errors.*'))->toBe([$directory.'/errors.lock']);
});

it('returns only what was undelivered of a batch it did not hand out whole', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', array_map(static fn (int $number): array => ['number' => $number], range(1, 6)));
    $buffer->settle('errors', $buffer->take('errors', 1000));

    $taken = $buffer->take('errors', 4);
    $buffer->settle('errors', [$taken[1], $taken[3]]);

    expect($buffer->count('errors'))->toBe(4)
        ->and(takeNumbers($buffer))->toBe([2, 4, 5, 6]);
});

it('drops the oldest of the batches that wait before anything of the queue', function (): void {
    $directory = tempDirectory();
    $config = ['batch' => ['max_buffer_size' => 4]];
    [$first, $second] = [fileBuffer($directory, $config), fileBuffer($directory, $config)];
    $first->addItems('errors', [['number' => 1], ['number' => 2]]);
    $ofFirst = $first->take('errors', 10);
    $second->addItems('errors', [['number' => 3], ['number' => 4]]);
    $ofSecond = $second->take('errors', 10);
    $first->settle('errors', $ofFirst);
    $second->settle('errors', $ofSecond);

    $first->addItems('errors', [['number' => 5], ['number' => 6], ['number' => 7]]);

    expect($first->count('errors'))->toBe(4)
        ->and(takeNumbers($first))->toBe([4])
        ->and(takeNumbers($first))->toBe([5, 6, 7]);
});

it('puts a batch back when another process holds the lock', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['lock_wait' => 0]]);
    $buffer->addItem('errors', ['message' => 'boom']);
    $taken = $buffer->take('errors', 10);

    whileLocked($directory.'/errors.lock', fn () => $buffer->settle('errors', $taken));

    expect($buffer->take('errors', 10))->toBe($taken);
});

it('does not send a delivered batch again when its file cannot be deleted', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'boom']);
    $buffer->take('errors', 10);

    chmod($directory, 0500);

    try {
        $buffer->settle('errors');
    } finally {
        chmod($directory, 0700);
    }

    expect(fileBuffer($directory)->take('errors', 10))->toBe([])
        ->and(fileBuffer($directory)->isEmpty('errors'))->toBeTrue();
})->skip(runsAsRoot(...), 'root ignores file modes');

/**
 * The state a process leaves when it is killed after it copied items to a batch
 * and before it took them out of the queue.
 */
it('holds an item once when a take was cut short halfway', function (array $captured, array $expected): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['max_buffer_size' => 3]]);
    $buffer->addItems('errors', [['number' => 1], ['number' => 2], ['number' => 3]]);
    $queue = SpoolFile::open($directory.'/errors.jsonl');
    $read = $queue->read(2);
    $batch = SpoolFile::create($directory.'/errors.batch-0000000001.jsonl', cutFrom: $queue->position());
    $batch->appendFrom($queue, $read['to'], 2);
    $batch->close();

    expect($buffer->count('errors'))->toBe(3)
        ->and($buffer->addItems('errors', array_map(static fn (int $number): array => ['number' => $number], $captured)))->toBeTrue()
        ->and(array_column(array_column($buffer->take('errors', 10), 'data'), 'number'))->toBe($expected);
})->with([
    'then a take' => [[], [1, 2, 3]],
    'then a capture that drops the oldest item, and a take' => [[4], [2, 3, 4]],
]);

/**
 * Two batches that wait: items 1 and 2, and items 3 and 4.
 */
function twoWaitingBatches(string $directory): void
{
    [$first, $second] = [fileBuffer($directory), fileBuffer($directory)];
    $first->addItems('errors', [['number' => 1], ['number' => 2]]);
    $ofFirst = $first->take('errors', 10);
    $second->addItems('errors', [['number' => 3], ['number' => 4]]);
    $ofSecond = $second->take('errors', 10);
    $first->settle('errors', $ofFirst);
    $second->settle('errors', $ofSecond);
}

it('holds an item once when batches were being brought together', function (Closure $cutShort): void {
    $directory = tempDirectory();
    twoWaitingBatches($directory);
    $cutShort(...array_map(static fn (string $name): string => $directory.'/'.$name, batchesIn($directory)));

    $buffer = fileBuffer($directory);

    expect($buffer->count('errors'))->toBe(4)
        ->and(takeNumbers($buffer))->toBe([1, 2, 3, 4]);

    $buffer->settle('errors');

    expect($buffer->isEmpty('errors'))->toBeTrue()
        ->and(batchesIn($directory))->toBe([]);
})->with([
    'and the process was killed halfway a line' => [function (string $first, string $second): void {
        file_put_contents($first, mb_substr((string) file_get_contents($second), 256, 90), FILE_APPEND);
    }],
    'and the process was killed after the lines' => [function (string $first, string $second): void {
        file_put_contents($first, mb_substr((string) file_get_contents($second), 256), FILE_APPEND);
    }],
    'and the process was killed before it removed the second' => [function (string $first, string $second): void {
        SpoolFile::open($first, isBatch: true)->join(SpoolFile::open($second, isBatch: true));
    }],
]);

/**
 * Something else on the host cleans up, and the next batch can get the name of
 * the one that went.
 */
it('leaves a batch of another process alone when its own was removed', function (Closure $settle): void {
    $directory = tempDirectory();
    [$first, $second] = [fileBuffer($directory), fileBuffer($directory)];
    $first->addItems('errors', [['number' => 1], ['number' => 2]]);
    $taken = $first->take('errors', 10);
    unlink($directory.'/errors.batch-0000000001.jsonl');

    $second->addItem('errors', ['number' => 3]);
    $ofSecond = $second->take('errors', 10);
    $settle($first, $taken);
    $second->settle('errors', $ofSecond);

    expect(takeNumbers($second))->toBe([3]);
})->with([
    'after a delivery' => [function (FileBuffer $buffer, array $taken): void {
        $buffer->settle('errors');
    }],
    'after a delivery of a part' => [function (FileBuffer $buffer, array $taken): void {
        $buffer->settle('errors', [$taken[1]]);
    }],
    'after a failure' => [function (FileBuffer $buffer, array $taken): void {
        $buffer->settle('errors', $taken);
    }],
]);

it('takes what is behind a batch that holds no item', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['number' => 1]);
    $buffer->settle('errors', $buffer->take('errors', 10));
    $buffer->addItem('errors', ['number' => 2]);
    file_put_contents($directory.'/errors.batch-0000000001.jsonl', '');

    expect(takeNumbers($buffer))->toBe([2])
        ->and($buffer->count('errors'))->toBe(0);
});

/**
 * A take was cut short halfway, and the copy it left was still locked when the
 * next process took all of the queue: the system lets go of the locks of a
 * killed process one by one.
 */
it('loses nothing when the queue became a batch while a copy of its head was still there', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', [['number' => 1], ['number' => 2], ['number' => 3]]);
    $queue = SpoolFile::open($directory.'/errors.jsonl');
    $copy = SpoolFile::create($directory.'/errors.batch-0000000001.jsonl', cutFrom: $queue->position());
    $copy->lock();
    $copy->appendFrom($queue, $queue->read(2)['to'], 2);
    $buffer->settle('errors', $buffer->take('errors', 10));
    $copy->close();

    expect(takeNumbers($buffer))->toBe([1, 2, 3]);
});

it('calls a buffer empty when its only batch holds no item', function (): void {
    $directory = tempDirectory();
    file_put_contents($directory.'/errors.batch-0000000001.jsonl', '');

    expect(fileBuffer($directory)->isEmpty('errors'))->toBeTrue();
});

it('loses only the line that was cut short when an add was killed', function (string $tail, array $expected): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['number' => 1]);
    file_put_contents($directory.'/errors.jsonl', $tail, FILE_APPEND);

    expect($buffer->count('errors'))->toBe(count($expected) - 1);

    $buffer->addItem('errors', ['number' => 9]);

    expect(array_column(array_column($buffer->take('errors', 10), 'data'), 'number'))->toBe($expected);
})->with([
    'halfway its line' => ['{"id":"b","data":{"number":2', [1, 9]],
    'after its line' => ['{"id":"b","data":{"number":2},"timestamp":1}'."\n", [1, 2, 9]],
    'halfway its second line' => ['{"id":"b","data":{"number":2},"timestamp":1}'."\n".'{"id":"c"', [1, 2, 9]],
]);

it('passes over a damaged line and hands out the ones around it', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two'], ['message' => 'three']]);
    $file = $directory.'/errors.jsonl';
    file_put_contents($file, str_replace('{"message":"two"}', '{"message:"two" }', (string) file_get_contents($file)));

    expect(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'one'], ['message' => 'three']])
        ->and(internalLogContents($directory))->toContain('Skipped buffered items that could not be read {"type":"errors","count":1}');

    $buffer->settle('errors');

    expect($buffer->isEmpty('errors'))->toBeTrue();
});

it('counts the lines again when the start of the file is damaged', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $file = $directory.'/errors.jsonl';
    file_put_contents($file, str_replace('"ranetrace_buffer"', '"ranetrace-buffer"', (string) file_get_contents($file)));

    expect($buffer->count('errors'))->toBe(2)
        ->and(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'one'], ['message' => 'two']]);
});

it('hands an item back as it was captured', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $data = ['message' => "line one\nline two\r\n\u{2028}é \"quoted\" \\", 'empty' => [], 'float' => 1.5, 'null' => null, 'nested' => ['a' => [1, 2]]];
    $buffer->addItem('errors', $data);

    expect($buffer->take('errors', 10)[0]['data'])->toBe($data);
});

/**
 * PHP encodes one level more than it decodes, and an item that is stored but
 * cannot be read back would be lost at the send.
 */
it('refuses an item nested too deep to be read back', function (): void {
    $nested = static function (int $levels): array {
        $value = [];

        for ($level = 1; $level < $levels; $level++) {
            $value = [$value];
        }

        return $value;
    };
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);

    expect($buffer->addItem('errors', $nested(510)))->toBeTrue()
        ->and($buffer->addItem('errors', $nested(511)))->toBeFalse()
        ->and(internalLogContents($directory))->toContain('Could not encode buffer contents')
        ->and($buffer->take('errors', 10)[0]['data'])->toBe($nested(510));
});

it('does not count a batch that is being sent towards the maximum size', function (): void {
    $directory = tempDirectory();
    $sender = fileBuffer($directory, ['batch' => ['max_buffer_size' => 2]]);
    $sender->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $sender->take('errors', 10);

    $buffer = fileBuffer($directory, ['batch' => ['max_buffer_size' => 2]]);
    $buffer->addItems('errors', [['message' => 'three'], ['message' => 'four']]);

    expect(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'three'], ['message' => 'four']])
        ->and(internalLogContents($directory))->not->toContain('overflow');
});

it('gives the disk back the room of what was removed', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['max_buffer_size' => 20]]);

    foreach (range(1, 100) as $number) {
        $buffer->addItem('errors', ['number' => $number, 'message' => str_repeat('x', 100_000)]);
    }

    clearstatcache();

    expect(filesize($directory.'/errors.jsonl'))->toBeLessThan(4_500_000)
        ->and(array_column(array_column($buffer->take('errors', 100), 'data'), 'number'))->toBe(range(81, 100));
});

it('sends what an older release left, before what was captured since', function (): void {
    $directory = tempDirectory();
    $old = [
        ['id' => 'a', 'data' => ['message' => "tricky \"}],[{\" \\\\\" é \u{1F600} {"], 'timestamp' => 1_766_000_000],
        ['id' => 'b', 'data' => ['message' => 'next', 'empty' => [], 'nested' => [['x' => '[']]], 'timestamp' => 1_766_000_001],
    ];
    writeOldSpool($directory, 'errors', $old);
    $buffer = fileBuffer($directory);

    expect($buffer->isEmpty('errors'))->toBeFalse()
        ->and($buffer->count('errors'))->toBe(2)
        ->and($buffer->oldestTimestamp('errors'))->toBe(1_766_000_000);

    $buffer->addItem('errors', ['message' => 'new']);

    expect($buffer->count('errors'))->toBe(3)
        ->and($buffer->take('errors', 2))->toBe($old)
        ->and(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'new']]);

    $buffer->settle('errors');

    expect($buffer->isEmpty('errors'))->toBeTrue()
        ->and(glob($directory.'/errors.*'))->toBe([$directory.'/errors.lock']);
});

/**
 * The file is read in pieces, and every item crosses the edge of one at
 * another place in its text.
 */
it('reads an old file the same wherever a piece of it ends', function (): void {
    $directory = tempDirectory();
    $old = [];

    foreach (range(1, 400) as $number) {
        $old[] = ['id' => (string) $number, 'data' => ['message' => str_repeat('\\"{', $number % 7).str_repeat("}]\\\\\n", 1_000 + $number)], 'timestamp' => $number];
    }

    writeOldSpool($directory, 'errors', $old);

    expect(fileBuffer($directory)->take('errors', 1000))->toBe($old);
});

it('starts again on an old file when the process that was rewriting it was killed', function (): void {
    $directory = tempDirectory();
    writeOldSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'one'], 'timestamp' => 1], ['id' => 'b', 'data' => ['message' => 'two'], 'timestamp' => 2]]);
    rename($directory.'/errors.json', $directory.'/errors.backlog');
    writeSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'one'], 'timestamp' => 1]]);
    rename($directory.'/errors.jsonl', $directory.'/errors.backlog.tmp');

    expect(fileBuffer($directory)->isEmpty('errors'))->toBeFalse()
        ->and(array_column(fileBuffer($directory)->take('errors', 10), 'id'))->toBe(['a', 'b']);
});

it('takes over a second file from a process of the older release that still runs', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    writeOldSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'one'], 'timestamp' => 1], ['id' => 'b', 'data' => ['message' => 'two'], 'timestamp' => 2]]);

    expect(array_column($buffer->take('errors', 1), 'id'))->toBe(['a']);

    writeOldSpool($directory, 'errors', [['id' => 'c', 'data' => ['message' => 'three'], 'timestamp' => 3]]);

    expect($buffer->count('errors'))->toBe(2)
        ->and(array_column($buffer->take('errors', 10), 'id'))->toBe(['b'])
        ->and(array_column($buffer->take('errors', 10), 'id'))->toBe(['c']);
});

it('keeps the whole items of an old file that was cut short', function (): void {
    $directory = tempDirectory();
    file_put_contents($directory.'/errors.json', '[{"id":"a","data":{"message":"one"},"timestamp":1},{"id":"b","data":{"mess');

    expect(array_column(fileBuffer($directory)->take('errors', 10), 'id'))->toBe(['a']);
});

it('discards an old file that holds no item, and says so', function (): void {
    $directory = tempDirectory();
    file_put_contents($directory.'/errors.json', 'not json');
    $buffer = fileBuffer($directory);

    expect($buffer->count('errors'))->toBe(0)
        ->and($buffer->take('errors', 10))->toBe([])
        ->and($buffer->isEmpty('errors'))->toBeTrue()
        ->and(internalLogContents($directory))->toContain('Buffer file was unreadable');
});

it('leaves an old file it cannot read alone', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    writeOldSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'one'], 'timestamp' => 1]]);
    chmod($directory.'/errors.json', 0000);

    try {
        expect($buffer->take('errors', 10))->toBe([])
            ->and($buffer->accessProblem())->toBe('the buffer file errors.json is not readable');
    } finally {
        chmod($directory.'/errors.json', 0600);
    }

    expect(array_column($buffer->take('errors', 10), 'id'))->toBe(['a']);
})->skip(runsAsRoot(...), 'root ignores file modes');

it('clears a batch that waits and an old file, and leaves a batch that is being sent', function (): void {
    $directory = tempDirectory();
    $sender = fileBuffer($directory);
    $sender->addItem('errors', ['message' => 'being sent']);
    $taken = $sender->take('errors', 10);
    writeOldSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'old'], 'timestamp' => 1]]);
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'waiting']);

    $buffer->clear('errors');

    expect($buffer->isEmpty('errors'))->toBeTrue();

    $sender->settle('errors', $taken);

    expect($buffer->take('errors', 10))->toBe($taken);
});

it('adds to an empty buffer file', function (): void {
    $directory = tempDirectory();
    touch($directory.'/errors.jsonl');
    $buffer = fileBuffer($directory);

    expect($buffer->isEmpty('errors'))->toBeTrue()
        ->and($buffer->addItem('errors', ['message' => 'boom']))->toBeTrue()
        ->and($buffer->count('errors'))->toBe(1);
});

it('returns false from addItems when the lock is held elsewhere', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['lock_wait' => 0]]);
    $buffer->addItem('errors', ['message' => 'first']);

    whileLocked($directory.'/errors.lock', function () use ($buffer): void {
        expect($buffer->addItem('errors', ['message' => 'blocked']))->toBeFalse()
            ->and($buffer->take('errors', 10))->toBe([]);
    });

    expect(internalLogContents($directory))->toContain('Could not acquire buffer lock to add items')
        ->and($buffer->count('errors'))->toBe(1);
});

it('waits for a contended lock up to the configured window', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['lock_wait' => 1]]);

    $started = microtime(true);
    $result = whileLocked($directory.'/errors.lock', fn (): bool => $buffer->addItem('errors', ['message' => 'blocked']));
    $elapsed = microtime(true) - $started;

    expect($result)->toBeFalse()->and($elapsed)->toBeGreaterThanOrEqual(1.0);
});

it('leaves items in place when the remainder cannot be persisted', function (): void {
    $directory = tempDirectory();
    // The internal log lives in the same directory, so it cannot be written
    // either; without this the fallback would print to stderr and Pest would
    // flag the test as risky.
    $buffer = fileBuffer($directory, ['internal_logging' => ['stderr_fallback' => false]]);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);

    chmod($directory, 0500);

    try {
        expect($buffer->take('errors', 1))->toBe([]);
    } finally {
        chmod($directory, 0700);
    }

    expect($buffer->count('errors'))->toBe(2);
})->skip(fn (): bool => function_exists('posix_getuid') && posix_getuid() === 0, 'root ignores directory permissions');

it('hands out nothing when the drained file cannot be deleted', function (): void {
    $directory = tempDirectory();
    $logDirectory = tempDirectory();
    $buffer = fileBufferLoggingElsewhere($directory, $logDirectory);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);

    chmod($directory, 0500);

    try {
        expect($buffer->take('errors', 10))->toBe([]);
    } finally {
        chmod($directory, 0700);
    }

    expect($buffer->count('errors'))->toBe(2)
        ->and(internalLogContents($logDirectory))->toContain('Could not persist buffer after take, items left in place {"type":"errors"}');
})->skip(runsAsRoot(...), 'root ignores file modes');

it('clears a type on request', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'boom']);

    $buffer->clear('errors');

    expect($buffer->count('errors'))->toBe(0);
});

it('clears nothing while another process holds the lock, and says so', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['lock_wait' => 0]]);
    $buffer->addItem('errors', ['message' => 'boom']);

    whileLocked($directory.'/errors.lock', fn () => $buffer->clear('errors'));

    expect($buffer->count('errors'))->toBe(1)
        ->and(internalLogContents($directory))->toContain('Could not acquire buffer lock to clear items {"type":"errors"}');

    $buffer->clear('errors');

    expect($buffer->count('errors'))->toBe(0);
});

it('clears a buffer that does not exist yet without creating it', function (): void {
    $directory = tempDirectory().'/absent';

    fileBuffer($directory)->clear('errors');

    expect(file_exists($directory))->toBeFalse();
});

it('sees no access problem in a buffer directory that does not exist yet, and creates nothing', function (): void {
    $directory = tempDirectory().'/absent';

    expect(fileBuffer($directory)->accessProblem())->toBeNull()
        ->and(file_exists($directory))->toBeFalse();
});

it('reports a buffer directory that does not exist and cannot be created', function (Closure $path): void {
    $parent = tempDirectory();
    chmod($parent, 0550);

    try {
        expect(fileBuffer($path($parent))->accessProblem())->toBe('the buffer directory does not exist and this user cannot create it');
    } finally {
        chmod($parent, 0700);
    }
})->with([
    'in a directory this user cannot write to' => [fn (string $parent): string => $parent.'/buffer'],
    'more than one level under such a directory' => [fn (string $parent): string => $parent.'/spool/buffer'],
    'under a file' => [function (string $parent): string {
        $file = tempDirectory().'/a-file';
        touch($file);

        return $file.'/buffer';
    }],
    'behind a symlink to nowhere' => [function (string $parent): string {
        $link = tempDirectory().'/buffer';
        symlink($parent.'/missing', $link);

        return $link;
    }],
])->skip(runsAsRoot(...), 'root ignores file modes');

it('sees no access problem in an empty buffer directory', function (): void {
    expect(fileBuffer(tempDirectory())->accessProblem())->toBeNull();
});

it('sees no access problem in a spool this process wrote', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItem('errors', ['message' => 'boom']);

    expect($buffer->accessProblem())->toBeNull();
});

it('sees no access problem while another process holds a lock', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'boom']);

    expect(whileLocked($directory.'/errors.lock', fn (): ?string => $buffer->accessProblem()))->toBeNull();
});

it('reports a buffer path that is not a directory', function (): void {
    $path = tempDirectory().'/not-a-directory';
    file_put_contents($path, 'x');

    expect(fileBuffer($path)->accessProblem())->toBe('the buffer path is not a directory this user can write to');
});

it('reports a buffer directory this process cannot write to', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'boom']);

    chmod($directory, 0550);

    try {
        expect($buffer->accessProblem())->toBe('the buffer path is not a directory this user can write to');
    } finally {
        chmod($directory, 0700);
    }
})->skip(runsAsRoot(...), 'root ignores file modes');

it('reports a spool file this process cannot use', function (string $type, array $item, string $file, int $mode, string $problem): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem($type, $item);

    chmod("{$directory}/{$file}", $mode);

    try {
        expect($buffer->accessProblem())->toBe($problem);
    } finally {
        chmod("{$directory}/{$file}", 0600);
    }
})->with([
    'a lock file it cannot open for writing' => ['errors', ['message' => 'boom'], 'errors.lock', 0444, 'the lock file errors.lock is not writable'],
    'a buffer file it cannot read' => ['events', ['event_name' => 'signup'], 'events.jsonl', 0200, 'the buffer file events.jsonl is not readable'],
])->skip(runsAsRoot(...), 'root ignores file modes');

/**
 * Run $run while the files in $directory can be used but not listed, as when a
 * process has run out of file handles.
 */
function whileUnlistable(string $directory, callable $run): mixed
{
    chmod($directory, 0300);

    try {
        return $run();
    } finally {
        chmod($directory, 0700);
    }
}

it('takes and drops nothing while it cannot list its directory, and says so', function (): void {
    $directory = tempDirectory();
    $config = ['batch' => ['max_buffer_size' => 3]];

    foreach ([1, 2] as $number) {
        $buffer = fileBuffer($directory, $config);
        $buffer->addItem('errors', ['number' => $number]);
        $buffer->settle('errors', $buffer->take('errors', 10));
    }

    whileUnlistable($directory, function () use ($directory, $config): void {
        $buffer = fileBuffer($directory, $config);

        expect($buffer->addItem('errors', ['number' => 3]))->toBeTrue()
            ->and($buffer->take('errors', 10))->toBe([])
            ->and($buffer->take('errors', 10))->toBe([])
            ->and($buffer->isEmpty('errors'))->toBeFalse()
            ->and($buffer->count('errors'))->toBeGreaterThan(0)
            ->and($buffer->oldestTimestamp('errors'))->toBeInt()
            ->and($buffer->accessProblem())->toBe('the files in the buffer directory cannot be listed');

        $buffer->clear('errors');
    });

    expect(mb_substr_count(internalLogContents($directory), 'ranetrace_internal.ERROR: Could not list the buffer directory, what waits in it stays there'))->toBe(1)
        ->and(fileBuffer($directory)->count('errors'))->toBe(3);
})->skip(runsAsRoot(...), 'root ignores file modes');

it('does not call a buffer empty that it cannot list', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);

    whileUnlistable($directory, function () use ($buffer): void {
        expect($buffer->isEmpty('errors'))->toBeFalse()
            ->and($buffer->count('errors'))->toBeGreaterThan(0)
            ->and($buffer->oldestTimestamp('errors'))->toBeInt();
    });

    expect($buffer->isEmpty('errors'))->toBeTrue();
})->skip(runsAsRoot(...), 'root ignores file modes');

it('keeps the queue within the maximum size while it cannot list its directory', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['max_buffer_size' => 3]]);

    whileUnlistable($directory, fn () => $buffer->addItems('errors', array_map(static fn (int $number): array => ['number' => $number], range(1, 5))));

    expect(array_column(array_column($buffer->take('errors', 10), 'data'), 'number'))->toBe([3, 4, 5]);
})->skip(runsAsRoot(...), 'root ignores file modes');

it('never puts a batch over a file that is there', function (int $limit): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    // Something this buffer passes by when it lists its batches.
    mkdir($directory.'/errors.batch-0000000001.jsonl');
    $buffer->addItems('errors', [['number' => 1], ['number' => 2], ['number' => 3]]);

    expect($buffer->take('errors', $limit))->toHaveCount($limit)
        ->and(is_file($directory.'/errors.batch-0000000002.jsonl'))->toBeTrue()
        ->and(is_dir($directory.'/errors.batch-0000000001.jsonl'))->toBeTrue();
})->with(['all of the queue' => [3], 'the head of it' => [2]]);
