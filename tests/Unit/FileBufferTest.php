<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\FileBuffer;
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
        ->and(is_file($directory.'/errors.json'))->toBeTrue();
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

    expect(is_file($directory.'/errors.json'))->toBeFalse();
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
        ->and(is_file($directory.'/errors.json'))->toBeFalse();
});

it('rejects an unknown buffer type instead of writing an unvalidated path', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);

    expect($buffer->addItem('../escape', ['message' => 'boom']))->toBeFalse()
        ->and($buffer->take('../escape', 10))->toBe([])
        ->and($buffer->count('../escape'))->toBe(0)
        ->and(glob($directory.'/*.json'))->toBe([]);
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

    touch($directory.'/errors.json', time() - $idleSeconds);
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

    touch($directory.'/errors.json', time() - 120);
    clearstatcache();

    expect($buffer->count('errors'))->toBe(1);
});

/**
 * Write a spool file holding exactly these envelopes, as an earlier capture would
 * have left it.
 *
 * @param  list<array{id: string, data: array<string, mixed>, timestamp: int}>  $envelopes
 */
function writeSpool(string $directory, string $type, array $envelopes): void
{
    file_put_contents($directory.'/'.$type.'.json', json_encode($envelopes));
}

it('keeps the capture time of an item that was taken and put back', function (): void {
    $directory = tempDirectory();
    $capturedAt = time() - 3600;
    writeSpool($directory, 'errors', [['id' => 'old', 'data' => ['message' => 'boom'], 'timestamp' => $capturedAt]]);
    $buffer = fileBuffer($directory);

    $buffer->returnItems('errors', $buffer->take('errors', 10));

    expect($buffer->oldestTimestamp('errors'))->toBe($capturedAt);
});

it('puts returned items back at the head, unchanged and in the order given', function (): void {
    $buffer = fileBuffer(tempDirectory());
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $taken = $buffer->take('errors', 10);

    $buffer->addItem('errors', ['message' => 'captured meanwhile']);
    $buffer->returnItems('errors', $taken);

    $drained = $buffer->take('errors', 10);

    expect(array_slice($drained, 0, 2))->toBe($taken)
        ->and($drained[2]['data'])->toBe(['message' => 'captured meanwhile']);
});

it('drops returned items first when putting them back overflows the buffer', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['max_buffer_size' => 3]]);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $taken = $buffer->take('errors', 10);

    $buffer->addItems('errors', [['message' => 'three'], ['message' => 'four']]);
    $buffer->returnItems('errors', $taken);

    expect(array_column($buffer->take('errors', 10), 'data'))->toBe([
        ['message' => 'two'],
        ['message' => 'three'],
        ['message' => 'four'],
    ])->and(internalLogContents($directory))->toContain('"type":"errors","dropped":1,"max":3');
});

it('treats returning nothing as a no-op without touching disk', function (): void {
    $directory = tempDirectory();

    fileBuffer($directory)->returnItems('errors', []);

    expect(glob($directory.'/*'))->toBe([]);
});

it('logs the loss with type and count when returned items cannot get the lock', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['lock_wait' => 0]]);
    $buffer->addItem('errors', ['message' => 'already buffered']);
    $before = file_get_contents($directory.'/errors.json');

    $contender = fopen($directory.'/errors.lock', 'c');
    flock($contender, LOCK_EX);

    try {
        $buffer->returnItems('errors', [
            ['id' => 'a', 'data' => ['message' => 'lost'], 'timestamp' => time()],
            ['id' => 'b', 'data' => ['message' => 'lost too'], 'timestamp' => time()],
        ]);
    } finally {
        flock($contender, LOCK_UN);
        fclose($contender);
    }

    expect(internalLogContents($directory))
        ->toContain('ranetrace_internal.ERROR: Could not return items to the buffer, items lost {"type":"errors","count":2}')
        ->and(file_get_contents($directory.'/errors.json'))->toBe($before);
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

it('logs the loss with type and count when returned items find no writable directory', function (): void {
    $blocker = tempDirectory().'/a-file';
    file_put_contents($blocker, '');
    $logDirectory = tempDirectory();

    fileBufferLoggingElsewhere($blocker.'/buffer', $logDirectory)->returnItems('errors', [
        ['id' => 'a', 'data' => ['message' => 'lost'], 'timestamp' => time()],
    ]);

    expect(internalLogContents($logDirectory))
        ->toContain('ranetrace_internal.ERROR: Could not return items to the buffer, items lost {"type":"errors","count":1}');
});

it('logs the loss and keeps the buffer as it was when the returned items cannot be written', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'already buffered']);
    $before = file_get_contents($directory.'/errors.json');

    $buffer->returnItems('errors', [
        ['id' => 'a', 'data' => ['ratio' => INF], 'timestamp' => time()],
    ]);

    expect(internalLogContents($directory))
        ->toContain('ranetrace_internal.ERROR: Could not return items to the buffer, items lost {"type":"errors","count":1}')
        ->and(file_get_contents($directory.'/errors.json'))->toBe($before);
});

it('discards an unreadable buffer file rather than choking on it', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItem('errors', ['message' => 'boom']);

    file_put_contents($directory.'/errors.json', 'not json');

    expect($buffer->count('errors'))->toBe(0)
        ->and(internalLogContents($directory))->toContain('Buffer file was unreadable');
});

it('leaves a buffer file it cannot read alone, and says so when an item is not added', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory);
    $buffer->addItems('errors', [['message' => 'one'], ['message' => 'two']]);
    $taken = [['id' => 'a', 'data' => ['message' => 'taken before'], 'timestamp' => time()]];

    chmod($directory.'/errors.json', 0000);

    try {
        expect($buffer->addItem('errors', ['message' => 'three']))->toBeFalse()
            ->and($buffer->take('errors', 10))->toBe([]);

        $buffer->returnItems('errors', $taken);
    } finally {
        chmod($directory.'/errors.json', 0600);
    }

    expect(array_column($buffer->take('errors', 10), 'data'))->toBe([['message' => 'one'], ['message' => 'two']])
        ->and(internalLogContents($directory))
        ->toContain('ranetrace_internal.WARNING: Could not read the buffer file, items not added {"type":"errors","count":1}')
        ->toContain('Could not return items to the buffer, items lost {"type":"errors","count":1}');
})->skip(runsAsRoot(...), 'root ignores file modes');

it('adds to an empty buffer file', function (): void {
    $directory = tempDirectory();
    touch($directory.'/errors.json');
    $buffer = fileBuffer($directory);

    expect($buffer->isEmpty('errors'))->toBeTrue()
        ->and($buffer->addItem('errors', ['message' => 'boom']))->toBeTrue()
        ->and($buffer->count('errors'))->toBe(1);
});

it('returns false from addItems when the lock is held elsewhere', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['lock_wait' => 0]]);
    $buffer->addItem('errors', ['message' => 'first']);

    $contender = fopen($directory.'/errors.lock', 'c');
    flock($contender, LOCK_EX);

    try {
        expect($buffer->addItem('errors', ['message' => 'blocked']))->toBeFalse()
            ->and($buffer->take('errors', 10))->toBe([]);
    } finally {
        flock($contender, LOCK_UN);
        fclose($contender);
    }

    expect(internalLogContents($directory))->toContain('Could not acquire buffer lock to add items')
        ->and($buffer->count('errors'))->toBe(1);
});

it('waits for a contended lock up to the configured window', function (): void {
    $directory = tempDirectory();
    $buffer = fileBuffer($directory, ['batch' => ['lock_wait' => 1]]);

    $contender = fopen($directory.'/errors.lock', 'c');
    flock($contender, LOCK_EX);

    $started = microtime(true);
    $result = $buffer->addItem('errors', ['message' => 'blocked']);
    $elapsed = microtime(true) - $started;

    flock($contender, LOCK_UN);
    fclose($contender);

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

    $contender = fopen($directory.'/errors.lock', 'c');
    flock($contender, LOCK_EX);

    try {
        $buffer->clear('errors');
    } finally {
        flock($contender, LOCK_UN);
        fclose($contender);
    }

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

    $contender = fopen($directory.'/errors.lock', 'c');
    flock($contender, LOCK_EX);

    try {
        expect($buffer->accessProblem())->toBeNull();
    } finally {
        flock($contender, LOCK_UN);
        fclose($contender);
    }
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
    'a buffer file it cannot read' => ['events', ['event_name' => 'signup'], 'events.json', 0200, 'the buffer file events.json is not readable'],
])->skip(runsAsRoot(...), 'root ignores file modes');
