<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\SpoolFile;

/**
 * The two drain paths that only exist outside a test process: the cron binary
 * and the shutdown handler. Both are exercised in a real subprocess, because a
 * shutdown function cannot be observed from inside the request that registered
 * it, and the binary's whole job is to bootstrap itself.
 *
 * A run that should fail to send points at port 1 on localhost, which refuses
 * at once, and its network error and pause are the proof a drain ran. A run
 * whose requests are asserted points at `tests/Doubles/fake-api.php` instead
 * (see `againstFakeApi()`).
 */

/**
 * The environment of a keyed run on the buffer in $directory, with the
 * internal log on.
 *
 * @return array<string, string>
 */
function flushEnvironment(string $directory): array
{
    return [
        'RANETRACE_KEY' => 'test-api-key-12345',
        'RANETRACE_BUFFER_PATH' => $directory,
        // Port 1 refuses instantly, so a run fails at connect time rather than
        // reaching any real host.
        'RANETRACE_BASE_URL' => 'http://127.0.0.1:1/v1',
        'RANETRACE_INTERNAL_LOGGING_ENABLED' => 'true',
        'RANETRACE_INTERNAL_STDERR_FALLBACK' => 'false',
    ];
}

/**
 * The arguments for a PHP process that boots the SDK and ends, so its shutdown
 * flush is the only drain that runs.
 *
 * @return list<string>
 */
function shutdownFlushCommand(): array
{
    return ['-r', 'require "vendor/autoload.php"; Ranetrace\Php\Ranetrace::init([]);'];
}

it('drains the buffer from the command line', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $result = runPhp(['bin/ranetrace-flush'], flushEnvironment($directory));

    expect($result['status'])->toBe(0)
        ->and($result['stderr'])->toBe('')
        ->and(internalLogContents($directory))->toContain('Network error during batch send')
        ->and(json_decode((string) file_get_contents($directory.'/pauses.json'), true)['features']['errors']['reason'])->toBe('network');
});

it('drains only the type it is given', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $result = runPhp(['bin/ranetrace-flush', '--type=events'], flushEnvironment($directory));

    // Events are empty, so nothing is sent and the spooled error is untouched.
    expect($result['status'])->toBe(0)
        ->and($result['stderr'])->toBe('')
        ->and(internalLogContents($directory))->not->toContain('Network error during batch send')
        ->and(SpoolFile::inspect($directory.'/errors.jsonl')?->count())->toBe(1);
});

it('rejects an unknown type', function (): void {
    $result = runPhp(['bin/ranetrace-flush', '--type=page_visits'], flushEnvironment(tempDirectory()));

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toContain('unknown type [page_visits]');
});

it('rejects an unknown argument', function (): void {
    $result = runPhp(['bin/ranetrace-flush', '--wat'], flushEnvironment(tempDirectory()));

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toContain('unknown argument [--wat]');
});

it('prints usage on help', function (): void {
    $result = runPhp(['bin/ranetrace-flush', '--help'], flushEnvironment(tempDirectory()));

    expect($result['status'])->toBe(0)
        ->and($result['stdout'])->toContain('Usage: ranetrace-flush');
});

it('exits 1 and names the directory when the buffer belongs to another user', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);
    $before = (string) file_get_contents($directory.'/errors.jsonl');

    chmod($directory.'/errors.jsonl', 0444);
    chmod($directory, 0550);

    try {
        $result = runPhp(['bin/ranetrace-flush'], flushEnvironment($directory));
        $after = (string) file_get_contents($directory.'/errors.jsonl');
    } finally {
        chmod($directory, 0700);
        chmod($directory.'/errors.jsonl', 0600);
    }

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toStartWith("ranetrace-flush: cannot write to the buffer in [{$directory}]")
        ->and($result['stderr'])->toContain('Run this command as the user your web server runs as.')
        ->and(mb_substr_count($result['stderr'], "\n"))->toBe(1)
        ->and($after)->toBe($before);
})->skip(runsAsRoot(...), 'root ignores file modes');

it('exits 1 and names the directory when the buffer cannot be created', function (): void {
    $parent = tempDirectory();
    chmod($parent, 0550);

    try {
        $result = runPhp(['bin/ranetrace-flush'], flushEnvironment($parent.'/buffer'));
    } finally {
        chmod($parent, 0700);
    }

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toStartWith("ranetrace-flush: cannot write to the buffer in [{$parent}/buffer]")
        ->and($result['stderr'])->toContain('the buffer directory does not exist and this user cannot create it');
})->skip(runsAsRoot(...), 'root ignores file modes');

it('exits 1 and says why when the buffer directory cannot be listed', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);
    $before = (string) file_get_contents($directory.'/errors.jsonl');
    chmod($directory, 0300);

    try {
        $result = runPhp(['bin/ranetrace-flush'], flushEnvironment($directory));
    } finally {
        chmod($directory, 0700);
    }

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toStartWith("ranetrace-flush: cannot write to the buffer in [{$directory}]")
        ->and($result['stderr'])->toContain('the files in the buffer directory cannot be listed')
        ->and((string) file_get_contents($directory.'/errors.jsonl'))->toBe($before);
})->skip(runsAsRoot(...), 'root ignores file modes');

it('exits 1 when only a lock file belongs to another user', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);
    $before = (string) file_get_contents($directory.'/errors.jsonl');

    $result = withForeignLockFile($directory, fn (): array => runPhp(['bin/ranetrace-flush'], flushEnvironment($directory)));

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toContain("[{$directory}]")
        ->and($result['stderr'])->toContain('errors.lock')
        ->and((string) file_get_contents($directory.'/errors.jsonl'))->toBe($before);
})->skip(runsAsRoot(...), 'root ignores file modes');

it('drains on shutdown by default', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $result = runPhp(shutdownFlushCommand(), flushEnvironment($directory));

    expect($result['status'])->toBe(0)
        ->and(internalLogContents($directory))->toContain('Network error during batch send');
});

/**
 * Shutdown functions run in the order they were registered, and `init()` comes
 * first in a bootstrap: before the SDK's own fatal reporter, and before
 * anything the host registers.
 */
it('sends what is captured while the process shuts down from that same process', function (string $script, string $path, string $message): void {
    $directory = tempDirectory();

    $run = againstFakeApi(static fn (array $api): array => runPhp(
        ['-r', 'require "vendor/autoload.php"; $ranetrace = Ranetrace\Php\Ranetrace::init(); '.$script],
        array_merge(flushEnvironment($directory), $api),
    ));

    expect(array_column($run['requests'], 'path'))->toBe([$path])
        ->and($run['requests'][0]['body'])->toContain($message)
        ->and(glob($directory.'/*.json'))->toBe([$directory.'/state.json']);
})->with([
    'a fatal error' => [
        '$ranetrace->registerErrorHandlers(); function twice(): void {} eval("function twice(): void {}");',
        '/v1/errors/store',
        'Cannot redeclare function twice()',
    ],
    'an event tracked in a shutdown function of the host' => [
        'register_shutdown_function(fn () => $ranetrace->trackEvent("late_event"));',
        '/v1/events/store',
        'late_event',
    ],
    'an event tracked before a shutdown function of the host that calls exit' => [
        'register_shutdown_function(function () use ($ranetrace): void { $ranetrace->trackEvent("late_event"); exit; });',
        '/v1/events/store',
        'late_event',
    ],
]);

it('says why nothing is captured when the master switch holds a word it does not read', function (): void {
    $directory = tempDirectory().'/not-created-yet';

    $result = runPhp(shutdownFlushCommand(), [...flushEnvironment($directory), 'RANETRACE_ENABLED' => 'on']);

    expect($result['status'])->toBe(0)
        ->and(internalLogContents($directory))->toContain('{"setting":"RANETRACE_ENABLED","value":"on"}');
});

it('leaves the buffer alone on shutdown when the flush is disabled', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $result = runPhp(
        shutdownFlushCommand(),
        array_merge(flushEnvironment($directory), ['RANETRACE_FLUSH_ON_SHUTDOWN' => 'false']),
    );

    expect($result['status'])->toBe(0)
        ->and(internalLogContents($directory))->not->toContain('Network error during batch send');
});

/**
 * A spool outgrows what a request may use long before it reaches its item
 * cap, and running out of memory is a fatal the SDK cannot catch. So a run
 * that is going to send nothing must not read the spool to find that out.
 */
it('leaves a spool larger than the memory limit unread when it is going to send nothing', function (array $command, array $environment, int $status): void {
    $directory = tempDirectory();
    writeSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => str_repeat('x', 40_000_000)], 'timestamp' => time()]]);
    $size = filesize($directory.'/errors.jsonl');
    file_put_contents($directory.'/pauses.json', (string) json_encode([
        'global' => null,
        'features' => ['errors' => ['paused_until' => new DateTimeImmutable('+10 minutes')->format('c'), 'reason' => 'network']],
    ]));

    $result = runPhp(['-d', 'memory_limit=32M', ...$command], array_merge(flushEnvironment($directory), $environment));

    expect($result['stdout'])->toBe('')
        ->and($result['status'])->toBe($status)
        ->and(filesize($directory.'/errors.jsonl'))->toBe($size);
})->with([
    'a shutdown flush while the feature is paused' => [shutdownFlushCommand(), [], 0],
    'a shutdown flush without a key' => [shutdownFlushCommand(), ['RANETRACE_KEY' => ''], 0],
    'a cron flush without a key' => [['bin/ranetrace-flush'], ['RANETRACE_KEY' => ''], 1],
]);

function flushMissingKeyLine(): string
{
    return "ranetrace-flush: RANETRACE_KEY is not set in this command's environment, so nothing is sent. "
        .'This command reads the environment only: a key your application loads from a .env file or sets in its bootstrap does not reach it. '
        ."Set it in the cron job's environment.\n";
}

/**
 * The developer's own shell may hold a RANETRACE_KEY, and the subprocess
 * inherits the environment, so a keyless case passes the key as a blank value
 * rather than leaving it out.
 *
 * @param  array<string, string>  $overrides
 * @return array<string, string>
 */
function keylessFlushEnvironment(string $directory, array $overrides = []): array
{
    return array_merge(flushEnvironment($directory), ['RANETRACE_KEY' => ''], $overrides);
}

it('exits 1 with one line and leaves the spool and the pauses alone when items wait and no key is set', function (string $key): void {
    $directory = tempDirectory();
    spoolItem($directory);
    $before = (string) file_get_contents($directory.'/errors.jsonl');

    $result = runPhp(['bin/ranetrace-flush'], keylessFlushEnvironment($directory, ['RANETRACE_KEY' => $key]));

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toBe(flushMissingKeyLine())
        ->and($result['stdout'])->toBe('')
        ->and((string) file_get_contents($directory.'/errors.jsonl'))->toBe($before)
        ->and(is_file($directory.'/pauses.json'))->toBeFalse()
        ->and(internalLogContents($directory))
        ->toContain('Skipping run, no API key is configured')
        ->not->toContain('Network error during batch send');
})->with([
    'an empty key' => [''],
    'a key of whitespace' => ["  \t"],
]);

it('says the key is missing when the master switch is on and nothing waits', function (): void {
    $result = runPhp(['bin/ranetrace-flush'], keylessFlushEnvironment(tempDirectory()));

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toBe(flushMissingKeyLine());
});

it('stays quiet without a key when the site is switched off and nothing waits', function (): void {
    $directory = tempDirectory();

    $result = runPhp(['bin/ranetrace-flush'], keylessFlushEnvironment($directory, ['RANETRACE_ENABLED' => 'false']));

    expect($result['status'])->toBe(0)
        ->and($result['stderr'])->toBe('')
        ->and(internalLogContents($directory))->toBe('');
});

it('says the key is missing when the site is switched off but items wait', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $result = runPhp(['bin/ranetrace-flush'], keylessFlushEnvironment($directory, ['RANETRACE_ENABLED' => 'false']));

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toBe(flushMissingKeyLine())
        ->and(SpoolFile::inspect($directory.'/errors.jsonl')?->count())->toBe(1);
});

it('says the key is missing when the site is switched off and items of another type than the one named wait', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $result = runPhp(
        ['bin/ranetrace-flush', '--type=events'],
        keylessFlushEnvironment($directory, ['RANETRACE_ENABLED' => 'false']),
    );

    expect($result['status'])->toBe(1)
        ->and($result['stderr'])->toBe(flushMissingKeyLine());
});

it('sends at once on a keyed flush after a keyless one', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    runPhp(['bin/ranetrace-flush'], keylessFlushEnvironment($directory));
    $result = runPhp(['bin/ranetrace-flush'], flushEnvironment($directory));

    expect($result['status'])->toBe(0)
        ->and($result['stderr'])->toBe('')
        ->and(internalLogContents($directory))->toContain('Network error during batch send');
});

it('leaves the spool and the pauses alone on a shutdown flush without a key', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);
    $before = (string) file_get_contents($directory.'/errors.jsonl');

    $result = runPhp(shutdownFlushCommand(), keylessFlushEnvironment($directory));

    expect($result['status'])->toBe(0)
        ->and($result['stderr'])->toBe('')
        ->and((string) file_get_contents($directory.'/errors.jsonl'))->toBe($before)
        ->and(is_file($directory.'/pauses.json'))->toBeFalse();
});

it('names the missing key before the buffer it cannot use', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $result = withForeignLockFile($directory, fn (): array => runPhp(['bin/ranetrace-flush'], keylessFlushEnvironment($directory)));

    $lines = explode("\n", mb_rtrim($result['stderr'], "\n"));

    expect($result['status'])->toBe(1)
        ->and($lines)->toHaveCount(2)
        ->and($lines[0]."\n")->toBe(flushMissingKeyLine())
        ->and($lines[1])->toStartWith("ranetrace-flush: cannot write to the buffer in [{$directory}]");
})->skip(runsAsRoot(...), 'root ignores file modes');

it('sends one heartbeat from the cron flush with an empty buffer, and none on a second run within five minutes', function (): void {
    $directory = tempDirectory();

    $run = againstFakeApi(static fn (array $api): array => [
        runPhp(['bin/ranetrace-flush'], array_merge(flushEnvironment($directory), $api)),
        runPhp(['bin/ranetrace-flush'], array_merge(flushEnvironment($directory), $api)),
    ]);

    expect($run['requests'])->toBe([[
        'path' => '/v1/heartbeat',
        'user_agent' => 'Ranetrace-PHP/Heartbeat/1.0',
        'body' => (string) json_encode(['sdk' => 'php', 'sdk_version' => Composer\InstalledVersions::getPrettyVersion('ranetrace/ranetrace-php')]),
    ]])
        ->and($run['result'][0])->toBe(['status' => 0, 'stdout' => '', 'stderr' => ''])
        ->and($run['result'][1])->toBe(['status' => 0, 'stdout' => '', 'stderr' => ''])
        ->and(is_file($directory.'/pauses.json'))->toBeFalse();
});

/**
 * Whoever creates the buffer directory owns it. A flush that did so as another
 * user than the web server's would leave one no capture can be stored in.
 */
it('leaves a buffer directory that does not exist yet to the first capture, and still sends its heartbeat', function (): void {
    $directory = tempDirectory().'/not-created-yet';

    $run = againstFakeApi(static fn (array $api): array => [
        runPhp(['bin/ranetrace-flush'], [...flushEnvironment($directory), ...$api, 'RANETRACE_INTERNAL_STDERR_FALLBACK' => 'true']),
        runPhp(['bin/ranetrace-flush'], [...flushEnvironment($directory), ...$api, 'RANETRACE_INTERNAL_STDERR_FALLBACK' => 'true']),
    ]);

    expect(array_column($run['requests'], 'path'))->toBe(['/v1/heartbeat', '/v1/heartbeat'])
        ->and($run['result'])->each->toBe(['status' => 0, 'stdout' => '', 'stderr' => ''])
        ->and(file_exists($directory))->toBeFalse();
});

it('says that the key is missing without creating the buffer directory', function (): void {
    $directory = tempDirectory().'/not-created-yet';

    $result = runPhp(['bin/ranetrace-flush'], [...flushEnvironment($directory), 'RANETRACE_KEY' => '']);

    expect($result)->toBe(['status' => 1, 'stdout' => '', 'stderr' => flushMissingKeyLine()])
        ->and(file_exists($directory))->toBeFalse();
});

it('sends the heartbeat after the drain', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $run = againstFakeApi(static fn (array $api): array => runPhp(
        ['bin/ranetrace-flush'],
        array_merge(flushEnvironment($directory), $api),
    ));

    expect(array_column($run['requests'], 'path'))->toBe(['/v1/errors/store', '/v1/heartbeat'])
        ->and($run['result']['status'])->toBe(0);
});

it('sends a heartbeat on a run that drains one named type', function (): void {
    $directory = tempDirectory();

    $run = againstFakeApi(static fn (array $api): array => runPhp(
        ['bin/ranetrace-flush', '--type=events'],
        array_merge(flushEnvironment($directory), $api),
    ));

    expect(array_column($run['requests'], 'path'))->toBe(['/v1/heartbeat']);
});

/**
 * The flush at the end of a web request stops whenever a site has no visitors,
 * so a heartbeat from it would have the API call a quiet site stopped.
 */
it('never sends a heartbeat from the shutdown flush', function (bool $spooled, array $expected): void {
    $directory = tempDirectory();

    if ($spooled) {
        spoolItem($directory);
    }

    $run = againstFakeApi(static fn (array $api): array => runPhp(
        shutdownFlushCommand(),
        array_merge(flushEnvironment($directory), $api),
    ));

    expect(array_column($run['requests'], 'path'))->toBe($expected)
        ->and($run['result']['status'])->toBe(0);
})->with([
    'with an item to drain' => [true, ['/v1/errors/store']],
    'with an empty buffer' => [false, []],
]);

it('sends no heartbeat without a key', function (): void {
    $directory = tempDirectory();

    $run = againstFakeApi(static fn (array $api): array => runPhp(
        ['bin/ranetrace-flush'],
        array_merge(keylessFlushEnvironment($directory), $api),
    ));

    expect($run['requests'])->toBe([])
        ->and($run['result']['status'])->toBe(1)
        ->and($run['result']['stderr'])->toBe(flushMissingKeyLine());
});

it('sends no heartbeat while the master switch is off', function (): void {
    $directory = tempDirectory();

    $run = againstFakeApi(static fn (array $api): array => runPhp(
        ['bin/ranetrace-flush'],
        array_merge(flushEnvironment($directory), $api, ['RANETRACE_ENABLED' => 'false']),
    ));

    expect($run['requests'])->toBe([])
        ->and($run['result'])->toBe(['status' => 0, 'stdout' => '', 'stderr' => '']);
});

it('sends no heartbeat while everything is paused', function (): void {
    $directory = tempDirectory();
    file_put_contents($directory.'/pauses.json', (string) json_encode([
        'global' => ['paused_until' => new DateTimeImmutable('+10 minutes')->format('c'), 'reason' => '401'],
        'features' => [],
    ]));

    $run = againstFakeApi(static fn (array $api): array => runPhp(
        ['bin/ranetrace-flush'],
        array_merge(flushEnvironment($directory), $api),
    ));

    expect($run['requests'])->toBe([])
        ->and($run['result'])->toBe(['status' => 0, 'stdout' => '', 'stderr' => '']);
});

it('keeps the exit code, the spool and the pauses when the heartbeat is answered with a 500', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);
    $before = (string) file_get_contents($directory.'/errors.jsonl');

    // Only events are drained, so the spooled error is still there to compare.
    $run = againstFakeApi(
        static fn (array $api): array => runPhp(
            ['bin/ranetrace-flush', '--type=events'],
            array_merge(flushEnvironment($directory), $api),
        ),
        ['FAKE_API_HEARTBEAT_STATUS' => '500'],
    );

    $log = internalLogContents($directory);

    expect(array_column($run['requests'], 'path'))->toBe(['/v1/heartbeat'])
        ->and($run['result'])->toBe(['status' => 0, 'stdout' => '', 'stderr' => ''])
        ->and((string) file_get_contents($directory.'/errors.jsonl'))->toBe($before)
        ->and(is_file($directory.'/pauses.json'))->toBeFalse()
        ->and(mb_substr_count($log, "\n"))->toBe(1)
        ->and($log)->toContain('Heartbeat was not accepted {"status":500,"message":"Heartbeat refused"}');
});

it('keeps the exit code and sets no pause when the heartbeat cannot reach the api', function (): void {
    $directory = tempDirectory();

    $result = runPhp(['bin/ranetrace-flush'], flushEnvironment($directory));

    $log = internalLogContents($directory);

    expect($result)->toBe(['status' => 0, 'stdout' => '', 'stderr' => ''])
        ->and(is_file($directory.'/pauses.json'))->toBeFalse()
        ->and(mb_substr_count($log, "\n"))->toBe(1)
        ->and($log)->toContain('Heartbeat was not accepted {"status":0,');
});

/**
 * A flush run as another user drains nothing. It is not a worker that runs,
 * so it does not tell the API it is one.
 */
it('sends no heartbeat when it cannot use the buffer', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $run = withForeignLockFile($directory, fn (): array => againstFakeApi(static fn (array $api): array => runPhp(
        ['bin/ranetrace-flush'],
        array_merge(flushEnvironment($directory), $api),
    )));

    expect($run['requests'])->toBe([])
        ->and($run['result']['status'])->toBe(1);
})->skip(runsAsRoot(...), 'root ignores file modes');
