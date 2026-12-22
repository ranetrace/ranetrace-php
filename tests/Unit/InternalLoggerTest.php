<?php

declare(strict_types=1);

use Ranetrace\Php\Support\InternalLogger;

function loggerIn(string $directory, array $overrides = []): InternalLogger
{
    return new InternalLogger(testConfig(array_replace(['buffer_path' => $directory], $overrides)));
}

function logContents(string $directory): string
{
    $files = glob($directory.'/internal-*.log') ?: [];

    return $files === [] ? '' : (string) file_get_contents($files[0]);
}

/**
 * Point PHP's `error_log()` at a file for the duration of one test so the
 * stderr fallback can be observed instead of leaking into the test output.
 */
function captureErrorLog(): string
{
    $path = tempDirectory().'/error.log';

    ini_set('error_log', $path);

    return $path;
}

test('it writes the level, the message and the context to a daily file', function (): void {
    $directory = tempDirectory();

    loggerIn($directory)->error('Batch send failed', ['status' => 500]);

    expect(is_file($directory.'/internal-'.date('Y-m-d').'.log'))->toBeTrue()
        ->and(logContents($directory))->toContain('ERROR')
        ->toContain('Batch send failed')
        ->toContain('"status":500');
});

test('it creates the buffer directory when it does not exist yet', function (): void {
    $directory = tempDirectory().'/nested/deeper';

    loggerIn($directory)->info('hello');

    expect(is_dir($directory))->toBeTrue()
        ->and(logContents($directory))->toContain('hello');
});

test('it writes every severity through its named method', function (): void {
    $directory = tempDirectory();
    $logger = loggerIn($directory);

    $logger->debug('a');
    $logger->info('b');
    $logger->notice('c');
    $logger->warning('d');
    $logger->error('e');
    $logger->critical('f');

    expect(logContents($directory))
        ->toContain('DEBUG')->toContain('INFO')->toContain('NOTICE')
        ->toContain('WARNING')->toContain('ERROR')->toContain('CRITICAL');
});

test('records below the configured minimum level are dropped', function (): void {
    $directory = tempDirectory();
    $logger = loggerIn($directory, ['internal_logging' => ['level' => 'warning']]);

    $logger->debug('dropped debug');
    $logger->info('dropped info');
    $logger->warning('kept warning');
    $logger->critical('kept critical');

    expect(logContents($directory))
        ->not->toContain('dropped')
        ->toContain('kept warning')
        ->toContain('kept critical');
});

test('an unknown level is dropped rather than written', function (): void {
    $directory = tempDirectory();

    loggerIn($directory)->log('shout', 'nope');

    expect(logContents($directory))->toBe('');
});

test('nothing is written while internal logging is disabled', function (): void {
    $directory = tempDirectory();

    loggerIn($directory, ['internal_logging' => ['enabled' => false]])->error('silenced');

    expect(glob($directory.'/internal-*.log'))->toBe([]);
});

test('it says it is enabled unless internal logging is switched off', function (array $overrides, bool $enabled): void {
    expect(loggerIn(tempDirectory(), $overrides)->isEnabled())->toBe($enabled);
})->with([
    'by default' => [[], true],
    'switched on' => [['internal_logging' => ['enabled' => true]], true],
    'switched off' => [['internal_logging' => ['enabled' => false]], false],
]);

test('it falls back to stderr when the log file cannot be written', function (): void {
    $errorLog = captureErrorLog();

    // A path under a regular file can never become a directory.
    $blocked = tempDirectory().'/not-a-directory';
    file_put_contents($blocked, 'x');

    loggerIn($blocked.'/buffer')->error('unwritable sink', ['status' => 0]);

    expect((string) file_get_contents($errorLog))
        ->toContain('[Ranetrace Internal ERROR]')
        ->toContain('unwritable sink')
        ->toContain('"status":0');
});

test('the stderr fallback can be switched off entirely', function (): void {
    $errorLog = captureErrorLog();

    $blocked = tempDirectory().'/not-a-directory';
    file_put_contents($blocked, 'x');

    loggerIn($blocked.'/buffer', ['internal_logging' => ['stderr_fallback' => false]])->error('stays quiet');

    expect(is_file($errorLog) ? (string) file_get_contents($errorLog) : '')->not->toContain('stays quiet');
});

test('it prunes day files older than the retention window', function (): void {
    $directory = tempDirectory();

    file_put_contents($directory.'/internal-2000-01-01.log', 'ancient');
    file_put_contents($directory.'/internal-'.date('Y-m-d', strtotime('-2 days')).'.log', 'recent');
    file_put_contents($directory.'/unrelated.log', 'keep me');

    loggerIn($directory, ['internal_logging' => ['days' => 14]])->info('today');

    expect(is_file($directory.'/internal-2000-01-01.log'))->toBeFalse()
        ->and(is_file($directory.'/internal-'.date('Y-m-d', strtotime('-2 days')).'.log'))->toBeTrue()
        ->and(is_file($directory.'/unrelated.log'))->toBeTrue()
        ->and(is_file($directory.'/internal-'.date('Y-m-d').'.log'))->toBeTrue();
});

test('retention is skipped when the configured window is not positive', function (): void {
    $directory = tempDirectory();

    file_put_contents($directory.'/internal-2000-01-01.log', 'ancient');

    loggerIn($directory, ['internal_logging' => ['days' => 0]])->info('today');

    expect(is_file($directory.'/internal-2000-01-01.log'))->toBeTrue();
});

test('it never throws, whatever the sink does', function (): void {
    $errorLog = captureErrorLog();

    $logger = loggerIn('/dev/null/impossible');

    $logger->critical('still fine', ['nested' => ['deep' => true]]);

    expect((string) file_get_contents($errorLog))
        ->toContain('[Ranetrace Internal CRITICAL] still fine | Context: {"nested":{"deep":true}}');
});

test('currentLogFile names the day file inside the buffer directory', function (): void {
    $directory = tempDirectory();

    expect(loggerIn($directory)->currentLogFile(new DateTimeImmutable('2026-08-06 12:00:00')))
        ->toBe($directory.'/internal-2026-08-06.log');
});

test('it creates the buffer directory with the mode the buffer itself uses', function (): void {
    $previous = umask(022);

    try {
        $byBuffer = tempDirectory().'/spool';
        Ranetrace\Php\Support\JsonFile::ensureDirectory($byBuffer);

        $byLogger = tempDirectory().'/spool';
        loggerIn($byLogger, ['internal_logging' => ['stderr_fallback' => false]])->info('first');

        expect(fileperms($byLogger) & 0777)->toBe(fileperms($byBuffer) & 0777)
            ->and(fileperms($byLogger) & 0777)->toBe(0750);
    } finally {
        umask($previous);
    }
});

test('it writes nothing, not even to stderr, in a process that may not create the buffer directory', function (): void {
    $directory = tempDirectory().'/not-created-yet';
    $logger = loggerIn($directory, ['create_buffer_path' => false]);

    $logger->error('nobody reads this');

    expect(file_exists($directory))->toBeFalse()
        ->and($logger->isEnabled())->toBeFalse();

    mkdir($directory);
    $logger->error('this lands');

    expect(logContents($directory))->toContain('this lands');
});

test('it names a setting that is off because of a word it does not read, once a day', function (): void {
    withEnv('RANETRACE_LOGGING_ENABLED', 'on');
    $directory = tempDirectory();

    foreach (range(1, 3) as $process) {
        loggerIn($directory, ['enabled' => 'yes'])->warnAboutSettings();
    }

    $line = 'WARNING: A setting is off because its value is not true, false, 1 or 0';

    expect(mb_substr_count(logContents($directory), $line))->toBe(2)
        ->and(logContents($directory))
        ->toContain($line.' {"setting":"enabled","value":"yes"}')
        ->toContain($line.' {"setting":"RANETRACE_LOGGING_ENABLED","value":"on"}');

    file_put_contents((glob($directory.'/settings-*.warned') ?: [])[0], '2026-01-01');
    loggerIn($directory, ['enabled' => 'yes'])->warnAboutSettings();

    expect(mb_substr_count(logContents($directory), $line))->toBe(4);
});

test('it writes nothing about settings that were read', function (): void {
    $directory = tempDirectory();

    loggerIn($directory, ['enabled' => 'false', 'errors' => ['enabled' => '']])->warnAboutSettings();

    expect(glob($directory.'/*'))->toBe([]);
});

test('it names the setting that switched it off by accident on stderr', function (): void {
    $errorLog = captureErrorLog();
    $directory = tempDirectory();

    foreach (range(1, 2) as $process) {
        loggerIn($directory, ['internal_logging' => ['enabled' => 'on']])->warnAboutSettings();
    }

    expect(mb_substr_count((string) file_get_contents($errorLog), '{"setting":"internal_logging.enabled","value":"on"}'))->toBe(1);
});

test('it says nothing about settings when it was switched off', function (): void {
    $errorLog = captureErrorLog();
    $directory = tempDirectory();

    loggerIn($directory, ['enabled' => 'on', 'internal_logging' => ['enabled' => false]])->warnAboutSettings();

    expect(glob($directory.'/*'))->toBe([])
        ->and(is_file($errorLog) ? (string) file_get_contents($errorLog) : '')->toBe('');
});
