<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\FileBuffer;
use Ranetrace\Php\Support\InternalLogger;

/*
 * What PHP does with an exception nobody caught, once the handlers of the SDK
 * are installed. Only a process of its own can show that: the exception ends
 * it.
 */

/**
 * Run $code in a process of its own, with an SDK in `$ranetrace` that buffers
 * into $directory. PHP prints what it reports to stdout. The time limit ends a
 * handler that calls itself, which would otherwise never return.
 *
 * @return array{status: int, stdout: string, stderr: string}
 */
function runWithSdk(string $directory, string $code): array
{
    $autoload = var_export(dirname(__DIR__, 2).'/vendor/autoload.php', true);
    $settings = var_export([
        'key' => 'test-api-key-12345',
        'buffer_path' => $directory,
        'flush_on_shutdown' => false,
        'internal_logging' => ['enabled' => false],
    ], true);

    file_put_contents($directory.'/script.php', <<<PHP
        <?php

        require {$autoload};

        \$ranetrace = new Ranetrace\\Php\\Ranetrace({$settings});

        {$code}
        PHP);

    return runPhp(['-d', 'display_errors=1', '-d', 'log_errors=0', '-d', 'max_execution_time=5', $directory.'/script.php']);
}

/**
 * The messages of the errors spooled in $directory, which are taken out of it.
 *
 * @return list<string>
 */
function spooledErrorMessages(string $directory): array
{
    $config = testConfig(['buffer_path' => $directory, 'internal_logging' => ['enabled' => false]]);
    $spooled = new FileBuffer($config, new InternalLogger($config))->take('errors', 10);

    return array_map(static fn (array $item): string => $item['data']['message'], $spooled);
}

test('an uncaught exception is reported and still ends the process as PHP would', function (): void {
    $directory = tempDirectory();

    $run = runWithSdk($directory, <<<'PHP'
        $ranetrace->registerErrorHandlers();

        throw new RuntimeException('Nobody caught this');
        PHP);

    expect($run['status'])->toBe(255)
        ->and($run['stdout'])->toContain('Uncaught RuntimeException: Nobody caught this')
        ->and(spooledErrorMessages($directory))->toBe(['Nobody caught this']);
});

/**
 * A second SDK in the process that also buffers into $directory: what a host
 * makes when it runs its bootstrap once more, as a worker does per request.
 */
const ANOTHER_SDK = '$another = static fn (): Ranetrace\Php\Ranetrace => new Ranetrace\Php\Ranetrace($ranetrace->config()->all());'."\n";

test('one crash is reported once however many SDKs registered their handlers', function (string $crash, string $message): void {
    $directory = tempDirectory();

    $run = runWithSdk($directory, ANOTHER_SDK.<<<PHP
        \$ranetrace->registerErrorHandlers();
        \$another()->registerErrorHandlers();
        \$another()->registerErrorHandlers();

        {$crash}
        PHP);

    $messages = spooledErrorMessages($directory);

    expect($run['status'])->toBe(255)
        ->and($messages)->toHaveCount(1)
        ->and($messages[0])->toContain($message);
})->with([
    'an uncaught exception' => ["throw new RuntimeException('Nobody caught this');", 'Nobody caught this'],
    'a fatal error' => ["function twice(): void {} eval('function twice(): void {}');", 'Cannot redeclare function twice()'],
]);

test('the SDK that registered last reports', function (): void {
    $first = tempDirectory();
    $last = tempDirectory();

    runWithSdk($first, sprintf(<<<'PHP'
        $ranetrace->registerErrorHandlers();
        (new Ranetrace\Php\Ranetrace(['buffer_path' => %s] + $ranetrace->config()->all()))->registerErrorHandlers();

        throw new RuntimeException('Nobody caught this');
        PHP, var_export($last, true)));

    expect(spooledErrorMessages($first))->toBe([])
        ->and(spooledErrorMessages($last))->toBe(['Nobody caught this']);
});

test('the handler of the host is called once, wherever it stands between two registrations', function (string $code, string $expected): void {
    $directory = tempDirectory();

    $run = runWithSdk($directory, ANOTHER_SDK.$code."\n\nthrow new RuntimeException('Nobody caught this');");

    expect($run['stdout'])->toBe($expected)
        ->and(spooledErrorMessages($directory))->toBe(['Nobody caught this']);
})->with([
    'before the first' => [<<<'PHP'
        set_exception_handler(static function (Throwable $throwable): void { echo '[host: ', $throwable->getMessage(), ']'; });
        $ranetrace->registerErrorHandlers();
        $another()->registerErrorHandlers();
        $another()->registerErrorHandlers();
        PHP, '[host: Nobody caught this]'],
    'after the first, in its place' => [<<<'PHP'
        $ranetrace->registerErrorHandlers();
        set_exception_handler(static function (Throwable $throwable): void { echo '[host]'; });
        $another()->registerErrorHandlers();
        PHP, '[host]'],
    'after the first, and calling the one it replaced' => [<<<'PHP'
        set_exception_handler(static function (Throwable $throwable): void { echo '[host]'; });
        $ranetrace->registerErrorHandlers();
        $ours = set_exception_handler(static function (Throwable $throwable) use (&$ours): void { echo '[page]'; $ours($throwable); });
        $another()->registerErrorHandlers();
        PHP, '[page][host]'],
]);

test('an SDK is freed once another took its place', function (): void {
    $run = runWithSdk(tempDirectory(), <<<'PHP'
        $settings = ['flush_on_shutdown' => true] + $ranetrace->config()->all();
        $replaced = [];

        for ($request = 0; $request < 3; $request++) {
            $sdk = new Ranetrace\Php\Ranetrace($settings);
            $sdk->registerErrorHandlers();
            $replaced[] = WeakReference::create($sdk);
        }

        echo json_encode(array_map(static fn (WeakReference $reference): bool => $reference->get() === null, $replaced));
        PHP);

    expect($run['stdout'])->toBe('[true,true,false]');
});

test('an uncaught exception is reported once when the handlers were registered twice', function (): void {
    $directory = tempDirectory();

    $run = runWithSdk($directory, <<<'PHP'
        $ranetrace->registerErrorHandlers();
        $ranetrace->registerErrorHandlers();

        throw new RuntimeException('Nobody caught this');
        PHP);

    expect($run['status'])->toBe(255)
        ->and(spooledErrorMessages($directory))->toBe(['Nobody caught this']);
});
