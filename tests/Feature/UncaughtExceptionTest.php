<?php

declare(strict_types=1);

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
 * The messages of the errors spooled in $directory.
 *
 * @return list<string>
 */
function spooledErrorMessages(string $directory): array
{
    $spooled = json_decode((string) @file_get_contents($directory.'/errors.json'), true) ?? [];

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
