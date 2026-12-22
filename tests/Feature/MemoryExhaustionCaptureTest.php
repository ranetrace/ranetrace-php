<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\FileBuffer;
use Ranetrace\Php\Support\InternalLogger;

/*
 * A process that ran out of memory has none left to load and run the code that
 * reports it. Only a process of its own can show that: the fatal ends it.
 */

/**
 * Run $code in a process of its own under the given `memory_limit`, with the
 * handlers of `$reporter`, which buffers into $directory, installed.
 *
 * @return array{status: int, stdout: string, stderr: string}
 */
function runWithMemoryLimit(string $limit, string $directory, string $code): array
{
    $autoload = var_export(dirname(__DIR__, 2).'/vendor/autoload.php', true);
    $settings = var_export([
        'key' => 'test-api-key-12345',
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => false],
    ], true);

    file_put_contents($directory.'/script.php', <<<PHP
        <?php

        require {$autoload};

        \$config = new Ranetrace\\Php\\Config({$settings});
        \$log = new Ranetrace\\Php\\Support\\InternalLogger(\$config);
        \$reporter = new Ranetrace\\Php\\Errors\\ErrorReporter(
            \$config,
            new Ranetrace\\Php\\Buffer\\FileBuffer(\$config, \$log),
            new Ranetrace\\Php\\Support\\SecretScrubber(\$config, \$log),
            \$log,
        );
        \$reporter->register();

        {$code}
        PHP);

    return runPhp(['-d', 'memory_limit='.$limit, '-d', 'display_errors=0', '-d', 'log_errors=0', $directory.'/script.php']);
}

/**
 * One large allocation that fails leaves most of the limit free. Many small
 * ones, as a list built row by row makes, leave next to nothing. How little
 * depends on the size of a row, so a few sizes are tried.
 */
test('a process whose memory was filled by many small values still reports that it ran out', function (string $limit, int $nameLength): void {
    $directory = tempDirectory();

    $run = runWithMemoryLimit($limit, $directory, "\$nameLength = {$nameLength};\n".<<<'PHP'
        // Sized up front: an array that grows asks for one large block, and
        // the block it could not get stays free for the report. Many short
        // chains, since freeing one long chain recurses until it crashes.
        final class ImportedRow
        {
            public ?ImportedRow $previous = null;

            public string $name = '';
        }

        $rows = array_fill(0, 50_000, null);

        for ($index = 0; ; $index = ($index + 1) % 50_000) {
            $row = new ImportedRow;
            $row->previous = $rows[$index];
            $row->name = str_repeat('y', $nameLength).$index;
            $rows[$index] = $row;
        }
        PHP);

    $config = testConfig(['buffer_path' => $directory, 'internal_logging' => ['enabled' => false]]);
    $spooled = new FileBuffer($config, new InternalLogger($config))->take('errors', 10);

    expect($run['status'])->toBe(255)
        ->and($spooled)->toHaveCount(1)
        ->and($spooled[0]['data']['message'])->toStartWith('Allowed memory size of ')
        ->and($spooled[0]['data']['type'])->toBe(ErrorException::class);
})->with(['64M', '128M'])->with([20, 40, 60]);

test('the memory limit is raised for a report of exhausted memory and for nothing else', function (string $limit, string $message, string $expected): void {
    $error = var_export(['type' => E_ERROR, 'message' => $message, 'file' => '/app/src/Import.php', 'line' => 12], true);

    $run = runWithMemoryLimit($limit, tempDirectory(), "\$reporter->reportFatalError({$error});\necho ini_get('memory_limit');");

    expect($run['stdout'])->toBe($expected);
})->with([
    'exhausted memory' => ['64M', 'Allowed memory size of 67108864 bytes exhausted (tried to allocate 56 bytes)', (string) (72 * 1024 * 1024)],
    'a limit raised since the fatal' => ['256M', 'Allowed memory size of 67108864 bytes exhausted (tried to allocate 56 bytes)', (string) (264 * 1024 * 1024)],
    'no limit at all' => ['-1', 'Allowed memory size of 67108864 bytes exhausted (tried to allocate 56 bytes)', '-1'],
    'another fatal' => ['64M', 'Uncaught TypeError', '64M'],
]);
