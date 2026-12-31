<?php

declare(strict_types=1);

/*
 * What is reported of an error that ends the process. Only a process of its
 * own can show that.
 */

/**
 * Run $code in a process of its own with the SDK's handlers installed, and
 * return the errors it buffered. The script lies in a project of its own.
 *
 * @param  array<int, string>  $settings  Extra `php -d` settings.
 * @return list<array<string, mixed>>
 */
function errorsOfDyingProcess(string $code, array $settings = []): array
{
    $root = frameProject();
    $buffer = tempDirectory();
    $autoload = var_export(dirname(__DIR__, 2).'/vendor/autoload.php', true);
    $config = var_export([
        'key' => 'test-api-key-12345',
        'buffer_path' => $buffer,
        'project_root' => $root,
        'flush_on_shutdown' => false,
        'internal_logging' => ['enabled' => false],
    ], true);

    $script = writeProjectFile($root, 'import.php', "<?php\nrequire {$autoload};\n(new Ranetrace\\Php\\Ranetrace({$config}))->registerErrorHandlers();\n{$code}\n");

    $run = runPhp([
        '-d', 'display_errors=0', '-d', 'log_errors=0', '-d', 'zend.exception_ignore_args=0',
        ...array_merge(...array_map(static fn (string $setting): array => ['-d', $setting], $settings)),
        $script,
    ]);

    expect($run['status'])->toBe(255);

    return takeSpooledErrors($buffer);
}

const FATAL_IN_NESTED_CALL = <<<'PHP'
    final class Importer
    {
        public function run(string $credential): void
        {
            eval('final class Importer {}');
        }
    }

    (new Importer)->run('live-credential');
    PHP;

test('a fatal error arrives with the stack that led to it and not with the reporter', function (): void {
    $errors = errorsOfDyingProcess(FATAL_IN_NESTED_CALL);

    expect($errors)->toHaveCount(1)
        ->and($errors[0]['message'])->toContain('Cannot redeclare class Importer')
        ->and(array_column($errors[0]['frames'], 'function'))->toBe(['eval', 'run'])
        ->and($errors[0]['trace'])->toContain('import.php')
        ->and($errors[0]['trace'])->toContain('Importer->run()')
        ->and(json_encode($errors[0]['frames']).$errors[0]['trace'])->not->toContain('ErrorReporter');
})->skip(PHP_VERSION_ID < 80500, 'PHP keeps the stack of a fatal error from 8.5 on');

test('a fatal error arrives without a stack when PHP keeps none', function (): void {
    $errors = errorsOfDyingProcess(FATAL_IN_NESTED_CALL, ['fatal_error_backtraces=0']);

    expect($errors)->toHaveCount(1)
        ->and($errors[0]['trace'])->toBe('')
        ->and($errors[0]['frames'])->toBeNull();
});

test('an E_USER_ERROR ends the process and is reported', function (): void {
    $errors = errorsOfDyingProcess("trigger_error('The import cannot go on', E_USER_ERROR);");

    expect($errors)->toHaveCount(1)
        ->and($errors[0]['message'])->toBe('The import cannot go on')
        ->and($errors[0]['type'])->toBe(ErrorException::class)
        ->and($errors[0]['file'])->toBe('import.php');
});

test('an E_USER_ERROR that the error handler of the host takes is not reported', function (): void {
    $errors = errorsOfDyingProcess(<<<'PHP'
        set_error_handler(static fn (): bool => true);
        trigger_error('The import cannot go on', E_USER_ERROR);
        exit(255);
        PHP);

    expect($errors)->toBe([]);
});

/*
 * PHP writes the whole text of the exception, its trace with the arguments
 * included, into the message of the fatal error. The value is spelled
 * backwards, because the source lines of the script are sent.
 */
test('an exception that no handler takes brings no values passed to functions', function (): void {
    $errors = errorsOfDyingProcess(<<<'PHP'
        set_exception_handler(null);
        (static function (string $pin): void { throw new RuntimeException('Wrong code'); })(strrev('2retnuh'));
        PHP);

    expect($errors)->toHaveCount(1)
        ->and($errors[0]['message'])->toMatch('/^Uncaught RuntimeException: Wrong code in import\.php:(\d+)\nStack trace:\n#0 import\.php\(\1\): \{closure:import\.php:\1\}\(\)\n#1 \{main\}\n  thrown$/D')
        ->and(json_encode($errors[0]))->not->toContain('hunter2');
});
