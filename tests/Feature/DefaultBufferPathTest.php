<?php

declare(strict_types=1);

/*
 * The buffer of an SDK that was given no `buffer_path`. PHP reads the system
 * temp directory once per process, so each case runs in one of its own.
 */

/**
 * Run $code with an SDK in `$ranetrace` that has a fake transport in `$http`, in
 * a process whose temp directory is $temp.
 *
 * @param  array<string, mixed>  $overrides
 * @return array{status: int, stdout: string, stderr: string}
 */
function runWithTempDirectory(string $temp, string $code, array $overrides = []): array
{
    $autoload = var_export(dirname(__DIR__, 2).'/vendor/autoload.php', true);
    $settings = var_export(array_replace([
        'key' => 'test-api-key-12345',
        'flush_on_shutdown' => false,
        'internal_logging' => ['enabled' => false],
    ], $overrides), true);

    file_put_contents($temp.'/script.php', <<<PHP
        <?php

        require {$autoload};

        \$http = new Ranetrace\\Php\\Tests\\Doubles\\FakeHttpClient;
        \$ranetrace = new Ranetrace\\Php\\Ranetrace({$settings})->withHttpClient(\$http);

        {$code}
        PHP);

    return runPhp([$temp.'/script.php'], ['TMPDIR' => $temp]);
}

/**
 * The buffer folder of the releases that had one for every key, holding one
 * error.
 */
function oldDefaultFolder(string $temp): string
{
    $folder = $temp.'/ranetrace-buffer';
    mkdir($folder, 0770);
    touch($folder.'/errors.lock');
    writeOldSpool($folder, 'errors', [['id' => 'a', 'data' => ['message' => 'captured before the upgrade'], 'timestamp' => time() - 60]]);

    return $folder;
}

it('gives every key a folder of its own, that does not show the key', function (): void {
    $temp = tempDirectory();

    foreach (['first-key-1234567890', 'second-key-1234567890'] as $key) {
        runWithTempDirectory($temp, "\$ranetrace->trackEvent('sale');", ['key' => $key]);
    }

    $folders = array_map(basename(...), glob($temp.'/ranetrace-buffer*') ?: []);

    expect($folders)->toHaveCount(2)
        ->each->toMatch('/\Aranetrace-buffer-[0-9a-f]{12}\z/')
        ->and(implode('', $folders))->not->toContain(bin2hex('first'));
});

it('sends what waits in the folder of an earlier release once, and leaves its pauses there', function (): void {
    $temp = tempDirectory();
    $old = oldDefaultFolder($temp);
    file_put_contents($old.'/pauses.json', (string) json_encode([
        'global' => ['paused_until' => new DateTimeImmutable('+10 minutes')->format('c'), 'reason' => '401'],
        'features' => [],
    ]));

    $run = runWithTempDirectory($temp, <<<'PHP'
        echo json_encode([$ranetrace->buffer()->isEmpty('errors'), $ranetrace->buffer()->count('errors')]);

        $ranetrace->report(new Exception('captured after it'));
        $ranetrace->flush();
        $ranetrace->flush();

        echo json_encode(array_column($http->payload()['errors'], 'message')), count($http->requests);
        PHP);

    expect($run['stdout'])->toBe('[false,1]["captured before the upgrade","captured after it"]1')
        ->and(is_file($old.'/errors.json'))->toBeFalse();
});

it('leaves the old folder alone when it cannot be sure of it', function (string $code, array $overrides): void {
    $temp = tempDirectory();
    $old = oldDefaultFolder($temp);
    $before = (string) file_get_contents($old.'/errors.json');

    $run = runWithTempDirectory($temp, $code.<<<'PHP'

        $ranetrace->flush();

        echo count($http->requests);
        PHP, [...$overrides, ...isset($overrides['buffer_path']) ? ['buffer_path' => $temp.'/configured'] : []]);

    expect($run['stdout'])->toBe('0')
        ->and(file_get_contents($old.'/errors.json'))->toBe($before);
})->with([
    'a buffer path was configured' => ['', ['buffer_path' => 'configured']],
    'another process is using it' => ["\$other = fopen(sys_get_temp_dir().'/ranetrace-buffer/errors.lock', 'c');\nflock(\$other, LOCK_EX);", ['batch' => ['lock_wait' => 0]]],
]);

/**
 * The commands never create the folder, so they cannot move anything into it.
 */
it('leaves what waits in the old folder to the application when a command runs first', function (): void {
    $temp = tempDirectory();
    $old = oldDefaultFolder($temp);
    $before = (string) file_get_contents($old.'/errors.json');
    $environment = ['TMPDIR' => $temp, 'RANETRACE_KEY' => 'test-api-key-12345', 'RANETRACE_BASE_URL' => 'http://127.0.0.1:1/v1'];

    $flush = runPhp(['bin/ranetrace-flush'], $environment);

    expect($flush)->toBe(['status' => 0, 'stdout' => '', 'stderr' => ''])
        ->and(runPhp(['bin/ranetrace-test'], $environment)['stdout'])->toContain("  Waiting  1 error\n")
        ->and(glob($temp.'/ranetrace-buffer*'))->toBe([$old])
        ->and(file_get_contents($old.'/errors.json'))->toBe($before);

    // The end of any web request does, a capture or not.
    runWithTempDirectory($temp, '', ['flush_on_shutdown' => true]);

    expect(is_file($old.'/errors.json'))->toBeFalse();
});
