<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\FileBuffer;
use Ranetrace\Php\Buffer\SpoolFile;
use Ranetrace\Php\Ranetrace;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Tests\Doubles\FakeHttpClient;

/*
 * What the buffer holds after a process that used it was killed, or ran into a
 * limit no code of its own can catch. Only a process of its own can show that.
 */

/**
 * The settings of an SDK on the buffer in $directory that sends to $baseUrl.
 *
 * @return array<string, mixed>
 */
function crashSettings(string $directory, string $baseUrl = 'http://127.0.0.1:1/v1'): array
{
    return [
        'key' => 'test-api-key-12345',
        'buffer_path' => $directory,
        'base_url' => $baseUrl,
        'flush_on_shutdown' => false,
        'internal_logging' => ['enabled' => false],
    ];
}

/**
 * Write a script that runs $code with that SDK in `$ranetrace`.
 */
function crashScript(string $directory, string $code, string $baseUrl = 'http://127.0.0.1:1/v1'): string
{
    $autoload = var_export(dirname(__DIR__, 2).'/vendor/autoload.php', true);
    $settings = var_export(crashSettings($directory, $baseUrl), true);
    $script = tempDirectory().'/script.php';

    file_put_contents($script, <<<PHP
        <?php

        require {$autoload};

        \$ranetrace = new Ranetrace\\Php\\Ranetrace({$settings});

        {$code}
        PHP);

    return $script;
}

/**
 * Run $during while another process is in the middle of a flush of the buffer in
 * $directory: its request has arrived at a listener that never answers. The
 * process is killed with SIGKILL afterwards, unless $during did that.
 *
 * @param  Closure(Closure(): void): void  $during  Receives what kills the process.
 */
function duringSlowSend(string $directory, Closure $during): void
{
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    $process = proc_open(
        [PHP_BINARY, crashScript($directory, '$ranetrace->flush();', 'http://'.stream_socket_get_name($listener, false).'/v1')],
        [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
        $pipes,
    );
    $isKilled = false;
    $kill = static function () use ($process, &$isKilled): void {
        proc_terminate($process, 9);

        while (proc_get_status($process)['running']) {
            usleep(5_000);
        }

        $isKilled = true;
    };

    try {
        $connection = stream_socket_accept($listener, 10);

        expect(fgets($connection))->toStartWith('POST /v1/errors/store');

        $during($kill);
    } finally {
        if (! $isKilled) {
            $kill();
        }

        proc_close($process);
        fclose($listener);
    }
}

function crashBuffer(string $directory): FileBuffer
{
    $config = testConfig(crashSettings($directory));

    return new FileBuffer($config, new InternalLogger($config));
}

it('sends the batch of a process that was killed while sending, first and unchanged', function (int $captured): void {
    $directory = tempDirectory();
    $envelopes = array_map(static fn (int $index): array => [
        'id' => sprintf('aaaaaaaa-bbbb-4ccc-8ddd-%012d', $index),
        'data' => ['message' => 'item '.$index],
        'timestamp' => time() - 60,
    ], range(1, $captured));
    writeSpool($directory, 'errors', $envelopes);

    duringSlowSend($directory, function (Closure $kill) use ($directory, $envelopes): void {
        $buffer = crashBuffer($directory);
        $buffer->addItem('errors', ['message' => 'captured meanwhile']);

        $kill();

        expect($buffer->count('errors'))->toBe(count($envelopes) + 1)
            ->and($buffer->isEmpty('errors'))->toBeFalse()
            ->and($buffer->oldestTimestamp('errors'))->toBe($envelopes[0]['timestamp']);
    });

    $buffer = crashBuffer($directory);
    $taken = [];

    while (($batch = $buffer->take('errors', 5000)) !== []) {
        array_push($taken, ...$batch);
        $buffer->settle('errors');
    }

    expect(array_slice($taken, 0, $captured))->toBe($envelopes)
        ->and($taken)->toHaveCount($captured + 1)
        ->and($taken[$captured]['data'])->toBe(['message' => 'captured meanwhile']);
})->with([
    'everything that waited was in the batch' => [3],
    'more waited than one batch holds' => [1200],
]);

it('sends the batch of a killed process on the next run, once', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    duringSlowSend($directory, static fn (Closure $kill) => $kill());

    $http = new FakeHttpClient;
    $ranetrace = new Ranetrace(crashSettings($directory))->withHttpClient($http);
    $ranetrace->flush();
    $ranetrace->flush();

    expect($http->requests)->toHaveCount(1)
        ->and($http->payload())->toBe(['errors' => [['message' => 'spooled']]])
        ->and($ranetrace->buffer()->isEmpty('errors'))->toBeTrue();
});

it('leaves a batch alone while its sender still waits for the answer', function (): void {
    $directory = tempDirectory();
    spoolItem($directory);

    duringSlowSend($directory, function () use ($directory): void {
        $http = new FakeHttpClient;
        $ranetrace = new Ranetrace(crashSettings($directory))->withHttpClient($http);

        // As old as a batch can look, since its age says nothing.
        foreach (glob($directory.'/errors.batch-*') ?: [] as $batch) {
            touch($batch, time() - 86_400);
        }

        $ranetrace->flush();

        expect($http->requests)->toBe([])
            ->and($ranetrace->buffer()->count('errors'))->toBe(0)
            ->and($ranetrace->buffer()->isEmpty('errors'))->toBeTrue()
            ->and($ranetrace->buffer()->oldestTimestamp('errors'))->toBeNull();

        $ranetrace->buffer()->addItem('errors', ['message' => 'captured meanwhile']);
        $ranetrace->flush();

        expect($http->payload())->toBe(['errors' => [['message' => 'captured meanwhile']]]);
    });
});

it('captures into a backlog larger than the memory limit, and sends the head of it', function (): void {
    $directory = tempDirectory();
    $big = str_repeat('x', 40_000);
    writeSpool($directory, 'errors', array_map(static fn (int $index): array => [
        'id' => 'item-'.$index,
        'data' => ['message' => $big, 'number' => $index],
        'timestamp' => time() - 60,
    ], range(1, 1500)));

    $run = runPhp(['-d', 'memory_limit=48M', crashScript($directory, <<<'PHP'
        $added = $ranetrace->buffer()->addItem('errors', ['message' => 'one more']);

        echo json_encode([$added, $ranetrace->buffer()->count('errors'), $ranetrace->buffer()->oldestTimestamp('errors') !== null]);

        $taken = $ranetrace->buffer()->take('errors', 1000, 4_500_000);
        echo json_encode([count($taken) < 113, count($taken) > 100, $taken[0]['id']]);
        PHP)]);

    expect($run['stdout'])->toBe('[true,1501,true][true,true,"item-1"]')
        ->and($run['status'])->toBe(0);
});

it('takes over a buffer file of an older release that is larger than the memory limit', function (): void {
    $directory = tempDirectory();
    $big = str_repeat('{"x\\'.str_repeat('y', 200), 200);
    $file = fopen($directory.'/errors.json', 'w');

    foreach (range(1, 1500) as $index) {
        fwrite($file, ($index === 1 ? '[' : ',').json_encode(['id' => 'item-'.$index, 'data' => ['message' => $big], 'timestamp' => time() - 60]));
    }

    fwrite($file, ']');
    fclose($file);

    $run = runPhp(['-d', 'memory_limit=48M', crashScript($directory, <<<'PHP'
        $buffer = $ranetrace->buffer();
        $buffer->addItem('errors', ['message' => 'captured after the upgrade']);

        echo json_encode([$buffer->count('errors'), $buffer->oldestTimestamp('errors') !== null]);

        $ids = [];

        while (($taken = $buffer->take('errors', 1000, 4_500_000)) !== []) {
            array_push($ids, ...array_column($taken, 'id'));
            $buffer->settle('errors');
        }

        echo json_encode([count($ids), count(array_unique($ids)), $ids[0], $ids[1499], $buffer->isEmpty('errors')]);
        PHP)]);

    expect($run['stdout'])->toBe('[1501,true][1501,1501,"item-1","item-1500",true]')
        ->and($run['status'])->toBe(0)
        ->and(glob($directory.'/errors.*'))->toBe([$directory.'/errors.lock']);
});

/**
 * `ulimit -f` ends a write halfway, as a full disk does.
 */
it('loses only the items that did not fit when the disk is full', function (): void {
    $directory = tempDirectory();
    $script = crashScript($directory, <<<'PHP'
        $added = 0;

        while ($ranetrace->buffer()->addItem('errors', ['message' => str_repeat('x', 700), 'number' => $added])) {
            $added++;
        }

        echo $added;
        PHP);

    $run = runPhp(['-r', sprintf('passthru("trap \'\' XFSZ; ulimit -f 40; exec ".escapeshellarg(PHP_BINARY)." %s 2>&1");', $script)]);
    $buffer = crashBuffer($directory);

    expect((int) $run['stdout'])->toBeGreaterThan(10)
        ->and($buffer->count('errors'))->toBe((int) $run['stdout'])
        ->and($buffer->addItem('errors', ['message' => 'after the disk had room again']))->toBeTrue();

    $taken = $buffer->take('errors', 1000);

    expect(array_column(array_column(array_slice($taken, 0, -1), 'data'), 'number'))->toBe(range(0, (int) $run['stdout'] - 1))
        ->and($taken[count($taken) - 1]['data'])->toBe(['message' => 'after the disk had room again']);
});

/**
 * A host can switch single functions off, and one of them was the way to list
 * a directory.
 */
it('loses nothing over failed runs on a host that disabled scandir and glob', function (): void {
    $directory = tempDirectory();

    $run = runPhp(['-d', 'disable_functions=scandir,glob,opendir', crashScript($directory, <<<'PHP'
        foreach (range(1, 5) as $number) {
            $ranetrace->buffer()->addItem('errors', ['number' => $number]);
            $ranetrace->flush();
            $ranetrace->pauses()->clearFeaturePause('errors');
        }

        echo $ranetrace->buffer()->count('errors');
        PHP)]);

    expect($run['stdout'])->toBe('5');
});

/**
 * JSON says little about the memory its items take: a visitor can post 40 KB
 * that is 2.4 MB of arrays once it is decoded.
 */
it('gets every batch of items that are large once decoded through a flush of 128 MB', function (array $context, int $captured): void {
    $directory = tempDirectory();
    writeSpool($directory, 'javascript_errors', array_map(static fn (int $index): array => [
        'id' => 'item-'.$index,
        'data' => ['message' => 'item '.$index, 'context' => $context],
        'timestamp' => time() - 60,
    ], range(1, $captured)));
    $buffer = crashBuffer($directory);

    $run = againstFakeApi(function (array $api) use ($directory, $buffer): array {
        $flushes = [];

        while (! $buffer->isEmpty('javascript_errors') && count($flushes) < 30) {
            $flushes[] = runPhp(
                ['-d', 'memory_limit=128M', 'bin/ranetrace-flush', '--type=javascript_errors'],
                ['RANETRACE_KEY' => 'test-api-key-12345', 'RANETRACE_BUFFER_PATH' => $directory, ...$api],
            );
        }

        return $flushes;
    });

    $sent = [];

    foreach ($run['requests'] as $request) {
        if ($request['path'] === '/v1/javascript-errors/store') {
            array_push($sent, ...array_column(json_decode($request['body'], true)['javascript_errors'], 'message'));
        }
    }

    expect(array_unique(array_column($run['result'], 'status')))->toBe([0])
        ->and(implode('', array_column($run['result'], 'stderr')))->toBe('')
        ->and($sent)->toBe(array_map(static fn (int $index): string => 'item '.$index, range(1, $captured)));
})->with([
    'small lists' => [array_fill(0, 9_900, [1]), 60],
    'small objects' => [array_fill(0, 5_000, ['a' => 1]), 60],
    'lists in lists' => [array_fill(0, 200, json_decode(str_repeat('[', 100).str_repeat(']', 100))), 40],
    'numbers' => [array_fill(0, 20_000, 1), 150],
    'one long string' => [[str_repeat('x', 40_000)], 150],
]);

it('sends the largest item a browser can post by itself', function (): void {
    $directory = tempDirectory();
    $data = ['context' => array_fill(0, 350, json_decode(str_repeat('[', 100).str_repeat(']', 100)))];
    writeSpool($directory, 'errors', [['id' => 'a', 'data' => $data, 'timestamp' => 1], ['id' => 'b', 'data' => $data, 'timestamp' => 1]]);

    $run = runPhp(['-d', 'memory_limit=32M', crashScript($directory, <<<'PHP'
        echo count($ranetrace->buffer()->take('errors', 1000, 1000));
        PHP)]);

    expect($run['stdout'])->toBe('1');
});

/**
 * A disk that lost power can leave a stretch of the file without any newline.
 */
it('passes over a line larger than the memory limit', function (Closure $write): void {
    $directory = tempDirectory();
    $write($directory);

    $run = runPhp(['-d', 'memory_limit=48M', crashScript($directory, <<<'PHP'
        $buffer = $ranetrace->buffer();
        $buffer->addItem('errors', ['message' => 'captured after it']);
        $buffer->oldestTimestamp('errors');
        $ids = [];

        while (($taken = $buffer->take('errors', 1000, 4_500_000)) !== []) {
            array_push($ids, ...array_column($taken, 'data'));
            $buffer->settle('errors');
        }

        echo json_encode([$ids, $buffer->isEmpty('errors')]);
        PHP)]);

    expect($run['stdout'])->toBe('[[{"message":"before it"},{"message":"captured after it"}],true]')
        ->and($run['status'])->toBe(0);
})->with([
    'in the queue' => [function (string $directory): void {
        writeSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'before it'], 'timestamp' => 1]]);
        SpoolFile::open($directory.'/errors.jsonl')->append(str_repeat("\0", 60_000_000)."\n", 1);
    }],
    'of an item that is far too large once decoded' => [function (string $directory): void {
        writeSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'before it'], 'timestamp' => 1], ['id' => 'b', 'data' => ['x' => array_fill(0, 1_000_000, [1])], 'timestamp' => 1]]);
    }],
    'in the file of an older release' => [function (string $directory): void {
        writeOldSpool($directory, 'errors', [['id' => 'a', 'data' => ['message' => 'before it'], 'timestamp' => 1]]);
        file_put_contents($directory.'/errors.json', '{"'.str_repeat("\0", 60_000_000), FILE_APPEND);
    }],
]);

/**
 * Sending is what makes room again, so it may not need any itself.
 */
it('sends from a queue of more than one batch while the disk is full', function (): void {
    $directory = tempDirectory();
    writeSpool($directory, 'errors', array_map(static fn (int $number): array => [
        'id' => 'item-'.$number,
        'data' => ['message' => str_repeat('x', 1_000), 'number' => $number],
        'timestamp' => 1,
    ], range(1, 120)));
    $script = crashScript($directory, <<<'PHP'
        $buffer = $ranetrace->buffer();
        $sent = [];

        while (($taken = $buffer->take('errors', 50)) !== []) {
            array_push($sent, ...array_column(array_column($taken, 'data'), 'number'));
            $buffer->settle('errors');
        }

        echo json_encode([$sent === range(1, 120), $buffer->isEmpty('errors')]);
        PHP);

    $run = runPhp(['-r', sprintf('passthru("trap \'\' XFSZ; ulimit -f 40; exec ".escapeshellarg(PHP_BINARY)." %s 2>&1");', $script)]);

    expect($run['stdout'])->toBe('[true,true]');
});

/**
 * The flush at the end of a web request gets what the application left.
 */
it('takes no more than fits in what the application left of the memory limit', function (): void {
    $directory = tempDirectory();
    writeSpool($directory, 'errors', array_map(static fn (int $index): array => [
        'id' => 'item-'.$index,
        'data' => ['context' => array_fill(0, 9_900, [1])],
        'timestamp' => 1,
    ], range(1, 30)));

    $run = runPhp(['-d', 'memory_limit=128M', crashScript($directory, <<<'PHP'
        $application = str_repeat('x', 108_000_000);
        $ranetrace->flush();
        echo $ranetrace->buffer()->count('errors'), ' ', ($ranetrace->pauses()->featurePause('errors') ?? [])['reason'] ?? 'no send';
        PHP)]);

    expect($run['stdout'])->toBe('30 network');
});
