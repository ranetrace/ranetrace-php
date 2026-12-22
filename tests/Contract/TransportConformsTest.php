<?php

declare(strict_types=1);

use Ranetrace\Php\Buffer\PauseStore;
use Ranetrace\Php\Contract\WireContract;
use Ranetrace\Php\Http\ApiClient;
use Ranetrace\Php\Http\EndpointTable;
use Ranetrace\Php\Http\Heartbeat;
use Ranetrace\Php\Http\PauseScope;
use Ranetrace\Php\Http\RawResponse;
use Ranetrace\Php\Http\ResponsePolicy;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\ItemByteBudget;
use Ranetrace\Php\Tests\Contract\DescriptorValidator;
use Ranetrace\Php\Tests\Doubles\ArrayBuffer;
use Ranetrace\Php\Tests\Doubles\FakeHttpClient;
use Ranetrace\Php\Worker\Worker;

/**
 * The worker's batch budgets are private, which is right for the class and
 * awkward for a conformance check. Reflection is the honest way to read them:
 * widening their visibility so a test can see them would make an internal
 * decision part of the package's public surface.
 */
function contractWorkerConstant(string $name): mixed
{
    return (new ReflectionClass(Worker::class))->getConstant($name);
}

test('the endpoint table names the path and wrapper the contract does', function (): void {
    $table = EndpointTable::contract();
    $contract = WireContract::endpoints()['endpoints'];
    $wrappers = WireContract::envelope()['wrappers'];

    expect($table->types())->toEqualCanonicalizing(WireContract::itemTypes());

    foreach ($table->types() as $type) {
        $endpoint = $table->get($type);

        expect($endpoint->path)->toBe($contract[$type]['path'])
            ->and($endpoint->wrapper)->toBe($contract[$type]['wrapper'])
            ->and($endpoint->wrapper)->toBe($wrappers[$type]);
    }
});

/**
 * The SDK name is deliberately absent from the table: it is per SDK, not per
 * endpoint, and `ranetrace/ranetrace-laravel` reads this same table to build
 * `Ranetrace-Laravel/...`. The fixture's format string is what both fill in.
 */
test('the endpoint table builds the contracted User-Agent for whichever SDK asks', function (): void {
    $contract = WireContract::headers();
    $table = EndpointTable::contract();

    foreach ($table->types() as $type) {
        $endpoint = $table->get($type);

        expect($endpoint->userAgent('PHP'))->toBe(str_replace(
            ['{SDK}', '{Feature}', '{version}'],
            ['PHP', $endpoint->feature, $contract['api_version']],
            $contract['request']['User-Agent']['format'],
        ))->and($endpoint->userAgent('Laravel'))->toStartWith('Ranetrace-Laravel/');
    }

    expect($contract['request']['User-Agent']['examples'])
        ->toContain($table->get('errors')->userAgent('PHP'))
        ->toContain($table->get('javascript_errors')->userAgent('PHP'));
});

/**
 * The response matrix, row by row, read straight off the fixture. Both SDKs
 * decide through this one policy, so a drift between them has to start as a
 * drift from the fixture and this test is where it stops.
 */
test('the response policy decides every contracted status the way the fixture states', function (string $status): void {
    $responses = WireContract::responses();
    $row = $responses['statuses'][$status];

    $outcome = (new ResponsePolicy)->decide([
        'status' => match ($status) {
            'network' => 0,
            'default' => 503,
            default => (int) $status,
        },
        'data' => [],
        'headers' => ['retry-after' => ''],
    ]);

    expect($outcome->pauseScope->value)->toBe($row['pause_scope'] ?? 'none')
        ->and($outcome->drop)->toBe($row['drop'])
        ->and($outcome->rebuffer)->toBe($row['rebuffer'] === true);

    // The 429 row states no fixed length: it reads the response instead, and
    // the substitute below is asserted separately.
    if ($row['pause_seconds'] !== null) {
        expect($outcome->pauseSeconds)->toBe($row['pause_seconds'])
            ->and($row['pause_seconds'])->toBe($responses['pause_seconds_default']);
    }
})->with(['401', '403', '413', '422', '429', 'default', 'network']);

/**
 * The statement sits outside the matrix because a keyless client never gets a
 * response to decide on. A worker that reached the `network` row instead would
 * re-buffer and pause the feature, which is what this pins against.
 */
test('the worker without an api key does what the contract states: no request, no item taken, no pause', function (string $key): void {
    expect(WireContract::responses()['without_api_key'])->toBeString()->not->toBe('');

    $directory = tempDirectory();
    $config = testConfig(['key' => $key, 'buffer_path' => $directory, 'internal_logging' => ['enabled' => false]]);
    $http = FakeHttpClient::respondingWith(200);
    $log = new InternalLogger($config);
    $buffer = new ArrayBuffer;
    $pauses = new PauseStore($config);
    $envelope = ['id' => 'waiting', 'data' => WireContract::item('events')['examples']['minimal'], 'timestamp' => time() - 60];
    $buffer->items['events'] = [$envelope];

    new Worker($config, $buffer, $pauses, new ApiClient($config, $http, $log), $log)->run();

    expect($http->requests)->toBe([])
        ->and($buffer->items['events'])->toBe([$envelope])
        ->and($pauses->featurePause('events'))->toBeNull()
        ->and($pauses->globalPause())->toBeNull();
})->with([
    'no key' => [''],
    'a key of whitespace' => [' '],
]);

/**
 * Every non-200 carries the contracted error body, the 401 of a rejected key
 * and the 429 of the route throttle included. Its message is read for the
 * diagnostics log only, so the log is where it has to arrive.
 */
test('the worker writes the message of a 401 and a 429 error body to the internal log', function (int $status, string $message): void {
    expect(WireContract::responses()['error_body']['shape']['error'])->toHaveKey('message');

    $directory = tempDirectory();
    $config = testConfig([
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => true, 'level' => 'debug', 'stderr_fallback' => false],
    ]);
    $http = FakeHttpClient::respondingWith($status, ['success' => false, 'error' => ['message' => $message]]);
    $log = new InternalLogger($config);
    $buffer = new ArrayBuffer;
    $buffer->items['events'] = [['id' => 'waiting', 'data' => WireContract::item('events')['examples']['minimal'], 'timestamp' => time() - 60]];

    new Worker($config, $buffer, new PauseStore($config), new ApiClient($config, $http, $log), $log)->run('events');

    expect((string) file_get_contents($log->currentLogFile()))->toContain('"message":"'.$message.'"');
})->with([
    'a rejected key' => [401, 'Unauthenticated'],
    'the route throttle' => [429, 'Too many requests'],
]);

test('the response policy substitutes the contracted floor for an absent Retry-After', function (mixed $header, ?int $expected): void {
    $responses = WireContract::responses();
    $floor = $responses['rate_limit_floor_seconds'];

    expect(ResponsePolicy::RATE_LIMIT_FLOOR_SECONDS)->toBe($floor)
        ->and(ResponsePolicy::PAUSE_SECONDS)->toBe($responses['pause_seconds_default'])
        ->and($responses['statuses']['429']['pause_seconds_floor'])->toBe($floor);

    $outcome = (new ResponsePolicy)->decide([
        'status' => 429,
        'data' => [],
        'headers' => ['retry-after' => $header],
    ]);

    expect($outcome->pauseSeconds)->toBe($expected ?? $floor);
})->with([
    'the endpoint named a pause length' => ['120', 120],
    // A missing header is stored as '' and casts to zero, which is the whole
    // reason the substitute exists.
    'the endpoint sent no Retry-After' => ['', null],
    'the endpoint sent a zero Retry-After' => ['0', null],
    // Not a lower bound: a small positive value is honoured as sent.
    'the endpoint named a short pause' => ['5', 5],
]);

test('the response policy reads the 200 counters and unprocessed indexes the contract describes', function (): void {
    $shape = WireContract::responses()['success_body']['shape'];

    $outcome = (new ResponsePolicy)->decide([
        'status' => 200,
        'data' => [
            'success' => true,
            'items' => ['received' => 4, 'processed' => 2, 'failed' => 1, 'unprocessed' => 1],
            'unprocessed_indexes' => [3],
        ],
        'headers' => ['retry-after' => ''],
    ]);

    expect(array_keys($shape['items']))->toEqualCanonicalizing(['received', 'processed', 'ignored', 'failed', 'unprocessed'])
        ->and($outcome->stampLastBatch)->toBeTrue()
        ->and($outcome->pauseScope)->toBe(PauseScope::None)
        ->and($outcome->rebuffer)->toBeFalse()
        // Absent counters read as zero rather than as a missing key.
        ->and($outcome->counters?->ignored)->toBe(0)
        ->and($outcome->counters?->hasFailures())->toBeTrue()
        ->and($outcome->unprocessedIndexes)->toBe([3])
        ->and($outcome->unprocessedItems([
            3 => ['id' => 'd', 'data' => ['message' => 'fourth'], 'timestamp' => 0],
        ]))->toBe([['id' => 'd', 'data' => ['message' => 'fourth'], 'timestamp' => 0]]);
});

test('the worker batch budgets equal the envelope contract', function (): void {
    $envelope = WireContract::envelope();

    expect(Worker::MAX_ITEMS_PER_RUN)->toBe($envelope['max_items_per_batch'])
        ->and(contractWorkerConstant('MAX_BATCH_BYTES'))->toBe($envelope['client_trim_bytes'])
        ->and($envelope['client_trim_bytes'])->toBeLessThan($envelope['server_max_body_bytes']);
});

test('the capture item budget equals the envelope contract', function (): void {
    $policy = WireContract::envelope()['client_item_policy'];

    expect(ItemByteBudget::MAX_ITEM_BYTES)->toBe($policy['max_item_bytes'])
        ->and(ItemByteBudget::MAX_ITEM_FIELD_BYTES)->toBe($policy['max_item_field_bytes'])
        ->and($policy['max_item_field_bytes'])->toBeLessThan($policy['max_item_bytes'])
        // The drop-rather-than-mark half of the policy is the part no constant
        // can express, so the contract states it and this pins the statement.
        ->and($policy['never_send_marker_key'])->toBeTrue();
});

test('an item the budget dropped is never replaced with a marker payload', function (): void {
    $budget = new ItemByteBudget(new InternalLogger(testConfig([
        'buffer_path' => tempDirectory(),
        'internal_logging' => ['enabled' => false],
    ])));

    $item = [];

    for ($field = 0; $field < 20; $field++) {
        $item['field_'.$field] = str_repeat('x', 5_000);
    }

    // Null, not an item carrying `_truncated` or any other stand-in key: the
    // errors endpoint matches field sets strictly, so a marker key would only
    // get the item refused out of the SDK's sight.
    expect($budget->cap('errors', $item))->toBeNull();
});

/**
 * The backend refuses a `_truncated` marker where a field has a shape, and the
 * whole item with it. `DescriptorValidator` cannot see that for breadcrumbs: a
 * nested rule says nothing there about an entry that is not an array.
 */
test('the budget puts no marker in a field the contract gives a shape', function (): void {
    $budget = new ItemByteBudget(new InternalLogger(testConfig([
        'buffer_path' => tempDirectory(),
        'internal_logging' => ['enabled' => false],
    ])));

    foreach (WireContract::itemTypes() as $type) {
        $fields = WireContract::item($type)['fields'];
        $full = WireContract::item($type)['examples']['full'];

        $shaped = array_filter(DescriptorValidator::topLevelKeys($fields), static fn (string $field): bool => isset($fields[$field]['keys'])
            || array_any($fields, static fn (array $rule, string $name): bool => str_starts_with($name, $field.'.') && isset($rule['type'])));

        foreach ($shaped as $field) {
            // Dropping the item is allowed: frames that cannot be encoded cost it.
            $item = $budget->cap($type, [...$full, $field => ['entry' => INF]]) ?? $full;

            expect($item[$field] ?? [])->not->toHaveKey('_truncated', message: "{$type}.{$field}")
                ->and(DescriptorValidator::violationsOf($type, $item))->toBe([]);
        }
    }
});

test('every fixed-length pause the contract names is the same default length', function (): void {
    $responses = WireContract::responses();

    foreach (['401', '403', '413', '422', 'default', 'network'] as $status) {
        expect($responses['statuses'][$status]['pause_seconds'])->toBe($responses['pause_seconds_default']);
    }
});

test('the api client sends exactly the contracted headers', function (): void {
    $config = testConfig(['buffer_path' => tempDirectory(), 'internal_logging' => ['enabled' => false]]);
    $http = FakeHttpClient::respondingWith(200);

    (new ApiClient($config, $http, new InternalLogger($config)))
        ->sendBatch('/errors/store', 'errors', 'Ranetrace-PHP/Errors/1.0', 10, [['message' => 'boom']]);

    $contract = WireContract::headers();
    $sent = $http->requests[0]['headers'];

    expect(array_keys($sent))->toEqualCanonicalizing(array_keys($contract['request']))
        ->and($sent['Content-Type'])->toBe($contract['request']['Content-Type']['value'])
        ->and($sent['Accept'])->toBe($contract['request']['Accept']['value'])
        ->and($sent['Ranetrace-API-Version'])->toBe($contract['request']['Ranetrace-API-Version']['value'])
        ->and($sent['Ranetrace-API-Version'])->toBe($contract['api_version'])
        ->and($sent['Authorization'])->toBe(str_replace('{api key}', 'test-api-key-12345', $contract['request']['Authorization']['format']))
        ->and($contract['request']['User-Agent']['examples'])->toContain($sent['User-Agent']);
});

test('the api client wraps a batch under the single contracted key', function (): void {
    $config = testConfig(['buffer_path' => tempDirectory(), 'internal_logging' => ['enabled' => false]]);
    $http = FakeHttpClient::respondingWith(200);
    $wrapper = WireContract::envelope()['wrappers']['javascript_errors'];

    (new ApiClient($config, $http, new InternalLogger($config)))->sendBatch(
        WireContract::endpoints()['endpoints']['javascript_errors']['path'],
        $wrapper,
        'Ranetrace-PHP/JavaScriptErrors/1.0',
        10,
        [WireContract::item('javascript_errors')['examples']['minimal']],
    );

    expect(array_keys($http->payload()))->toBe([$wrapper])
        ->and($http->payload()[$wrapper])->toHaveCount(1);
});

test('the heartbeat names the path, the feature, the interval and the version limit the contract does', function (): void {
    $contract = WireContract::heartbeat();

    expect(Heartbeat::PATH)->toBe($contract['path'])
        ->and(Heartbeat::FEATURE)->toBe($contract['user_agent_feature'])
        ->and(Heartbeat::INTERVAL_SECONDS)->toBe($contract['interval_seconds'])
        ->and(Heartbeat::MAX_VERSION_LENGTH)->toBe($contract['fields']['sdk_version']['max'])
        ->and($contract['method'])->toBe(WireContract::endpoints()['method']);
});

/**
 * The endpoint matches the body strictly, so the keys are compared as a set
 * and an example is sent back out through the class that builds the body.
 */
test('the heartbeat body is exactly the contracted fields for whichever SDK sends it', function (string $sdk, string $example): void {
    $contract = WireContract::heartbeat();
    $expected = $contract['examples'][$example];

    $body = new Heartbeat($sdk, $expected['sdk_version'])->body();

    expect($contract['strict_fields'])->toBeTrue()
        ->and(array_keys($body))->toBe(array_keys($contract['fields']))
        ->and($body)->toBe($expected)
        ->and($contract['fields']['sdk']['in'])->toContain($body['sdk']);
})->with([
    'this package' => ['PHP', 'php'],
    'the laravel package' => ['Laravel', 'laravel'],
]);

test('the heartbeat never sends a version the contract would refuse', function (string $version): void {
    $rule = WireContract::heartbeat()['fields']['sdk_version'];

    $sent = new Heartbeat('PHP', $version)->body()['sdk_version'];

    expect(mb_strlen($sent))->toBeGreaterThanOrEqual($rule['min'])->toBeLessThanOrEqual($rule['max']);
})->with([
    'no version' => [''],
    'a long branch name' => ['dev-'.str_repeat('feature-', 20)],
]);

test('the heartbeat user agent fills the contracted format', function (): void {
    $contract = WireContract::headers();

    $agent = new Heartbeat('PHP', 'v1.7.0')->userAgent();

    expect($agent)->toBe(str_replace(
        ['{SDK}', '{Feature}', '{version}'],
        ['PHP', WireContract::heartbeat()['user_agent_feature'], $contract['api_version']],
        $contract['request']['User-Agent']['format'],
    ))->and($contract['request']['User-Agent']['examples'])->toContain($agent);
});

test('the api client sends a heartbeat with exactly the contracted headers and the contracted path', function (): void {
    $config = testConfig(['buffer_path' => tempDirectory(), 'internal_logging' => ['enabled' => false]]);
    $http = FakeHttpClient::respondingWith(200);

    (new ApiClient($config, $http, new InternalLogger($config)))->sendHeartbeat(new Heartbeat('PHP', 'v1.7.0'));

    $contract = WireContract::headers();
    $sent = $http->requests[0]['headers'];

    expect(array_keys($sent))->toEqualCanonicalizing(array_keys($contract['request']))
        ->and($sent['Content-Type'])->toBe($contract['request']['Content-Type']['value'])
        ->and($sent['Accept'])->toBe($contract['request']['Accept']['value'])
        ->and($sent['Ranetrace-API-Version'])->toBe($contract['api_version'])
        ->and($sent['Authorization'])->toBe(str_replace('{api key}', 'test-api-key-12345', $contract['request']['Authorization']['format']))
        ->and($http->requests[0]['url'])->toBe(WireContract::endpoints()['base_url_default'].WireContract::heartbeat()['path']);
});

/**
 * The fixture says the answer changes nothing. Every status it names is put
 * to the worker, with an item waiting, and nothing may have moved afterwards.
 */
test('the worker does nothing with a heartbeat answer, as the contract states', function (string $status): void {
    $policy = WireContract::heartbeat()['client_policy'];

    expect(WireContract::heartbeat()['statuses'])->toHaveKey($status)
        ->and($policy['pause_scope'])->toBeNull()
        ->and($policy['rebuffer'])->toBeFalse()
        ->and($policy['retry'])->toBeFalse();

    $config = testConfig(['buffer_path' => tempDirectory(), 'internal_logging' => ['enabled' => false]]);
    $http = match ($status) {
        'network' => new FakeHttpClient(RawResponse::transportFailure('Connection refused'), new RawResponse(200, '{"success":true}')),
        default => new FakeHttpClient(
            new RawResponse($status === 'default' ? 503 : (int) $status, '{"success":false,"error":{"message":"No"}}', ['retry-after' => '1']),
            new RawResponse(200, '{"success":true}'),
        ),
    };
    $log = new InternalLogger($config);
    $buffer = new ArrayBuffer;
    $pauses = new PauseStore($config);
    $envelope = ['id' => 'waiting', 'data' => WireContract::item('events')['examples']['minimal'], 'timestamp' => time() - 60];
    $buffer->items['events'] = [$envelope];
    $worker = new Worker($config, $buffer, $pauses, new ApiClient($config, $http, $log), $log);

    $worker->heartbeat();
    $worker->heartbeat();

    expect($http->requests)->toHaveCount(1)
        ->and($buffer->items['events'])->toBe([$envelope])
        ->and($pauses->globalPause())->toBeNull()
        ->and($pauses->featurePause('events'))->toBeNull();
})->with(['200', '401', '422', '429', 'default', 'network']);
