<?php

declare(strict_types=1);

use Ranetrace\Php\JavaScript\Relay;
use Ranetrace\Php\Support\FingerprintGenerator;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\ItemByteBudget;
use Ranetrace\Php\Support\SecretScrubber;
use Ranetrace\Php\Tests\Doubles\ArrayBuffer;

/**
 * The exact key set the javascript-errors endpoint accepts, in wire order.
 *
 * @var array<int, string>
 */
const JAVASCRIPT_ERROR_KEYS = [
    'id',
    'message',
    'stack',
    'type',
    'filename',
    'line',
    'column',
    'user_agent',
    'url',
    'timestamp',
    'environment',
    'user_id',
    'session_id',
    'breadcrumbs',
    'context',
    'browser_info',
];

/**
 * @param  array<string, mixed>  $overrides  Merged into `javascript_errors`.
 * @param  array<string, mixed>  $root  Merged into the root config.
 */
function relay(ArrayBuffer $buffer, array $overrides = [], array $root = []): Relay
{
    $config = testConfig(array_replace([
        'environment' => 'testing',
        'javascript_errors' => array_replace(['enabled' => true], $overrides),
        'internal_logging' => ['enabled' => false],
    ], $root));

    return new Relay(
        $config,
        $buffer,
        new SecretScrubber($config, new InternalLogger($config)),
        new FingerprintGenerator($config),
        new InternalLogger($config),
    );
}

/**
 * @param  array<string, mixed>  $overrides
 * @return array<string, mixed>
 */
function relayServer(array $overrides = []): array
{
    return array_replace([
        'HTTP_HOST' => 'app.test',
        'HTTP_ORIGIN' => 'https://app.test',
        'HTTP_USER_AGENT' => 'Test Browser',
    ], $overrides);
}

/**
 * @param  array<string, mixed>  $overrides
 * @return array<string, mixed>
 */
function relayPayload(array $overrides = []): array
{
    return array_replace([
        'message' => 'Cannot read properties of undefined',
        'stack' => 'Error: boom\n at app.js:1:1',
        'type' => 'TypeError',
        'filename' => 'https://app.test/app.js',
        'line' => 12,
        'column' => 34,
        'url' => 'https://app.test/checkout',
        'timestamp' => '2026-08-06T10:00:00+00:00',
    ], $overrides);
}

/**
 * @return array<string, mixed>
 */
function firstJavascriptError(ArrayBuffer $buffer): array
{
    return $buffer->payloads('javascript_errors')[0];
}

test('it rejects the report when the sdk itself is off', function (array $root): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer, [], $root)->handleRequest(relayServer(), relayPayload());

    expect($response->status)->toBe(403)
        ->and($response->body)->toBe(['success' => false, 'message' => 'Ranetrace is not enabled'])
        ->and($buffer->count('javascript_errors'))->toBe(0);
})->with([
    'sdk disabled' => [['enabled' => false]],
    'no api key' => [['key' => '']],
]);

test('it rejects the report when javascript error tracking is off', function (): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer, ['enabled' => false])->handleRequest(relayServer(), relayPayload());

    expect($response->status)->toBe(403)
        ->and($response->body)->toBe(['success' => false, 'message' => 'JavaScript error tracking is not enabled']);
});

test('it accepts a request whose origin matches the host it was sent to', function (string $origin, string $host): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer)->handleRequest(
        relayServer(['HTTP_ORIGIN' => $origin, 'HTTP_HOST' => $host]),
        relayPayload(),
    );

    expect($response->status)->toBe(200)
        ->and($response->body)->toBe(['success' => true, 'message' => 'Error received']);
})->with([
    'plain' => ['https://app.test', 'app.test'],
    'default port spelled out' => ['https://app.test:443', 'app.test'],
    'explicit port on both sides' => ['http://app.test:8080', 'app.test:8080'],
    'case insensitive' => ['https://APP.test', 'app.TEST'],
]);

test('it rejects a cross origin report, which is what replaces the csrf token here', function (): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer)->handleRequest(
        relayServer(['HTTP_ORIGIN' => 'https://evil.test']),
        relayPayload(),
    );

    expect($response->status)->toBe(403)
        ->and($response->body)->toBe(['success' => false, 'message' => 'Origin not allowed'])
        ->and($buffer->count('javascript_errors'))->toBe(0);
});

test('it rejects an origin header it cannot parse rather than failing open', function (): void {
    $response = relay(new ArrayBuffer)->handleRequest(
        relayServer(['HTTP_ORIGIN' => 'not-an-origin']),
        relayPayload(),
    );

    expect($response->status)->toBe(403)
        ->and($response->body['message'])->toBe('Origin not allowed');
});

test('it falls back to the referer when there is no origin header', function (): void {
    $response = relay(new ArrayBuffer)->handleRequest(
        ['HTTP_HOST' => 'app.test', 'HTTP_REFERER' => 'https://evil.test/page'],
        relayPayload(),
    );

    expect($response->status)->toBe(403)
        ->and($response->body['message'])->toBe('Origin not allowed');
});

test('a request with neither origin nor referer is allowed', function (): void {
    $response = relay(new ArrayBuffer)->handleRequest(['HTTP_HOST' => 'app.test'], relayPayload());

    expect($response->status)->toBe(200);
});

test('a configured allowed origin is accepted, in either spelling', function (string $allowed): void {
    $response = relay(new ArrayBuffer, ['allowed_origins' => [$allowed]])->handleRequest(
        relayServer(['HTTP_ORIGIN' => 'https://cdn.other.test']),
        relayPayload(),
    );

    expect($response->status)->toBe(200);
})->with([
    'full origin' => ['https://cdn.other.test'],
    'bare authority' => ['cdn.other.test'],
]);

test('the referer fills a blank url before validation runs', function (mixed $url): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer)->handleRequest(
        relayServer(['HTTP_REFERER' => 'https://app.test/from-referer']),
        relayPayload(['url' => $url]),
    );

    expect($response->status)->toBe(200)
        ->and(firstJavascriptError($buffer)['url'])->toBe('https://app.test/from-referer');
})->with([
    'null' => [null],
    'empty' => [''],
    'whitespace' => ['   '],
]);

test('a blank url with no referer fails validation, so url is always present', function (): void {
    $response = relay(new ArrayBuffer)->handleRequest(relayServer(), relayPayload(['url' => null]));

    expect($response->status)->toBe(422)
        ->and($response->body['success'])->toBeFalse()
        ->and($response->body['message'])->toBe('Validation failed')
        ->and($response->body['errors'])->toHaveKey('url');
});

test('it reports the fields that failed validation', function (array $overrides, array $expectedKeys): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer)->handleRequest(relayServer(), relayPayload($overrides));

    expect($response->status)->toBe(422)
        ->and($response->body['message'])->toBe('Validation failed')
        ->and(array_keys($response->body['errors']))->toBe($expectedKeys)
        ->and($buffer->count('javascript_errors'))->toBe(0);
})->with([
    'missing message' => [['message' => null], ['message']],
    'blank message' => [['message' => '  '], ['message']],
    'message too long' => [['message' => str_repeat('a', 2001)], ['message']],
    'message not a string' => [['message' => ['nope']], ['message']],
    'stack too long' => [['stack' => str_repeat('a', 10001)], ['stack']],
    'type too long' => [['type' => str_repeat('a', 101)], ['type']],
    'filename too long' => [['filename' => str_repeat('a', 501)], ['filename']],
    'line not an integer' => [['line' => 'twelve'], ['line']],
    'column not an integer' => [['column' => 1.5], ['column']],
    'url too long' => [['url' => 'https://app.test/'.str_repeat('a', 2001)], ['url']],
    'timestamp not a string' => [['timestamp' => 1754472000], ['timestamp']],
    'timestamp too long' => [['timestamp' => str_repeat('a', 65)], ['timestamp']],
    'breadcrumbs not an array' => [['breadcrumbs' => 'nope'], ['breadcrumbs']],
    'context not an array' => [['context' => 'nope'], ['context']],
    'browser_info not an array' => [['browser_info' => 'nope'], ['browser_info']],
    'several at once' => [['message' => null, 'line' => 'twelve'], ['message', 'line']],
]);

test('it validates every breadcrumb by its index', function (): void {
    $response = relay(new ArrayBuffer)->handleRequest(relayServer(), relayPayload([
        'breadcrumbs' => [
            ['timestamp' => '2026-08-06T10:00:00Z', 'category' => 'user', 'message' => 'Click'],
            ['category' => str_repeat('a', 101), 'message' => str_repeat('b', 501), 'data' => 'nope'],
        ],
    ]));

    expect($response->status)->toBe(422)
        ->and(array_keys($response->body['errors']))->toBe([
            'breadcrumbs.1.timestamp',
            'breadcrumbs.1.category',
            'breadcrumbs.1.message',
            'breadcrumbs.1.data',
        ]);
});

test('it rejects an oversized breadcrumb timestamp', function (): void {
    // Nothing downstream bounds these, so an unbounded field lets one request
    // buffer an item limited only by post_max_size.
    $response = relay(new ArrayBuffer)->handleRequest(relayServer(), relayPayload([
        'breadcrumbs' => [
            ['timestamp' => str_repeat('a', 65), 'category' => 'user', 'message' => 'Click'],
        ],
    ]));

    expect($response->status)->toBe(422)
        ->and(array_keys($response->body['errors']))->toBe(['breadcrumbs.0.timestamp']);
});

test('it validates the browser info fields', function (): void {
    $response = relay(new ArrayBuffer)->handleRequest(relayServer(), relayPayload([
        'browser_info' => [
            'screen_width' => 'wide',
            'hardware_concurrency' => [],
            'connection_type' => str_repeat('a', 51),
        ],
    ]));

    expect($response->status)->toBe(422)
        ->and(array_keys($response->body['errors']))->toBe([
            'browser_info.screen_width',
            'browser_info.hardware_concurrency',
            'browser_info.connection_type',
        ]);
});

test('a valid but noisy message is acknowledged and dropped', function (string $message): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer)->handleRequest(relayServer(), relayPayload(['message' => $message]));

    expect($response->status)->toBe(200)
        ->and($response->body)->toBe(['success' => true, 'message' => 'Error ignored based on pattern'])
        ->and($buffer->count('javascript_errors'))->toBe(0);
})->with([
    'exact' => ['ResizeObserver loop limit exceeded'],
    'substring' => ['Uncaught Error: Loading chunk 42 failed'],
    'different case' => ['SCRIPT ERROR.'],
]);

test('a configured pattern list replaces the defaults', function (): void {
    $buffer = new ArrayBuffer;

    $relay = relay($buffer, ['ignored_errors' => ['only this']]);

    expect($relay->handleRequest(relayServer(), relayPayload(['message' => 'Script error.']))->body['message'])
        ->toBe('Error received')
        ->and($relay->handleRequest(relayServer(), relayPayload(['message' => 'ONLY THIS one']))->body['message'])
        ->toBe('Error ignored based on pattern');
});

/**
 * The relay reads the list the script is handed (`JavaScript\IgnoredErrors`),
 * so an entry that would silence or break the script is no pattern here
 * either. A number is not read as its digits.
 */
test('an ignored errors entry that is not a non-empty string ignores nothing', function (): void {
    $buffer = new ArrayBuffer;

    $relay = relay($buffer, ['ignored_errors' => ['', null, 404, ['nested'], 'only this']]);

    expect($relay->handleRequest(relayServer(), relayPayload(['message' => 'Request failed with status 404']))->body['message'])
        ->toBe('Error received')
        ->and($relay->handleRequest(relayServer(), relayPayload(['message' => 'ONLY THIS one']))->body['message'])
        ->toBe('Error ignored based on pattern');
});

test('an ignored errors value that is not a list leaves the relay on the built-in patterns', function (mixed $configured): void {
    $relay = relay(new ArrayBuffer, ['ignored_errors' => $configured]);

    expect($relay->handleRequest(relayServer(), relayPayload(['message' => 'Script error.']))->body['message'])
        ->toBe('Error ignored based on pattern')
        ->and($relay->handleRequest(relayServer(), relayPayload(['message' => 'cart.total is not a function']))->body['message'])
        ->toBe('Error received');
})->with([
    'false' => [false],
    'null' => [null],
    'an empty string' => [''],
    'a comma string' => ['a,b'],
]);

test('an empty ignored errors list ignores nothing at the relay', function (): void {
    $relay = relay(new ArrayBuffer, ['ignored_errors' => []]);

    expect($relay->handleRequest(relayServer(), relayPayload(['message' => 'Script error.']))->body['message'])
        ->toBe('Error received');
});

/**
 * The browser script draws against the sample rate before it sends a report.
 * A second draw here keeps the square of the rate, about a quarter at 0.5.
 */
test('at any rate above zero the relay buffers every report it is sent', function (float|string $rate): void {
    $buffer = new ArrayBuffer;
    $relay = relay($buffer, ['sample_rate' => $rate]);

    foreach (range(1, 40) as $number) {
        expect($relay->handleRequest(relayServer(), relayPayload(['message' => "Error number {$number}"]))->body)
            ->toBe(['success' => true, 'message' => 'Error received']);
    }

    expect($buffer->count('javascript_errors'))->toBe(40);
})->with([
    'a half' => [0.5],
    'a hundredth' => [0.01],
    'not a number' => ['half'],
]);

/**
 * A rate of zero asks for no JavaScript errors at all, and the script is not
 * the only thing that can post here: a page from a cache still carries the
 * rate it was rendered with, and a bot or the host's own code can post
 * straight to the relay.
 */
test('at a sample rate of zero the relay stores nothing', function (int|float|string $rate): void {
    $buffer = new ArrayBuffer;

    $response = relay($buffer, ['sample_rate' => $rate])->handleRequest(relayServer(), relayPayload());

    expect($response->status)->toBe(200)
        ->and($response->body)->toBe(['success' => true, 'message' => 'Error sampled out'])
        ->and($buffer->count('javascript_errors'))->toBe(0);
})->with(['a float' => [0.0], 'an integer' => [0], 'below zero' => [-1.0], 'a numeric string' => ['0']]);

test('it buffers exactly the sixteen wire keys, in order', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload());

    expect($buffer->count('javascript_errors'))->toBe(1)
        ->and(array_keys(firstJavascriptError($buffer)))->toBe(JAVASCRIPT_ERROR_KEYS);
});

/**
 * The API reads two items with one id as one report sent twice, and counts
 * two occurrences only when their ids differ.
 */
test('two reports alike in every field each carry their own uuid', function (): void {
    $buffer = new ArrayBuffer;
    $relay = relay($buffer);

    $relay->handleRequest(relayServer(), relayPayload());
    $relay->handleRequest(relayServer(), relayPayload());

    [$first, $second] = $buffer->payloads('javascript_errors');

    expect($first['id'])->toMatch(UUID_V4_PATTERN)
        ->and($second['id'])->toMatch(UUID_V4_PATTERN)
        ->and($second['id'])->not->toBe($first['id']);
});

/**
 * A browser that chose the id could send the id of a report it wants ignored
 * before that report arrives.
 */
test('it never takes the id from the browser payload', function (): void {
    $buffer = new ArrayBuffer;
    $claimed = '5f0c2a9e-7d41-4b83-a6e2-0c9d3f1b8a57';

    relay($buffer)->handleRequest(relayServer(), relayPayload(['id' => $claimed]));

    expect(firstJavascriptError($buffer)['id'])->toMatch(UUID_V4_PATTERN)
        ->not->toBe($claimed);
});

test('it keeps the browser reported fields and adds the server side ones', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer, [], ['user_resolver' => fn (): array => ['id' => 77, 'email' => 'a@b.test']])
        ->handleRequest(relayServer(), relayPayload());

    expect(firstJavascriptError($buffer))->toMatchArray([
        'message' => 'Cannot read properties of undefined',
        'type' => 'TypeError',
        'filename' => 'https://app.test/app.js',
        'line' => 12,
        'column' => 34,
        'user_agent' => 'Test Browser',
        'url' => 'https://app.test/checkout',
        'timestamp' => '2026-08-06T10:00:00+00:00',
        'environment' => 'testing',
        'user_id' => 77,
        'breadcrumbs' => [],
        'context' => [],
    ]);
});

test('the type defaults to Error and the timestamp to now', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload(['type' => null, 'timestamp' => null]));

    $item = firstJavascriptError($buffer);

    expect($item['type'])->toBe('Error')
        ->and($item['timestamp'])->toMatch('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$/');
});

/**
 * The API reads a timestamp as Laravel's `date` rule does: `strtotime()` takes
 * it, and it names a day that exists. One it cannot read costs the whole item.
 */
test('a timestamp the api cannot read as a date is replaced, and the report kept', function (string $timestamp): void {
    $buffer = new ArrayBuffer;
    $breadcrumb = ['timestamp' => '2026-08-06T09:59:58.123Z', 'category' => 'user', 'message' => 'Click', 'data' => []];

    $response = relay($buffer)->handleRequest(relayServer(), relayPayload([
        'timestamp' => '2026-08-06T10:00:00.000Z',
        'breadcrumbs' => [$breadcrumb, [...$breadcrumb, 'timestamp' => $timestamp]],
    ]));
    relay($buffer)->handleRequest(relayServer(), relayPayload(['timestamp' => $timestamp, 'breadcrumbs' => [[...$breadcrumb, 'timestamp' => $timestamp]]]));

    [$kept, $replaced] = array_column($buffer->items['javascript_errors'], 'data');

    expect($response->status)->toBe(200)
        ->and($kept['timestamp'])->toBe('2026-08-06T10:00:00.000Z')
        ->and(array_column($kept['breadcrumbs'], 'timestamp'))->toBe(['2026-08-06T09:59:58.123Z', '2026-08-06T10:00:00.000Z'])
        ->and($replaced['timestamp'])->toMatch('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$/')
        ->and($replaced['breadcrumbs'][0]['timestamp'])->toBe($replaced['timestamp']);
})->with([
    'a word' => ['Invalid Date'],
    'a word php reads as a moment, but no day' => ['now'],
    'a time alone' => ['10:00'],
    'a day that does not exist' => ['2026-02-31T10:00:00Z'],
    'digits of another script' => ['٢٠٢٦-٠٨-٠٦'],
]);

test('the optional browser fields are null rather than absent when not reported', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(['HTTP_USER_AGENT' => null]), [
        'message' => 'boom',
        'url' => 'https://app.test/',
    ]);

    expect(firstJavascriptError($buffer))->toMatchArray([
        'stack' => null,
        'filename' => null,
        'line' => null,
        'column' => null,
        'user_agent' => null,
        'user_id' => null,
        'session_id' => null,
    ]);
});

test('it scrubs the stack and the query string of the reported url', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload([
        'stack' => 'Error: failed with api_key=sk_live_123 at app.js:1:1',
        'url' => 'https://app.test/reset/abc123?token=secret&page=2',
    ]));

    $item = firstJavascriptError($buffer);

    expect($item['stack'])->toBe('Error: failed with api_key=[REDACTED] at app.js:1:1')
        ->and($item['url'])->toBe('https://app.test/reset/abc123?token=[REDACTED]&page=2');
});

test('it scrubs the message the way it scrubs the stack', function (): void {
    // The bundled snippet's unhandledrejection handler JSON.stringifies the
    // rejection value into `message`, so a rejected API response lands here.
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload([
        'message' => '{"api_key":"sk_live_secret","status":"error"}',
    ]));

    expect(firstJavascriptError($buffer)['message'])->not->toContain('sk_live_secret');
});

test('it redacts host declared sensitive path segments from the reported url', function (): void {
    $buffer = new ArrayBuffer;

    $relay = relay($buffer);
    $relay->setSensitivePathValues(['abc123']);
    $relay->handleRequest(relayServer(), relayPayload(['url' => 'https://app.test/reset/abc123?page=2']));

    expect(firstJavascriptError($buffer)['url'])->toBe('https://app.test/reset/[REDACTED]?page=2');
});

test('it scrubs the query string of the script address, as it does that of the reported url', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload([
        'filename' => 'https://cdn.test/app.js?token=secret&v=3',
    ]));

    expect(firstJavascriptError($buffer)['filename'])->toBe('https://cdn.test/app.js?token=[REDACTED]&v=3');
});

test('it redacts host declared sensitive path segments from the script address, which is the page itself for an inline script', function (): void {
    $buffer = new ArrayBuffer;

    $relay = relay($buffer);
    $relay->setSensitivePathValues(['abc123']);
    $relay->handleRequest(relayServer(), relayPayload(['filename' => 'https://app.test/reset/abc123']));

    expect(firstJavascriptError($buffer)['filename'])->toBe('https://app.test/reset/[REDACTED]');
});

test('a script address with nothing to redact arrives as the browser reported it', function (string $filename): void {
    $buffer = new ArrayBuffer;

    $relay = relay($buffer);
    $relay->setSensitivePathValues(['abc123']);
    $relay->handleRequest(relayServer(), relayPayload(['filename' => $filename]));

    expect(firstJavascriptError($buffer)['filename'])->toBe($filename);
})->with([
    'a versioned asset' => ['https://app.test/build/app.js?v=3&id=abc1234'],
    'a relative name' => ['app.js'],
    'an anonymous script' => ['<anonymous>'],
    'a bundler scheme' => ['webpack-internal:///./src/app.js'],
    'an extension script' => ['chrome-extension://abcdefgh/content.js#section'],
]);

test('a script address the scrub lengthens is still cut to the 500 characters the endpoint takes', function (): void {
    $buffer = new ArrayBuffer;
    $filename = 'https://cdn.test/'.str_repeat('a', 470).'.js?token=abc';

    relay($buffer)->handleRequest(relayServer(), relayPayload(['filename' => $filename]));

    $sent = firstJavascriptError($buffer)['filename'];

    expect(mb_strlen($filename))->toBe(500)
        ->and(mb_strlen($sent))->toBe(500)
        ->and($sent)->not->toContain('token=abc');
});

test('it redacts host declared sensitive path segments from breadcrumb and context URLs', function (): void {
    // Otherwise the same payload redacts the secret in the top-level url field
    // and ships it in a breadcrumb the tracker recorded from the same page.
    $buffer = new ArrayBuffer;

    $relay = relay($buffer);
    $relay->setSensitivePathValues(['abc123']);
    $relay->handleRequest(relayServer(), relayPayload([
        'url' => 'https://app.test/reset/abc123',
        'context' => ['page' => 'https://app.test/reset/abc123'],
        'breadcrumbs' => [[
            'timestamp' => '2026-08-06T10:00:00+00:00',
            'category' => 'navigation',
            'message' => 'Page loaded',
            'data' => ['url' => '/reset/abc123?next=/account'],
        ]],
    ]));

    $item = firstJavascriptError($buffer);

    expect($item['context']['page'])->toBe('https://app.test/reset/[REDACTED]')
        ->and($item['breadcrumbs'][0]['data']['url'])->toBe('/reset/[REDACTED]?next=/account');
});

/**
 * A breadcrumb message is free text the page wrote, its own call to
 * `Ranetrace.addBreadcrumb()` or whatever it logged, so it can carry the same
 * secrets as the error message.
 */
test('it redacts the secrets in a breadcrumb message, as it does in the error message', function (string $message, string $expected): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload([
        'breadcrumbs' => [[
            'timestamp' => '2026-08-06T10:00:00+00:00',
            'category' => 'auth',
            'message' => $message,
            'data' => [],
        ]],
    ]));

    expect(firstJavascriptError($buffer)['breadcrumbs'][0]['message'])->toBe($expected);
})->with([
    'a pair under a sensitive key' => ['signed in with token=abc123 from the popup', 'signed in with token=[REDACTED] from the popup'],
    'a url with a sensitive query' => ['GET /api/me?api_key=abc123&page=2', 'GET /api/me?api_key=[REDACTED]&page=2'],
    'the password of a url' => ['connecting to wss://app:hunter2@realtime.test', 'connecting to wss://app:[REDACTED]@realtime.test'],
    'a message with no secret' => ['Form submitted', 'Form submitted'],
]);

test('it keeps only the last breadcrumbs and rebuilds each as the four wire keys', function (): void {
    $buffer = new ArrayBuffer;

    $breadcrumbs = [];

    for ($index = 0; $index < 6; $index++) {
        $breadcrumbs[] = [
            'timestamp' => '2026-08-06T10:00:0'.$index.'+00:00',
            'category' => 'user',
            'message' => 'Click '.$index,
            'data' => ['tag' => 'button'],
            'smuggled' => 'should not survive',
        ];
    }

    relay($buffer, ['max_breadcrumbs' => 3])->handleRequest(relayServer(), relayPayload([
        'breadcrumbs' => $breadcrumbs,
    ]));

    $kept = firstJavascriptError($buffer)['breadcrumbs'];

    expect($kept)->toHaveCount(3)
        ->and(array_column($kept, 'message'))->toBe(['Click 3', 'Click 4', 'Click 5'])
        ->and(array_keys($kept[0]))->toBe(['timestamp', 'category', 'message', 'data'])
        ->and($kept[0]['data'])->toBe(['tag' => 'button']);
});

test('it scrubs breadcrumb data and replaces it wholesale when it is oversize', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload([
        'breadcrumbs' => [
            [
                'timestamp' => '2026-08-06T10:00:00+00:00',
                'category' => 'http',
                'message' => 'Fetch completed',
                'data' => ['authorization' => 'Bearer abc', 'status' => 200],
            ],
            [
                'timestamp' => '2026-08-06T10:00:01+00:00',
                'category' => 'http',
                'message' => 'Fetch completed',
                'data' => ['body' => str_repeat('a', 6000)],
            ],
        ],
    ]));

    $kept = firstJavascriptError($buffer)['breadcrumbs'];

    expect($kept[0]['data'])->toBe(['authorization' => '[REDACTED]', 'status' => 200])
        ->and($kept[1]['data'])->toBe(['_truncated' => 'Breadcrumb data exceeded 5KB limit and was removed']);
});

test('it scrubs the context and replaces it wholesale when it is oversize', function (): void {
    $buffer = new ArrayBuffer;
    $relay = relay($buffer);

    $relay->handleRequest(relayServer(), relayPayload(['context' => ['api_token' => 'abc', 'step' => 'checkout']]));
    $relay->handleRequest(relayServer(), relayPayload([
        'message' => 'a different message so dedup is not a factor',
        'context' => ['blob' => str_repeat('a', 60000)],
    ]));

    $items = $buffer->payloads('javascript_errors');

    expect($items[0]['context'])->toBe(['api_token' => '[REDACTED]', 'step' => 'checkout'])
        ->and($items[1]['context'])->toBe(['_truncated' => 'Context exceeded 50KB limit and was removed']);
});

test('browser info is rebuilt as exactly nine keys, dropping unknown ones', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer([
        'HTTP_USER_AGENT' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
    ]), relayPayload([
        'browser_info' => [
            'screen_width' => 1920,
            'connection_type' => '4g',
            'smuggled' => 'should not survive',
        ],
    ]));

    expect(firstJavascriptError($buffer)['browser_info'])->toBe([
        'screen_width' => 1920,
        'screen_height' => null,
        'viewport_width' => null,
        'viewport_height' => null,
        'device_memory' => null,
        'hardware_concurrency' => null,
        'connection_type' => '4g',
        'name' => 'Chrome',
        'version' => '140',
    ]);
});

test('browser info is still the full nine keys when the browser sent none', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(), relayPayload());

    expect(array_keys(firstJavascriptError($buffer)['browser_info']))->toBe([
        'screen_width',
        'screen_height',
        'viewport_width',
        'viewport_height',
        'device_memory',
        'hardware_concurrency',
        'connection_type',
        'name',
        'version',
    ]);
});

test('the browser name and version come from the observed user agent, never from the payload', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer([
        'HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0',
    ]), relayPayload([
        'browser_info' => ['name' => '<script>alert(1)</script>', 'version' => str_repeat('9', 500)],
    ]));

    expect(firstJavascriptError($buffer)['browser_info'])
        ->name->toBe('Firefox')
        ->version->toBe('131');
});

test('the browser name and version are null when there is no user agent', function (): void {
    $buffer = new ArrayBuffer;
    $server = relayServer();
    unset($server['HTTP_USER_AGENT']);

    relay($buffer)->handleRequest($server, relayPayload([
        'browser_info' => ['name' => 'Chrome', 'version' => '140'],
    ]));

    expect(firstJavascriptError($buffer)['browser_info'])
        ->name->toBeNull()
        ->version->toBeNull();
});

test('the session id is hashed, never sent raw', function (): void {
    $buffer = new ArrayBuffer;
    $config = testConfig(['environment' => 'testing', 'internal_logging' => ['enabled' => false]]);

    relay($buffer)->handleRequest(
        relayServer(['RANETRACE_SESSION_ID' => 'raw-session-value']),
        relayPayload(),
    );

    $sessionId = firstJavascriptError($buffer)['session_id'];

    expect($sessionId)->toBe((new FingerprintGenerator($config))->hash('raw-session-value'))
        ->and($sessionId)->not->toBe('raw-session-value')
        ->and($sessionId)->toHaveLength(64);
});

test('the session id is null when the host supplied none, never a hash of nothing', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer)->handleRequest(relayServer(['RANETRACE_SESSION_ID' => '']), relayPayload());

    expect(firstJavascriptError($buffer)['session_id'])->toBeNull();
});

test('a rejected buffer write is acknowledged, because the browser cannot fix it', function (): void {
    $buffer = new ArrayBuffer;
    $buffer->rejectWrites = true;

    $response = relay($buffer)->handleRequest(relayServer(), relayPayload());

    expect($response->status)->toBe(200)
        ->and($response->body)->toBe(['success' => true, 'message' => 'Error received'])
        ->and($buffer->count('javascript_errors'))->toBe(0);
});

test('an unexpected failure becomes a 500 body rather than an exception into the host', function (): void {
    $buffer = new ArrayBuffer;
    $buffer->throwOnWrite = true;

    $response = relay($buffer)->handleRequest(relayServer(), relayPayload());

    expect($response->status)->toBe(500)
        ->and($response->body)->toBe(['success' => false, 'message' => 'Failed to process error'])
        ->and($buffer->count('javascript_errors'))->toBe(0);
});

test('the superglobal adapter writes the json body out', function (): void {
    // php://input is empty under the CLI SAPI, so this exercises the decode
    // fallback: no body becomes an empty payload, which fails validation.
    ob_start();
    relay(new ArrayBuffer)->handle();
    $output = (string) ob_get_clean();

    $decoded = json_decode($output, true, 512, JSON_THROW_ON_ERROR);

    expect($decoded['success'])->toBeFalse()
        ->and($decoded['message'])->toBe('Validation failed')
        ->and(array_keys($decoded['errors']))->toBe(['message', 'url']);
});

test('the response encodes itself as json', function (): void {
    $response = relay(new ArrayBuffer)->handleRequest(relayServer(), relayPayload());

    expect($response->toJson())->toBe('{"success":true,"message":"Error received"}');
});

test('a javascript error over the per-item byte budget is shrunk before it is buffered', function (): void {
    // Every field here is inside its own cap: twenty breadcrumbs is the default
    // maximum and 5 KB of data per breadcrumb is the per-breadcrumb cap. Their
    // product is 100 KB, which is why the item budget exists on top of them.
    $breadcrumbs = [];

    for ($index = 0; $index < 20; $index++) {
        $breadcrumbs[] = [
            'timestamp' => '2026-08-06T10:00:00+00:00',
            'category' => 'console',
            'message' => 'log',
            'data' => ['blob' => str_repeat('b', 5_000)],
        ];
    }

    $buffer = new ArrayBuffer;

    $response = relay($buffer)->handleRequest(relayServer(), relayPayload(['breadcrumbs' => $breadcrumbs]));

    $item = firstJavascriptError($buffer);

    expect($response->status)->toBe(200)
        ->and(array_keys($item))->toBe(JAVASCRIPT_ERROR_KEYS)
        ->and($item)->not->toHaveKey('_truncated')
        ->and($item['breadcrumbs'])->toHaveCount(20)
        ->and($item['breadcrumbs'][19])->toBe($breadcrumbs[19])
        ->and(mb_strlen((string) json_encode($item), '8bit'))->toBeLessThanOrEqual(ItemByteBudget::MAX_ITEM_BYTES);
});

test('a resolved id reaches the browser error as the backend takes it, or not at all', function (mixed $resolved, int|string|null $userId): void {
    $buffer = new ArrayBuffer;

    relay($buffer, [], ['user_resolver' => fn (): mixed => $resolved])
        ->handleRequest(relayServer(), relayPayload());

    expect(firstJavascriptError($buffer)['user_id'])->toBe($userId);
})->with([
    'an int' => [['id' => 7], 7],
    'a string' => [['id' => 'u-7'], 'u-7'],
    'an empty string' => [['id' => ''], null],
    'a string with an invalid byte' => [['id' => "u\xB17"], "u\u{FFFD}7"],
    'a float' => [['id' => 7.0], null],
    'a null id' => [['id' => null], null],
    'an array id' => [['id' => [7]], null],
    'no id' => [['email' => 'a@b.test'], null],
    'not an array' => ['7', null],
]);

test('the user id is null when the resolver reports a string the backend would reject for its length', function (): void {
    $buffer = new ArrayBuffer;

    relay($buffer, [], ['user_resolver' => fn (): array => ['id' => str_repeat('a', 256)]])
        ->handleRequest(relayServer(), relayPayload());

    expect(firstJavascriptError($buffer)['user_id'])->toBeNull();
});

test('a resolver that throws costs the browser error its user id, never the error', function (Throwable $failure): void {
    $directory = tempDirectory();
    $buffer = new ArrayBuffer;

    $response = relay($buffer, [], [
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => true, 'level' => 'debug', 'stderr_fallback' => false],
        'user_resolver' => static fn (): array => throw $failure,
    ])->handleRequest(relayServer(), relayPayload());

    $log = internalLogContents($directory);

    expect($response->status)->toBe(200)
        ->and($response->body)->toBe(['success' => true, 'message' => 'Error received'])
        ->and($buffer->count('javascript_errors'))->toBe(1)
        ->and(firstJavascriptError($buffer)['user_id'])->toBeNull()
        ->and(firstJavascriptError($buffer)['message'])->toBe('Cannot read properties of undefined')
        ->and(mb_substr_count($log, 'Ranetrace user resolver failed'))->toBe(1)
        ->and($log)->toContain('"exception":"No session store"')
        ->and($log)->not->toContain('Failed to process JavaScript error');
})->with([
    'exception' => [new RuntimeException('No session store')],
    'error' => [new Error('No session store')],
]);

test('a rejected buffer write logs the message as it was built, invalid bytes repaired', function (): void {
    $directory = tempDirectory();
    $buffer = new ArrayBuffer;
    $buffer->rejectWrites = true;

    relay($buffer, [], [
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => true, 'level' => 'debug'],
    ])->handleRequest(relayServer(), relayPayload(['message' => "Bad \xB1 input"]));

    $log = internalLogContents($directory);

    expect($log)->toContain('JavaScript error could not be buffered')
        ->toContain('"message":"Bad \\ufffd input"');
});
