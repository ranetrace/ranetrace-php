<?php

declare(strict_types=1);

use Ranetrace\Php\JavaScript\CaptureScript;
use Ranetrace\Php\JavaScript\ErrorItemBuilder;
use Ranetrace\Php\Support\StringLimit;
use Ranetrace\Php\Tests\Doubles\FakeHttpClient;

/*
 * `JavaScriptCaptureScriptTest` and `JavaScriptCaptureScriptBuildTest` read the
 * script's text, which proves a line is there and not what it does: a guard can
 * be present in the source and still never fire. These run the script that
 * ships, the minified twin as `CaptureScript` renders it, in node against a
 * stand-in page (tests/Doubles/browser.js), fire events at it and look at what it
 * posted.
 *
 * They need node, which the suite otherwise does not, so they skip without it,
 * like the syntax check in `JavaScriptCaptureScriptBuildTest`. The text guards in
 * those two files cover the same behaviour on a machine that has none.
 */

/**
 * The shipped script, rendered with this runtime config, as a file.
 *
 * Nothing is on the ignore list, so a report that stays away was dropped by the
 * script itself and not by a pattern.
 *
 * @param  array<string, mixed>  $config  Replaces the defaults below.
 */
function renderedCaptureScript(array $config = []): string
{
    $script = tempDirectory('ranetrace-capture-').'/capture.js';

    file_put_contents($script, CaptureScript::withConfig(array_replace([
        'endpoint' => '/ranetrace/js-errors',
        'enabled' => true,
        'sampleRate' => 1.0,
        'captureConsoleErrors' => false,
        'maxBreadcrumbs' => 20,
        'ignoredErrors' => [],
    ], $config)));

    return $script;
}

/**
 * What comes of a page that carries the shipped script and takes these steps.
 * tests/Doubles/browser.js says what a step can be and what each key holds.
 *
 * @param  list<array<string, mixed>>  $steps
 * @param  array<string, mixed>  $config
 * @param  list<float>  $draws  What `Math.random()` returns in the page, in turn and then over again. Empty leaves it random.
 * @return array{reports: list<array<string, mixed>>, posts: list<array{headers: array<string, string>, keepalive: bool, refused: bool}>, thrown: list<string>, warnings: list<string>, errors: list<int>}
 */
function pageAfter(array $steps, array $config = [], array $draws = []): array
{
    exec(implode(' ', array_map(escapeshellarg(...), [
        'node',
        dirname(__DIR__).'/Doubles/browser.js',
        renderedCaptureScript($config),
        json_encode($steps, JSON_THROW_ON_ERROR),
        json_encode($draws, JSON_THROW_ON_ERROR),
    ])).' 2>&1', $output, $status);

    expect($status)->toBe(0, implode("\n", $output));

    return json_decode(implode("\n", $output), true, 512, JSON_THROW_ON_ERROR);
}

/**
 * The reports the shipped script posts when a page fires these `error` events.
 *
 * @param  list<array<string, mixed>>  $events  `target` is "window" or "element".
 * @param  array<string, mixed>  $config
 * @param  list<float>  $draws
 * @return list<array<string, mixed>>
 */
function reportsPostedFor(array $events, array $config = [], array $draws = []): array
{
    return pageAfter($events, $config, $draws)['reports'];
}

/**
 * What the shipped script does when the page runs this JavaScript itself.
 *
 * @param  array<string, mixed>  $config
 * @return array{reports: list<array<string, mixed>>, posts: list<array{headers: array<string, string>, keepalive: bool, refused: bool}>, thrown: list<string>, warnings: list<string>, errors: list<int>}
 */
function pageRunning(string $javascript, array $config = []): array
{
    return pageAfter([['run' => $javascript]], $config);
}

/**
 * The status the relay answers this report with.
 *
 * @param  array<string, mixed>  $report
 */
function relayStatusFor(array $report): int
{
    return capturingSdk(FakeHttpClient::respondingWith(200), ['javascript_errors' => ['enabled' => true]])
        ->relay()
        ->handleRequest([], $report)
        ->status;
}

beforeEach(function (): void {
    if (nodeIsMissing()) {
        $this->markTestSkipped('node is not on PATH. The text guards in JavaScriptCaptureScriptTest and JavaScriptCaptureScriptBuildTest still run.');
    }
});

/**
 * A blocked tag manager script or a broken image fires an `error` event on its
 * element with no message, file, line or error object. Posted, each one would be
 * an error named "Unknown error", with nothing in it to act on.
 */
test('a resource that failed to load is not reported', function (): void {
    expect(reportsPostedFor([['target' => 'element']]))->toBe([]);
});

test('a script error is reported with its message, place, type and stack', function (): void {
    $reports = reportsPostedFor([[
        'target' => 'window',
        'message' => 'Uncaught TypeError: cart.total is not a function',
        'filename' => 'https://shop.test/build/app.js',
        'lineno' => 12,
        'colno' => 5,
        'error' => ['name' => 'TypeError', 'message' => 'cart.total is not a function'],
    ]]);

    expect($reports)->toHaveCount(1)
        ->and($reports[0])->toMatchArray([
            'message' => 'Uncaught TypeError: cart.total is not a function',
            'filename' => 'https://shop.test/build/app.js',
            'line' => 12,
            'column' => 5,
            'type' => 'TypeError',
            'url' => 'https://shop.test/checkout',
        ])
        ->and($reports[0]['stack'])->toContain('cart.total is not a function');
});

test('a script error after a failed resource load is still reported', function (): void {
    $reports = reportsPostedFor([
        ['target' => 'element'],
        ['target' => 'window', 'message' => 'Uncaught ReferenceError: gtag is not defined'],
    ]);

    expect(array_column($reports, 'message'))->toBe(['Uncaught ReferenceError: gtag is not defined']);
});

/**
 * What tells a resource failure from a script error is where the event was
 * fired, not what it carries: a page or a library can dispatch its own event at
 * an element and put a message in it.
 */
test('an error event fired on an element is not reported, whatever it carries', function (): void {
    expect(reportsPostedFor([[
        'target' => 'element',
        'message' => 'The image could not be decoded',
        'error' => ['name' => 'Error', 'message' => 'The image could not be decoded'],
    ]]))->toBe([]);
});

test('an error event with nothing to say is not reported under a made-up name', function (): void {
    expect(reportsPostedFor([['target' => 'window']]))->toBe([]);
});

test('an error event without a message of its own takes the message of its error', function (): void {
    $reports = reportsPostedFor([[
        'target' => 'window',
        'error' => ['name' => 'RangeError', 'message' => 'Invalid array length'],
    ]]);

    expect($reports)->toHaveCount(1)
        ->and($reports[0])->toMatchArray(['message' => 'Invalid array length', 'type' => 'RangeError']);
});

test('an error event with a blank message takes the message of its error', function (): void {
    $reports = reportsPostedFor([[
        'target' => 'window',
        'message' => '  ',
        'error' => ['name' => 'RangeError', 'message' => 'Invalid array length'],
    ]]);

    expect(array_column($reports, 'message'))->toBe(['Invalid array length']);
});

test('an error event with nothing but white space to say is not reported', function (array $event): void {
    expect(reportsPostedFor([['target' => 'window', ...$event]]))->toBe([]);
})->with([
    'in its own message' => [['message' => " \n"]],
    'in the message of its error' => [['error' => ['name' => 'Error', 'message' => '  ']]],
]);

/**
 * `ignoredErrors` as a misconfigured host would hand it over. In the script an
 * empty pattern is found in every message and a number has no string methods,
 * so either one would end every report here.
 */
test('a misconfigured ignored errors list neither silences nor breaks the script', function (): void {
    $reports = reportsPostedFor(
        [['target' => 'window', 'message' => 'Uncaught TypeError: cart.total is not a function']],
        ['ignoredErrors' => ['', null, 404, 'Script error.']],
    );

    expect(array_column($reports, 'message'))->toBe(['Uncaught TypeError: cart.total is not a function']);
});

/**
 * The whole path at a sample rate of 0.5: the script sends about half of the
 * different errors, and the relay buffers every one of those. With a second
 * draw in the relay about a quarter would arrive, not half.
 */
test('at a sample rate of 0.5 about half the errors reach the buffer', function (): void {
    $events = array_map(
        static fn (int $number): array => ['target' => 'window', 'message' => "Uncaught Error: failure {$number}"],
        range(1, 200),
    );

    $reports = reportsPostedFor($events, ['sampleRate' => 0.5], [0.2]);

    $sdk = capturingSdk(FakeHttpClient::respondingWith(200), [
        'javascript_errors' => ['enabled' => true, 'sample_rate' => 0.5],
    ]);

    foreach ($reports as $report) {
        $sdk->relay()->handleRequest([], $report);
    }

    expect(count($reports))->toBeGreaterThan(70)->toBeLessThan(130)
        ->and($sdk->buffer()->count('javascript_errors'))->toBe(count($reports));
});

/** What `Math.random()` returns in a page: of every seven draws one is under 0.1. */
const PAGE_DRAWS = [0.42, 0.93, 0.71, 0.05, 0.88, 0.37, 0.64];

/**
 * The messages the page sends when it runs into $errors different errors,
 * each $times times in a row, $rounds times over.
 *
 * @param  list<float>  $draws
 * @return list<string>
 */
function sampledMessages(int $errors, int $times = 1, int $rounds = 1, float $sampleRate = 0.1, array $draws = PAGE_DRAWS): array
{
    $events = [];

    for ($round = 0; $round < $rounds; $round++) {
        for ($error = 1; $error <= $errors; $error++) {
            array_push($events, ...array_fill(0, $times, ['target' => 'window', 'message' => "Uncaught Error: failure {$error}"]));
        }
    }

    return array_column(reportsPostedFor($events, ['sampleRate' => $sampleRate], $draws), 'message');
}

test('an error that repeats is drawn for once, so its repeats do not get it sent', function (): void {
    $messages = sampledMessages(errors: 40, times: 50);

    expect(array_unique($messages))->toBe($messages)
        ->and(count($messages))->toBeLessThan(12);
});

test('an error that lost its draw stays quiet after more errors than the page remembers', function (): void {
    $once = sampledMessages(errors: 200);
    $again = sampledMessages(errors: 200, rounds: 4);

    expect(count($once))->toBeGreaterThan(5)->toBeLessThan(40)
        ->and(array_values(array_unique($again)))->toBe($once);
});

test('another page draws for other errors', function (): void {
    expect(sampledMessages(errors: 200))
        ->not->toBe(sampledMessages(errors: 200, draws: [0.77]));
});

test('at a sample rate of zero no error is sent, whatever the page draws', function (): void {
    expect(sampledMessages(errors: 20, sampleRate: 0.0, draws: [0.0]))->toBe([]);
});

/**
 * A page hands over whatever it holds, and JSON cannot encode all of it. What it
 * cannot encode may cost that one value, not the report it is in, and nothing
 * of it may reach the page as an exception.
 */
test('a value json cannot encode costs itself and not the report', function (string $value, mixed $sent): void {
    $page = pageRunning(<<<JS
        const circular = {};
        circular.self = circular;

        const details = Object.defineProperty({ step: 'pay', retry() {}, coupon: undefined }, 'value', { enumerable: true, get: () => {$value} });

        Ranetrace.addBreadcrumb('cart', 'Paid', details);
        Ranetrace.captureError(new Error('Payment failed'), details);
        JS);

    expect($page['thrown'])->toBe([])
        ->and($page['reports'])->toHaveCount(1)
        ->and($page['reports'][0]['context'])->toBe(['step' => 'pay', 'value' => $sent])
        ->and($page['reports'][0]['breadcrumbs'][1]['data'])->toBe(['step' => 'pay', 'value' => $sent]);
})->with([
    'a circular object' => ['circular', '[not encodable]'],
    'a bigint' => ['10n', '10'],
    'a bigint deeper down' => ['({ id: 10n })', ['id' => '10']],
    'a getter that throws' => ['(() => { throw new Error("no") })()', '[not encodable]'],
    'a toJSON that throws' => ['({ toJSON() { throw new Error("no") } })', '[not encodable]'],
]);

test('capturing something that is no error reports it and throws nothing', function (string $captured, string $message): void {
    $page = pageRunning("const circular = { status: 500 }; circular.self = circular; Ranetrace.captureError({$captured});");

    expect($page['thrown'])->toBe([])
        ->and(array_column($page['reports'], 'message'))->toBe([$message])
        ->and($page['reports'][0]['type'])->toBe('ManualError');
})->with([
    'null' => ['null', 'null'],
    'undefined' => ['undefined', 'undefined'],
    'a string' => ['"Out of stock"', 'Out of stock'],
    'a symbol' => ['Symbol("cart")', 'Symbol(cart)'],
    'an object' => ['{ status: 500 }', '{"status":500}'],
    'a circular object' => ['circular', '{"status":500,"self":"[not encodable]"}'],
    'an object without a prototype' => ['Object.assign(Object.create(null), circular)', '{"status":500,"self":"[not encodable]"}'],
]);

/**
 * Both relays answer 422 to a report with a blank message, and that loses the
 * error.
 */
test('a capture or a rejection with a blank message is reported under a name', function (string $javascript, string $message): void {
    $page = pageRunning($javascript);

    expect($page['thrown'])->toBe([])
        ->and(array_column($page['reports'], 'message'))->toBe([$message])
        ->and(relayStatusFor($page['reports'][0]))->toBe(200);
})->with([
    'a captured error' => ['Ranetrace.captureError(new Error("  "));', 'Error'],
    'captured text' => ['Ranetrace.captureError(" \\n");', 'Error'],
    'captured empty text' => ['Ranetrace.captureError("");', 'Error'],
    'a rejection with an error' => ['dispatchEvent(new Event("unhandledrejection", { reason: new Error("  ") }));', 'Unhandled Promise Rejection'],
    'a rejection with text' => ['dispatchEvent(new Event("unhandledrejection", { reason: "  " }));', 'Unhandled Promise Rejection'],
    'a rejection with empty text' => ['dispatchEvent(new Event("unhandledrejection", { reason: "" }));', 'Unhandled Promise Rejection'],
]);

/**
 * The page can have replaced fetch by one that throws instead of rejecting.
 */
test('a send that throws does not throw into the page', function (): void {
    $page = pageAfter([
        ['run' => 'window.fetch = () => { throw new Error("offline"); };'],
        ['script' => renderedCaptureScript()],
        ['run' => 'Ranetrace.captureError(new Error("Payment failed"));'],
        ['target' => 'window', 'message' => 'Uncaught TypeError: cart.total is not a function'],
    ], ['enabled' => false]);

    expect($page['thrown'])->toBe([]);
});

test('an error whose own properties throw is still reported', function (): void {
    $page = pageRunning(<<<'JS'
        const error = new Error('Payment failed');
        Object.defineProperty(error, 'stack', { get() { throw new Error('no'); } });
        Object.defineProperty(error, 'name', { get() { throw new Error('no'); } });

        Ranetrace.captureError(error);
        JS);

    expect($page['thrown'])->toBe([])
        ->and($page['reports'][0])->toMatchArray(['message' => 'Payment failed', 'stack' => '', 'type' => 'ManualError']);
});

/**
 * The script stands between the page and its console, so what it throws there is
 * thrown at the page's own `console.error()`.
 */
test('a console error with a value json cannot encode reaches the console and throws nothing', function (): void {
    $page = pageRunning(<<<'JS'
        const circular = { status: 500 };
        circular.self = circular;

        console.error('Failed:', circular, Object.create(null), 10n, null, undefined);
        JS, ['captureConsoleErrors' => true]);

    expect($page['thrown'])->toBe([])
        ->and($page['errors'])->toBe([6])
        ->and(array_column($page['reports'], 'message'))
        ->toBe(['Console Error: Failed: {"status":500,"self":"[not encodable]"} {} 10 null undefined']);
});

/**
 * A form gives a field precedence over its own property of that name, so
 * `form.action` is an element when the form has a field named "action". React
 * hangs its own circular objects on an element.
 */
test('a form with fields named after its properties is recorded by its attributes', function (): void {
    $page = pageRunning(<<<'JS'
        const field = new Element('INPUT');
        field.__reactFiber = { stateNode: field };

        const names = ['id', 'action', 'method', 'tagName', 'textContent', 'className'];
        const form = new HTMLFormElement(
            { id: 'checkout', class: 'wide', action: '/orders', method: 'POST' },
            Object.fromEntries(names.map((name) => [name, field])),
        );

        document.dispatchEvent(new Event('click', { target: form }));
        document.dispatchEvent(new Event('submit', { target: form }));
        Ranetrace.captureError(new Error('Payment failed'));
        JS);

    expect($page['thrown'])->toBe([])
        ->and($page['reports'])->toHaveCount(1)
        ->and(array_column($page['reports'][0]['breadcrumbs'], 'data'))->toBe([
            ['url' => 'https://shop.test/checkout'],
            ['tag' => 'unknown', 'id' => 'checkout', 'class' => 'wide', 'text' => ''],
            ['action' => 'https://shop.test/orders', 'method' => 'post'],
        ]);
});

test('a click and a submit are recorded with what the element says of itself', function (): void {
    $page = pageRunning(<<<'JS'
        document.dispatchEvent(new Event('click', { target: new Element('BUTTON', { id: 'pay', class: 'primary' }, 'Pay now') }));
        document.dispatchEvent(new Event('click', { target: document }));
        document.dispatchEvent(new Event('submit', { target: new HTMLFormElement() }));
        Ranetrace.captureError(new Error('Payment failed'));
        JS);

    expect($page['thrown'])->toBe([])
        ->and(array_column($page['reports'][0]['breadcrumbs'], 'data'))->toBe([
            ['url' => 'https://shop.test/checkout'],
            ['tag' => 'button', 'id' => 'pay', 'class' => 'primary', 'text' => 'Pay now'],
            ['tag' => 'unknown', 'id' => '', 'class' => '', 'text' => ''],
            ['action' => 'https://shop.test/checkout', 'method' => 'get'],
        ]);
});

/**
 * The script waits for the page's own requests, so it hands on what they reject
 * with, which need not be an error.
 */
test('a request that is rejected with null is rejected with null for the page too', function (): void {
    $page = pageAfter([
        ['run' => 'window.fetch = () => Promise.reject(null);'],
        ['script' => renderedCaptureScript()],
        ['run' => 'fetch("/api/cart").catch((reason) => console.warn("rejected with", reason));'],
    ], ['enabled' => false]);

    expect($page['thrown'])->toBe([])
        ->and($page['warnings'])->toBe(['rejected with null']);
});

/**
 * Both relays answer 422 to a report with one field over its limit, and that
 * loses the error. The limits stand in the script as numbers, so they are
 * compared here with the ones the relay and the item builder hold.
 */
test('every field is cut to what the relay accepts', function (): void {
    $page = pageRunning(<<<'JS'
        const long = 'x'.repeat(20000);
        location.href = 'https://shop.test/' + long;

        Ranetrace.addBreadcrumb(long, long);

        const error = Object.assign(new Error(long), { name: long });
        error.stack = long;

        dispatchEvent(new Event('error', { target: window, message: long, filename: 'https://shop.test/' + long, lineno: 1, colno: 1, error }));
        JS);

    $report = $page['reports'][0];
    $breadcrumb = $report['breadcrumbs'][1];

    expect(mb_strlen($report['message']))->toBe(ErrorItemBuilder::MAX_MESSAGE_LENGTH)
        ->and($report['message'])->toEndWith(StringLimit::SUFFIX)
        ->and(mb_strlen($report['stack']))->toBe(ErrorItemBuilder::MAX_STACK_LENGTH)
        ->and($report['stack'])->toEndWith(StringLimit::SUFFIX)
        ->and($report['url'])->toBe('https://shop.test/'.StringLimit::SUFFIX)
        ->and(mb_strlen($report['type']))->toBe(ErrorItemBuilder::MAX_TYPE_LENGTH)
        ->and($report['filename'])->toBe('https://shop.test/')
        ->and(mb_strlen($breadcrumb['message']))->toBe(ErrorItemBuilder::MAX_BREADCRUMB_MESSAGE_LENGTH)
        ->and($breadcrumb['message'])->toEndWith(StringLimit::SUFFIX)
        ->and(mb_strlen($breadcrumb['category']))->toBe(ErrorItemBuilder::MAX_BREADCRUMB_CATEGORY_LENGTH)
        ->and(relayStatusFor($report))->toBe(200);
});

/**
 * The relay redacts a secret by its whole shape, so the first part of one that a
 * cut leaves would be sent as it is.
 */
test('the word that a cut falls in is left out', function (string $text, string $sent): void {
    $page = pageRunning(
        'const text = '.json_encode($text, JSON_THROW_ON_ERROR).'; const error = new Error("Broken"); error.stack = text.padStart(10000 - 2000 + text.length, "at line\\n");'
        .'location.href = "https://shop.test/?q=" + text; Ranetrace.addBreadcrumb("cart", text);'
        .'dispatchEvent(new Event("error", { target: window, message: text, filename: "", lineno: 1, colno: 1, error }));'
    );

    expect($page['reports'][0]['message'])->toBe($sent.StringLimit::SUFFIX)
        ->and(implode('', array_map(fn (string $field): string => $page['reports'][0][$field], ['stack', 'url'])).$page['reports'][0]['breadcrumbs'][1]['message'])->not->toContain('S3cr3t')
        ->and(relayStatusFor($page['reports'][0]))->toBe(200);
})->with([
    'a password in a url' => [str_repeat('word ', 395).'https://jane:S3cr3tS3cr3tS3cr3t@shop.test/ failed', str_repeat('word ', 395)],
    'an access token' => [str_repeat('word ', 395).'ghp_S3cr3t'.str_repeat('a', 30).' failed', str_repeat('word ', 395)],
    'a word behind a quote' => [str_repeat('word ', 394).'key "S3cr3t'.str_repeat('a', 30).'"', str_repeat('word ', 394).'key "'],
    'a part of a long url' => ['https://shop.test/'.str_repeat('a/', 975).'reset/S3cr3t'.str_repeat('a', 58), 'https://shop.test/'.str_repeat('a/', 975).'reset/'],
    'a parameter of a long url' => ['https://shop.test/?'.str_repeat('a=b&', 485).'key=S3cr3t'.str_repeat('a', 58), 'https://shop.test/?'.str_repeat('a=b&', 485).'key='],
    'a token longer than half of the text' => ['Refused: S3cr3t'.str_repeat('a', 3_000), 'Refused: '],
]);

test('a cut between two words leaves both', function (): void {
    $text = str_repeat('x', 1_000).' '.str_repeat('y', 1_000 - 1 - mb_strlen(StringLimit::SUFFIX));

    expect(reportsPostedFor([['target' => 'window', 'message' => $text.' and more words behind it']])[0]['message'])->toBe($text.StringLimit::SUFFIX);
});

test('the text of a click leaves out the word it is cut in', function (): void {
    $page = pageRunning(<<<'JS'
        document.dispatchEvent(new Event('click', { target: new Element('BUTTON', {}, 'Copy the key of this shop: ghp_S3cr3tS3cr3tS3cr3tS3cr3tS3cr3t') }));
        Ranetrace.captureError(new Error('Payment failed'));
        JS);

    expect($page['reports'][0]['breadcrumbs'][1]['data']['text'])->toBe('Copy the key of this shop: ');
});

test('a field at its limit is sent whole', function (): void {
    $message = str_repeat('x', ErrorItemBuilder::MAX_MESSAGE_LENGTH);

    expect(reportsPostedFor([['target' => 'window', 'message' => $message]])[0]['message'])->toBe($message);
});

/**
 * A breadcrumb the relay refuses costs every error on the page until enough
 * others have pushed it out.
 */
test('a breadcrumb has the shape the relay accepts, whatever the page passed', function (string $arguments, array $sent): void {
    $page = pageRunning("Ranetrace.addBreadcrumb({$arguments}); Ranetrace.captureError(new Error('Payment failed'));");

    $breadcrumb = $page['reports'][0]['breadcrumbs'][1];

    expect($page['thrown'])->toBe([])
        ->and([$breadcrumb['category'], $breadcrumb['message'], $breadcrumb['data']])->toBe($sent)
        ->and(relayStatusFor($page['reports'][0]))->toBe(200);
})->with([
    'text and an object' => ['"cart", "Paid", { step: 2 }', ['cart', 'Paid', ['step' => 2]]],
    'a list as data' => ['"cart", "Paid", [1, 2]', ['cart', 'Paid', [1, 2]]],
    'text as data' => ['"cart", "Paid", "twice"', ['cart', 'Paid', ['value' => 'twice']]],
    'a number as data' => ['"cart", "Paid", 0', ['cart', 'Paid', ['value' => 0]]],
    'null as data' => ['"cart", "Paid", null', ['cart', 'Paid', []]],
    'a function as data' => ['"cart", "Paid", () => {}', ['cart', 'Paid', []]],
    'numbers for text' => ['1, 404', ['1', '404', []]],
    'an object for the message' => ['"cart", { id: 7 }', ['cart', '{"id":7}', []]],
    'blank text' => ['"", "  "', ['custom', '(no message)', []]],
    'nothing' => ['', ['custom', '(no message)', []]],
    'null for text' => ['null, null', ['custom', '(no message)', []]],
]);

test('a context that is no object is sent as one', function (string $context, array $sent): void {
    $page = pageRunning("Ranetrace.captureError(new Error('Payment failed'), {$context});");

    expect($page['reports'][0]['context'])->toBe($sent)
        ->and(relayStatusFor($page['reports'][0]))->toBe(200);
})->with([
    'text' => ['"checkout"', ['value' => 'checkout']],
    'a number' => ['12', ['value' => 12]],
    'null' => ['null', []],
]);

/**
 * A cut can fall in the middle of an emoji. PHP reads no JSON body that holds
 * half a surrogate pair, so the relay would find an empty report.
 */
test('half an emoji does not cost the report', function (): void {
    $page = pageRunning(<<<'JS'
        const label = 'x'.repeat(49) + '👍';

        document.dispatchEvent(new Event('click', { target: new Element('BUTTON', {}, label) }));
        Ranetrace.captureError(new Error('Broken \ud83d, written out \\ud83d, whole 👍'));
        JS);

    expect($page['reports'][0]['message'])->toBe('Broken �, written out \ud83d, whole 👍')
        ->and($page['reports'][0]['breadcrumbs'][1]['data']['text'])->toBe(str_repeat('x', 49).'�');
});

/**
 * Livewire's `wire:navigate` and Turbo swap the body and run its scripts again,
 * while `window` and `document` keep the listeners of the page before.
 */
test('a script that runs again in the same page reports each error once', function (): void {
    $script = renderedCaptureScript(['captureConsoleErrors' => true]);

    $page = pageAfter([
        ['run' => 'location.href = "https://shop.test/orders";'],
        ['script' => $script],
        ['script' => $script],
        ['run' => <<<'JS'
            document.dispatchEvent(new Event('click', { target: new Element('BUTTON') }));
            fetch('/api/cart');
            JS],
        ['target' => 'window', 'message' => 'Uncaught TypeError: cart.total is not a function'],
        ['run' => 'dispatchEvent(new Event("unhandledrejection", { reason: "Out of stock" }));'],
        ['run' => 'console.error("Payment failed");'],
    ], ['captureConsoleErrors' => true]);

    expect(array_column($page['reports'], 'message'))->toBe([
        'Uncaught TypeError: cart.total is not a function',
        'Out of stock',
        'Console Error: Payment failed',
    ])
        ->and($page['errors'])->toBe([1])
        ->and(array_column($page['reports'][0]['breadcrumbs'], 'message'))
        ->toBe(['Page loaded', 'Page loaded', 'Page loaded', 'Click', 'Fetch completed']);
});

test('what happened before a navigation stays with the page after it', function (): void {
    $page = pageAfter([
        ['run' => 'Ranetrace.addBreadcrumb("cart", "Paid");'],
        ['target' => 'window', 'message' => 'Uncaught Error: seen before'],
        ['run' => 'location.href = "https://shop.test/orders";'],
        ['script' => renderedCaptureScript()],
        ['target' => 'window', 'message' => 'Uncaught Error: seen before'],
        ['target' => 'window', 'message' => 'Uncaught Error: new'],
    ]);

    $breadcrumbs = $page['reports'][1]['breadcrumbs'];

    expect(array_column($page['reports'], 'message'))->toBe(['Uncaught Error: seen before', 'Uncaught Error: new'])
        ->and(array_column($breadcrumbs, 'message'))->toBe(['Page loaded', 'Paid', 'Page loaded'])
        ->and(array_column(array_column($breadcrumbs, 'data'), 'url'))->toBe(['https://shop.test/checkout', 'https://shop.test/orders']);
});

/**
 * A login gives the session a new CSRF token, and Laravel's relay answers 419 to
 * the old one.
 */
test('a script that runs again takes over the new config', function (): void {
    $page = pageAfter([
        ['target' => 'window', 'message' => 'Uncaught Error: first'],
        ['script' => renderedCaptureScript(['csrfToken' => 'after-login', 'ignoredErrors' => ['ignored'], 'captureConsoleErrors' => true])],
        ['target' => 'window', 'message' => 'Uncaught Error: second'],
        ['target' => 'window', 'message' => 'Uncaught Error: ignored'],
        ['run' => 'console.error("Payment failed");'],
        ['script' => renderedCaptureScript()],
        ['target' => 'window', 'message' => 'Uncaught Error: third'],
        ['run' => 'console.error("Payment failed again");'],
    ], ['csrfToken' => 'before-login']);

    expect(array_column($page['reports'], 'message'))->toBe([
        'Uncaught Error: first',
        'Uncaught Error: second',
        'Console Error: Payment failed',
        'Uncaught Error: third',
    ])
        ->and(array_map(fn (array $post): ?string => $post['headers']['X-CSRF-TOKEN'] ?? null, $page['posts']))
        ->toBe(['before-login', 'after-login', 'after-login', null]);
});

test('a script that runs again switched off stops sending until one is switched on', function (): void {
    $page = pageAfter([
        ['script' => renderedCaptureScript(['enabled' => false])],
        ['target' => 'window', 'message' => 'Uncaught Error: while off'],
        ['run' => 'Ranetrace.captureError(new Error("captured while off"));'],
        ['script' => renderedCaptureScript()],
        ['target' => 'window', 'message' => 'Uncaught Error: on again'],
    ]);

    expect($page['thrown'])->toBe([])
        ->and(array_column($page['reports'], 'message'))->toBe(['Uncaught Error: on again']);
});

test('a script that runs again keeps what the page put on window.Ranetrace', function (): void {
    $page = pageAfter([
        ['run' => <<<'JS'
            const capture = Ranetrace.captureError;

            Ranetrace.captureError = (error) => capture(error, { release: Ranetrace.release });
            Ranetrace.release = 'v7';
            JS],
        ['script' => renderedCaptureScript()],
        ['run' => 'Ranetrace.captureError(new Error("wrapped"));'],
        ['run' => 'window.Ranetrace = { release: "v8" };'],
        ['script' => renderedCaptureScript()],
        ['run' => 'Ranetrace.addBreadcrumb("cart", "Paid"); Ranetrace.captureError(new Error("replaced"), { release: Ranetrace.release });'],
    ]);

    expect($page['thrown'])->toBe([])
        ->and(array_column($page['reports'], 'message'))->toBe(['wrapped', 'replaced'])
        ->and(array_column($page['reports'], 'context'))->toBe([['release' => 'v7'], ['release' => 'v8']]);
});

/**
 * The browser counts a keepalive request in bytes and refuses it over about
 * 64 KB, so a report in a script that takes three bytes a character is over long
 * before its length says so.
 */
test('a report is measured in bytes', function (string $setup): void {
    $page = pageRunning($setup.<<<'JS'
        Ranetrace.captureError(new Error('Payment failed'), { note: '日'.repeat(30000) });
        JS);

    expect($page['posts'])->toHaveCount(1)
        ->and($page['posts'][0])->toMatchArray(['keepalive' => true, 'refused' => false])
        ->and($page['reports'][0]['context'])->toBe([]);
})->with([
    'with a text encoder' => [''],
    'without one' => ['delete window.TextEncoder;'],
]);

/**
 * The browser's limit is for all keepalive requests under way together, which the
 * script cannot see, so it finds out by being refused.
 */
test('a report the browser refuses to send with keepalive is sent without it', function (): void {
    $page = pageRunning(<<<'JS'
        Ranetrace.captureError(new Error('First'), { note: 'x'.repeat(40000) });
        Ranetrace.captureError(new Error('Second'), { note: 'x'.repeat(40000) });
        JS);

    expect(array_column($page['reports'], 'message'))->toBe(['First', 'Second'])
        ->and(array_map(fn (array $post): array => [$post['keepalive'], $post['refused']], $page['posts']))
        ->toBe([[true, false], [true, true], [false, false]])
        ->and($page['warnings'])->toBe([]);
});

test('a report that cannot be sent at all is tried twice and warned about once', function (): void {
    $page = pageAfter([
        ['run' => 'let sends = 0; window.fetch = () => { sends++; return Promise.reject(new Error("offline")); };'],
        ['script' => renderedCaptureScript()],
        ['run' => 'Ranetrace.captureError(new Error("Payment failed"));'],
        ['run' => 'console.warn(`${sends} sends`);'],
    ], ['enabled' => false]);

    expect($page['warnings'])->toBe(['Failed to send error to Ranetrace: Error: offline', '2 sends']);
});

/**
 * Without the value, every one of these is the same error to whoever reads it,
 * and to the deduplication.
 */
test('a rejection with something that is no error, text or object says with what', function (): void {
    $page = pageRunning(<<<'JS'
        for (const reason of [404, 500, null, undefined, false, 10n]) {
            dispatchEvent(new Event('unhandledrejection', { reason }));
        }
        JS);

    expect(array_column($page['reports'], 'message'))->toBe([
        'Unhandled Promise Rejection: 404',
        'Unhandled Promise Rejection: 500',
        'Unhandled Promise Rejection: null',
        'Unhandled Promise Rejection: undefined',
        'Unhandled Promise Rejection: false',
        'Unhandled Promise Rejection: 10',
    ]);
});

test('a rejection with an error, text or an object is reported with what it holds', function (): void {
    $page = pageRunning(<<<'JS'
        for (const reason of [new RangeError('Invalid array length'), new Error(''), 'Out of stock', { status: 500 }]) {
            dispatchEvent(new Event('unhandledrejection', { reason }));
        }
        JS);

    expect(array_map(fn (array $report): array => [$report['type'], $report['message']], $page['reports']))->toBe([
        ['RangeError', 'Invalid array length'],
        ['Error', 'Unhandled Promise Rejection'],
        ['UnhandledRejection', 'Out of stock'],
        ['UnhandledRejection', '{"status":500}'],
    ]);
});

/**
 * An error from an iframe is built by that frame's own `Error`, so it is not an
 * instance of the page's, and JSON finds nothing in it.
 */
test('an error from an iframe is read as an error', function (string $report, string $message): void {
    $page = pageRunning("const error = new iframe.TypeError('card is undefined'); {$report}", ['captureConsoleErrors' => true]);

    expect($page['reports'][0]['message'])->toBe($message)
        ->and($page['reports'][0]['stack'])->toContain('card is undefined');
})->with([
    'rejected with' => ['dispatchEvent(new Event("unhandledrejection", { reason: error }));', 'card is undefined'],
    'written to the console' => ['console.error(error);', 'Console Error: card is undefined'],
    'captured by hand' => ['Ranetrace.captureError(error);', 'card is undefined'],
]);

test('an object with a message is read as an error, and its name need not be text', function (): void {
    $page = pageRunning('dispatchEvent(new Event("unhandledrejection", { reason: { message: "Card declined", name: { first: "Ada" } } }));');

    expect($page['reports'][0])->toMatchArray(['message' => 'Card declined', 'type' => 'UnhandledRejection', 'stack' => '']);
});

test('an error with only a stack is reported under a name', function (): void {
    $page = pageRunning('Ranetrace.captureError({ stack: "at pay (app.js:1:2)" });');

    expect($page['reports'][0])->toMatchArray(['message' => 'Error', 'stack' => 'at pay (app.js:1:2)']);
});

test('a console error carries the stack of the first error among its arguments', function (string $arguments, string $stack): void {
    $page = pageRunning(
        "const at = (stack) => Object.assign(new Error('declined'), { stack }); console.error({$arguments});",
        ['captureConsoleErrors' => true],
    );

    expect($page['reports'][0]['stack'])->toBe($stack);
})->with([
    'after a text' => ['"Failed:", at("at pay")', 'at pay'],
    'the first of two' => ['"Failed:", 402, at("at pay"), at("at retry")', 'at pay'],
    'none' => ['"Failed:", { status: 402 }', ''],
]);

test('a request is recorded with its address and method, however it was described to fetch', function (string $arguments, array $recorded): void {
    $page = pageAfter([
        ['run' => "fetch({$arguments});"],
        ['run' => 'Ranetrace.captureError(new Error("Payment failed"));'],
    ]);

    expect($page['reports'][0]['breadcrumbs'][1]['data'])->toBe([...$recorded, 'status' => 200]);
})->with([
    'an address' => ['"/api/cart"', ['method' => 'GET', 'url' => '/api/cart']],
    'an address and options' => ['"/api/cart", { method: "PUT" }', ['method' => 'PUT', 'url' => '/api/cart']],
    'null options' => ['"/api/cart", null', ['method' => 'GET', 'url' => '/api/cart']],
    'a URL object' => ['new URL("https://shop.test/api/cart?page=2")', ['method' => 'GET', 'url' => 'https://shop.test/api/cart?page=2']],
    'a Request' => ['new Request("https://shop.test/api/cart", { method: "POST" })', ['method' => 'POST', 'url' => 'https://shop.test/api/cart']],
    'a Request with options over it' => ['new Request("https://shop.test/api/cart", { method: "POST" }), { method: "DELETE" }', ['method' => 'DELETE', 'url' => 'https://shop.test/api/cart']],
]);

/**
 * With the script's own requests among them, a page that reports a few errors has
 * no room left for what the visitor did.
 */
test('sending a report leaves no breadcrumb', function (): void {
    $reports = reportsPostedFor([
        ['target' => 'window', 'message' => 'Uncaught Error: first'],
        ['target' => 'window', 'message' => 'Uncaught Error: second'],
    ]);

    expect(array_column($reports[1]['breadcrumbs'], 'message'))->toBe(['Page loaded']);
});
