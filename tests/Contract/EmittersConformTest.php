<?php

declare(strict_types=1);

use Monolog\Level;
use Monolog\LogRecord;
use Ranetrace\Php\Contract\WireContract;
use Ranetrace\Php\Errors\ErrorReporter;
use Ranetrace\Php\Errors\PayloadBuilder;
use Ranetrace\Php\Events\EventLimits;
use Ranetrace\Php\Events\EventTracker;
use Ranetrace\Php\JavaScript\ErrorItemBuilder;
use Ranetrace\Php\JavaScript\Relay;
use Ranetrace\Php\Logging\RanetraceHandler;
use Ranetrace\Php\Support\FingerprintGenerator;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\SecretScrubber;
use Ranetrace\Php\Tests\Contract\DescriptorValidator;
use Ranetrace\Php\Tests\Doubles\ArrayBuffer;

/**
 * The four emitters, each producing one buffered payload through its real
 * capture path.
 *
 * The helpers are local rather than borrowed from the unit tests: those live in
 * `tests/Unit`, and a Pest file only sees functions from files loaded in the
 * same process, which parallel runs do not guarantee.
 *
 * @return array<string, array<string, mixed>>
 */
function contractEmittedPayloads(): array
{
    $config = testConfig([
        'environment' => 'testing',
        'internal_logging' => ['enabled' => false],
        'logging' => ['enabled' => true],
        'javascript_errors' => ['enabled' => true],
    ]);

    $scrubber = new SecretScrubber($config, new InternalLogger($config));
    $fingerprints = new FingerprintGenerator($config);
    $log = new InternalLogger($config);

    $buffer = new ArrayBuffer;

    $reporter = new ErrorReporter($config, $buffer, $scrubber, $log);
    $reporter->setServerContext(['REQUEST_METHOD' => 'GET', 'HTTP_HOST' => 'app.test', 'REQUEST_URI' => '/orders/912'], false);
    $reporter->report(new RuntimeException('Something broke'));

    (new EventTracker($config, $buffer, $scrubber, $fingerprints, $log))
        ->track('checkout_completed', ['order_id' => 'ORD-4821', 'total_amount' => 149.95]);

    (new RanetraceHandler($config, $buffer, $scrubber, $log))->handle(new LogRecord(
        new DateTimeImmutable('2026-08-19 09:30:45'),
        'payments',
        Level::Warning,
        'Payment gateway timed out',
        ['order_id' => 'ORD-4821'],
        [],
    ));

    (new Relay($config, $buffer, $scrubber, $fingerprints, $log))->handleRequest(
        [
            'HTTP_HOST' => 'app.test',
            'HTTP_ORIGIN' => 'https://app.test',
            'HTTP_USER_AGENT' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
        ],
        [
            'message' => "Cannot read properties of undefined (reading 'total')",
            'url' => 'https://app.test/cart',
            'timestamp' => '2026-08-19T09:30:45+00:00',
        ],
    );

    $payloads = [];

    foreach (WireContract::itemTypes() as $type) {
        $payloads[$type] = $buffer->payloads($type)[0] ?? [];
    }

    return $payloads;
}

test('every emitted item satisfies its field spec, with no key outside it', function (string $type): void {
    $payload = contractEmittedPayloads()[$type];

    expect($payload)->not->toBe([])
        ->and(DescriptorValidator::violationsOfEmitted($type, $payload))->toBe([]);
})->with(WireContract::itemTypes());

/**
 * The generic `framework` / `framework_version` pair carries the framework
 * identity. The error type's allow-list is strict, so the ingest refuses an
 * item carrying the retired key, and every error that carried it would be lost.
 */
test('the error payload never carries the legacy laravel_version key', function (): void {
    expect(contractEmittedPayloads()['errors'])
        ->not->toHaveKey('laravel_version')
        ->toHaveKey('framework')
        ->toHaveKey('framework_version');
});

/**
 * `browser_info` is where the SDK adds keys of its own next to what the browser
 * reports, so its key set is pinned against the fixture both ways: a key the
 * fixture does not declare would never reach the dashboard, and one the SDK
 * stops sending would silently empty a column there.
 */
test('the emitted browser info keys are exactly the ones the fixture declares', function (): void {
    $declared = [];

    foreach (array_keys(WireContract::item('javascript_errors')['fields']) as $field) {
        if (str_starts_with((string) $field, 'browser_info.')) {
            $declared[] = mb_substr((string) $field, mb_strlen('browser_info.'));
        }
    }

    expect(array_keys(contractEmittedPayloads()['javascript_errors']['browser_info']))
        ->toBe($declared)
        ->toBe([...ErrorItemBuilder::BROWSER_INFO_KEYS, 'name', 'version']);
});

test('the emitted javascript error names the browser and its version', function (): void {
    expect(contractEmittedPayloads()['javascript_errors']['browser_info'])
        ->name->toBe('Chrome')
        ->version->toBe('140');
});

/**
 * The fixtures mark `id` as not required, so the field spec passes an item
 * without one. The builder makes one for each item, and the field spec holds
 * its form.
 */
test('the emitted item carries an id', function (string $type): void {
    expect(contractEmittedPayloads()[$type])->toHaveKey('id');
})->with(['errors', 'events', 'javascript_errors']);

/**
 * A method the endpoint takes and the SDK does not know would arrive as null,
 * and one the SDK sends and the endpoint refuses costs the whole error.
 */
test('the request methods an error may carry are exactly the ones the contract takes', function (): void {
    expect(PayloadBuilder::REQUEST_METHODS)->toBe(WireContract::item('errors')['fields']['method']['enum']);
});

/**
 * A name the SDK takes and the endpoint refuses is an event that is captured,
 * sent and lost; one the SDK refuses and the endpoint takes throws in the
 * host's code for nothing.
 */
test('the event name check takes exactly the names the contract takes', function (string $name): void {
    $item = [...WireContract::item('events')['examples']['minimal'], 'event_name' => $name];

    expect(EventTracker::validateEventName($name))->toBe(DescriptorValidator::violationsOf('events', $item) === []);
})->with([
    'the shortest' => ['abc'],
    'one character short' => ['ab'],
    'the longest' => [str_repeat('a', 50)],
    'one character long' => [str_repeat('a', 51)],
    'digits and underscores' => ['a1_b2'],
    'a leading digit' => ['1sale'],
    'a leading underscore' => ['_sale'],
    'a capital' => ['Legacy_signup'],
    'a dot' => ['legacy.signup'],
    'a dash' => ['legacy-signup'],
    'a space' => ['legacy signup'],
    'a letter outside ascii' => ['verkocht_één'],
    'nothing' => [''],
]);

test('the contract takes no event name that ends in a newline', function (): void {
    $item = [...WireContract::item('events')['examples']['minimal'], 'event_name' => "sale\n"];

    expect(DescriptorValidator::violationsOf('events', $item))->toHaveCount(1);
});

/**
 * The SDK cuts an event to the events endpoint's two size checks, so its
 * numbers must be the endpoint's: a limit above the endpoint's lets a refused
 * event through, and one below it cuts events the endpoint would take.
 */
test('the event limits equal the events endpoint checks', function (): void {
    $checks = WireContract::item('events')['additional_checks'];

    expect(EventLimits::MAX_ITEM_BYTES)->toBe($checks['max_item_bytes']['value'])
        ->and(EventLimits::MAX_PROPERTY_VALUE_BYTES)->toBe($checks['max_property_value_chars']['value']);
});

test('an event emitted past the endpoint limits satisfies its field spec and both size checks', function (): void {
    $config = testConfig(['environment' => 'testing', 'internal_logging' => ['enabled' => false]]);
    $log = new InternalLogger($config);
    $buffer = new ArrayBuffer;

    (new EventTracker($config, $buffer, new SecretScrubber($config, $log), new FingerprintGenerator($config), $log))
        ->track('checkout_completed', [
            'order_id' => 'ORD-4821',
            'note' => str_repeat('ü/', 400),
            'lines' => array_map(static fn (int $index): string => "https://shop.test/products/{$index}", range(1, 300)),
        ]);

    $payload = $buffer->payloads('events')[0];
    $checks = WireContract::item('events')['additional_checks'];
    $longest = max(array_map(
        static fn (mixed $value): int => is_string($value) ? mb_strlen($value) : 0,
        $payload['properties'],
    ));

    expect(mb_strlen((string) json_encode($payload), '8bit'))->toBeLessThanOrEqual($checks['max_item_bytes']['value'])
        ->and($longest)->toBeLessThanOrEqual($checks['max_property_value_chars']['value'])
        ->and(DescriptorValidator::violationsOfEmitted('events', $payload))->toBe([]);
});

/**
 * A string of exactly $length characters for $field, multibyte past its
 * prefix so a limit counted in bytes would not hold it.
 */
function contractValueOfLength(string $field, int $length): string
{
    $prefix = match ($field) {
        'url' => 'https://app.test/',
        'console_command' => 'artisan run ',
        default => '',
    };

    return $prefix.str_repeat('é', $length - mb_strlen($prefix));
}

/**
 * The value at a dot path of an emitted item, with `*` read as the first entry.
 */
function contractFieldValue(array $payload, string $field): mixed
{
    foreach (explode('.', $field) as $segment) {
        $payload = is_array($payload) ? ($payload[$segment === '*' ? 0 : $segment] ?? null) : null;
    }

    return $payload;
}

/**
 * One item of $type emitted with $field set to $value.
 *
 * Errors and logs go through their real capture paths. A JavaScript error goes
 * through the shared builder the relay and the Laravel SDK's controller both
 * call: the relay refuses a browser payload past these limits before building,
 * but the builder scrubs afterwards and is called by a controller with its own
 * validation, so it is the builder that has to hold them.
 *
 * @return array<string, mixed>
 */
function contractEmittedWith(string $type, string $field, string $value): array
{
    $root = in_array($field, ['environment', 'framework', 'framework_version'], true) ? [$field => $value] : [];
    $config = testConfig([
        'environment' => 'testing',
        'internal_logging' => ['enabled' => false],
        'logging' => ['enabled' => true],
        ...$root,
    ]);
    $log = new InternalLogger($config);
    $scrubber = new SecretScrubber($config, $log);
    $buffer = new ArrayBuffer;

    if ($type === 'errors') {
        $reporter = new ErrorReporter($config, $buffer, $scrubber, $log);
        $reporter->setServerContext($field === 'console_command' ? ['argv' => explode(' ', $value, 2)] : [], true);
        $reporter->report(new RuntimeException('Something broke'));

        return $buffer->payloads('errors')[0];
    }

    if ($type === 'logs') {
        (new RanetraceHandler($config, $buffer, $scrubber, $log))->handle(new LogRecord(
            new DateTimeImmutable('2026-08-19 09:30:45'),
            $value,
            Level::Warning,
            'Payment gateway timed out',
        ));

        return $buffer->payloads('logs')[0];
    }

    $payload = [
        'message' => 'Something broke',
        'url' => 'https://app.test/cart',
        'breadcrumbs' => [['timestamp' => '2026-08-19T09:30:45+00:00', 'category' => 'ui', 'message' => 'clicked', 'data' => []]],
    ];

    if (str_starts_with($field, 'breadcrumbs.*.')) {
        $payload['breadcrumbs'][0][mb_substr($field, mb_strlen('breadcrumbs.*.'))] = $value;
    } elseif ($field !== 'environment') {
        $payload[$field] = $value;
    }

    return (new ErrorItemBuilder($config, $scrubber))->build($payload, null, null, null);
}

/**
 * The SDK's cuts are held to the fixtures' numbers rather than to a copy of
 * them: a field at its `max` arrives whole, and one character past it arrives
 * cut to something the endpoint takes.
 */
test('a string field at its endpoint limit is sent whole and one past it is cut to fit the field spec', function (string $type, string $field): void {
    $fields = WireContract::item($type)['fields'];
    $max = $fields[$field]['max'];

    $atLimit = contractValueOfLength($field, $max);
    $pastLimit = contractEmittedWith($type, $field, contractValueOfLength($field, $max + 1));

    expect(contractFieldValue(contractEmittedWith($type, $field, $atLimit), $field))->toBe($atLimit)
        ->and(mb_strlen(contractFieldValue($pastLimit, $field)))->toBe($max)
        ->and(DescriptorValidator::violationsOfEmitted($type, $pastLimit))->toBe([]);
})->with([
    'errors environment' => ['errors', 'environment'],
    'errors framework' => ['errors', 'framework'],
    'errors framework_version' => ['errors', 'framework_version'],
    'errors console_command' => ['errors', 'console_command'],
    'javascript_errors message' => ['javascript_errors', 'message'],
    'javascript_errors stack' => ['javascript_errors', 'stack'],
    'javascript_errors url' => ['javascript_errors', 'url'],
    'javascript_errors type' => ['javascript_errors', 'type'],
    'javascript_errors filename' => ['javascript_errors', 'filename'],
    'javascript_errors environment' => ['javascript_errors', 'environment'],
    'javascript_errors breadcrumbs.*.category' => ['javascript_errors', 'breadcrumbs.*.category'],
    'javascript_errors breadcrumbs.*.message' => ['javascript_errors', 'breadcrumbs.*.message'],
    'logs channel' => ['logs', 'channel'],
]);

test('the fixtures refuse an id that is not a uuid', function (string $type): void {
    $spec = WireContract::item($type);
    $example = [...$spec['examples']['full'], 'id' => 'not-a-uuid'];

    expect(DescriptorValidator::violations($spec['fields'], $example))->toHaveCount(1);
})->with(['events', 'javascript_errors', 'errors']);

/**
 * The context a throwable carries is the error item's one free-shape field, so
 * the bounded value the builder emits is checked against the fixture's depth,
 * key-count and encoded-size rules, not only its type.
 */
test('the emitted error context satisfies the field spec, bounds included', function (): void {
    $config = testConfig(['environment' => 'testing', 'internal_logging' => ['enabled' => false]]);
    $log = new InternalLogger($config);
    $buffer = new ArrayBuffer;

    $context = [];

    for ($index = 1; $index <= 120; $index++) {
        $context["key_{$index}"] = ['a' => ['b' => ['c' => ['d' => ['e' => ['f' => str_repeat('x', 300)]]]]]];
    }

    $throwable = new class('Something broke', $context) extends RuntimeException
    {
        /**
         * @param  array<string, mixed>  $context
         */
        public function __construct(string $message, private readonly array $context)
        {
            parent::__construct($message);
        }

        /**
         * @return array<string, mixed>
         */
        public function context(): array
        {
            return $this->context;
        }
    };

    $reporter = new ErrorReporter($config, $buffer, new SecretScrubber($config, $log), $log);
    $reporter->setServerContext([], true);
    $reporter->report($throwable);

    $payload = $buffer->payloads('errors')[0];

    expect($payload['exception_context'])->toBeArray()->not->toBeEmpty()
        ->and(DescriptorValidator::violationsOfEmitted('errors', $payload))->toBe([]);
});

/**
 * The structured frames are three nested shapes the backend allow-lists key by
 * key, so a real report with a previous chain is checked against every rule
 * the fixture states for them, cross-field rules included.
 */
test('the emitted error frames and previous chain satisfy the field spec', function (): void {
    $config = testConfig(['environment' => 'testing', 'internal_logging' => ['enabled' => false]]);
    $log = new InternalLogger($config);
    $buffer = new ArrayBuffer;

    // Built inside a closure, so the closure's call site in this file is the
    // innermost frame: an app frame with source lines.
    $chain = static function (): RuntimeException {
        $exception = new RuntimeException('level 0');

        for ($level = 1; $level <= 7; $level++) {
            $exception = new RuntimeException('level '.$level, 0, $exception);
        }

        return $exception;
    };

    $exception = $chain();

    $reporter = new ErrorReporter($config, $buffer, new SecretScrubber($config, $log), $log);
    $reporter->setServerContext([], true);
    $reporter->report($exception);

    $payload = $buffer->payloads('errors')[0];

    expect($payload['frames'])->not->toBeEmpty()
        ->and($payload['previous'])->toHaveCount(5)
        ->and(array_filter(array_column($payload['frames'], 'source')))->not->toBeEmpty()
        ->and(DescriptorValidator::violationsOfEmitted('errors', $payload))->toBe([]);
});
