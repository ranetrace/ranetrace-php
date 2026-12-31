<?php

declare(strict_types=1);

use Ranetrace\Php\Events\EventItemBuilder;
use Ranetrace\Php\Events\EventLimits;
use Ranetrace\Php\Events\EventTracker;
use Ranetrace\Php\Support\FingerprintGenerator;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\SecretScrubber;
use Ranetrace\Php\Tests\Doubles\ArrayBuffer;

/**
 * The exact key set the events endpoint accepts. An extra or missing key here
 * refuses every event in production, so the tests below assert the key set
 * itself, not only the values.
 *
 * @var array<int, string>
 */
const EVENT_KEYS = [
    'id',
    'event_name',
    'properties',
    'user',
    'timestamp',
    'url',
    'user_agent_hash',
    'session_id_hash',
];

/**
 * @param  array<string, mixed>  $overrides
 */
function eventTracker(ArrayBuffer $buffer, array $overrides = []): EventTracker
{
    $config = testConfig(array_replace([
        'internal_logging' => ['enabled' => false],
    ], $overrides));

    return new EventTracker(
        $config,
        $buffer,
        new SecretScrubber($config, new InternalLogger($config)),
        new FingerprintGenerator($config),
        new InternalLogger($config),
    );
}

/**
 * @return array<string, mixed>
 */
function firstEvent(ArrayBuffer $buffer): array
{
    return $buffer->payloads('events')[0];
}

test('it buffers an event under the events type with exactly the eight wire keys', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('checkout_started', ['plan' => 'pro']);

    expect($buffer->count('events'))->toBe(1)
        ->and(array_keys(firstEvent($buffer)))->toBe(EVENT_KEYS);
});

/**
 * The API reads two events with one id as one event sent twice, and keeps
 * both only when their ids differ. A counter tracked twice in a loop is alike
 * in every other field, so the id is all that keeps the second one.
 */
test('two events tracked alike in every field each carry their own uuid', function (): void {
    $buffer = new ArrayBuffer;
    $tracker = eventTracker($buffer);

    $tracker->track('order_shipped');
    $tracker->track('order_shipped');

    [$first, $second] = $buffer->payloads('events');

    expect($first['id'])->toMatch(UUID_V4_PATTERN)
        ->and($second['id'])->toMatch(UUID_V4_PATTERN)
        ->and($second['id'])->not->toBe($first['id']);
});

test('a property named id does not replace the id of the event', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('order_shipped', ['id' => 'ORD-4821']);

    expect(firstEvent($buffer)['id'])->toMatch(UUID_V4_PATTERN)
        ->and(firstEvent($buffer)['properties'])->toBe(['id' => 'ORD-4821']);
});

test('it records the event name and an iso 8601 timestamp', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('checkout_started');

    $event = firstEvent($buffer);

    expect($event['event_name'])->toBe('checkout_started')
        ->and($event['timestamp'])->toMatch('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}$/');
});

test('it defaults properties to an empty array', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('cart_viewed');

    expect(firstEvent($buffer)['properties'])->toBe([]);
});

test('it sanitizes and scrubs event properties', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('checkout_started', [
        'api_token' => 'super-secret',
        'callback' => fn (): string => 'nope',
        'nested' => ['password' => 'hunter2', 'plan' => 'pro'],
        'endpoint' => 'https://api.test/v1?api_key=leaked&page=2',
    ]);

    expect(firstEvent($buffer)['properties'])->toBe([
        'api_token' => '[REDACTED]',
        'callback' => '[Closure]',
        'nested' => ['password' => '[REDACTED]', 'plan' => 'pro'],
        'endpoint' => 'https://api.test/v1?api_key=[REDACTED]&page=2',
    ]);
});

test('an exception in an event property brings no values passed to functions', function (): void {
    $previous = ini_set('zend.exception_ignore_args', '0');
    $buffer = new ArrayBuffer;

    try {
        (static fn (string $pin) => throw new RuntimeException('Wrong code'))('hunter2');
    } catch (RuntimeException $exception) {
        eventTracker($buffer)->track('payment_failed', ['reason' => $exception]);
    } finally {
        ini_set('zend.exception_ignore_args', (string) $previous);
    }

    expect($exception->getTraceAsString())->toContain("('hunter2')")
        ->and(firstEvent($buffer)['properties']['reason'])->toStartWith('RuntimeException: Wrong code in ')
        ->and((string) json_encode(firstEvent($buffer)))->not->toContain('hunter2');
});

test('the message of an exception in an event property is scrubbed as text', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('payment_failed', ['reason' => new RuntimeException('login with password: S3cr3t failed')]);

    expect(firstEvent($buffer)['properties']['reason'])->toStartWith('RuntimeException: login with password: [REDACTED] failed in ');
});

test('an explicit user id wins over the configured resolver', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer, ['user_resolver' => fn (): array => ['id' => 'resolved', 'email' => 'a@b.test']])
        ->track('user_logged_in', [], 42);

    expect(firstEvent($buffer)['user'])->toBe(['id' => 42]);
});

test('it falls back to the configured user resolver and keeps only the id', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer, ['user_resolver' => fn (): array => ['id' => 7, 'email' => 'a@b.test']])
        ->track('user_logged_in');

    expect(firstEvent($buffer)['user'])->toBe(['id' => 7]);
});

test('the user is null when the id is a string the backend would reject for its length', function (array $overrides, int|string|null $explicitId): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer, $overrides)->track('user_logged_in', [], $explicitId);

    expect(firstEvent($buffer)['user'])->toBeNull();
})->with([
    'explicit id' => [[], str_repeat('a', 256)],
    'resolved id' => [['user_resolver' => fn (): array => ['id' => str_repeat('a', 256)]], null],
]);

test('a resolved id reaches the event as the backend takes it, or not at all', function (mixed $resolved, ?array $user): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer, ['user_resolver' => fn (): mixed => $resolved])->track('user_logged_in');

    expect(firstEvent($buffer)['user'])->toBe($user);
})->with([
    'an int' => [['id' => 7], ['id' => 7]],
    'a string' => [['id' => 'u-7'], ['id' => 'u-7']],
    'an empty string' => [['id' => ''], null],
    'a string with space around it' => [['id' => ' u-7 '], ['id' => ' u-7 ']],
    'a string with an invalid byte' => [['id' => "u\xB17"], ['id' => "u\u{FFFD}7"]],
    'a float' => [['id' => 7.0], null],
    'a null id' => [['id' => null], null],
    'an array id' => [['id' => [7]], null],
    'no id' => [['email' => 'a@b.test'], null],
    'not an array' => ['7', null],
]);

test('an id at the backend bound of 255 characters is sent as it is', function (): void {
    $buffer = new ArrayBuffer;
    $id = str_repeat('é', 255);

    eventTracker($buffer)->track('user_logged_in', [], $id);

    expect(firstEvent($buffer)['user'])->toBe(['id' => $id]);
});

test('the user is null when nothing resolves one', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('page_view');

    expect(firstEvent($buffer)['user'])->toBeNull();

    $other = new ArrayBuffer;

    eventTracker($other, ['user_resolver' => fn (): ?array => null])->track('page_view');

    expect(firstEvent($other)['user'])->toBeNull();
});

test('a resolver that throws costs the event its user, never the event', function (Throwable $failure): void {
    $directory = tempDirectory();
    $buffer = new ArrayBuffer;

    eventTracker($buffer, [
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => true, 'level' => 'debug', 'stderr_fallback' => false],
        'user_resolver' => static fn (): array => throw $failure,
    ])->track('page_view');

    $log = internalLogContents($directory);

    expect($buffer->count('events'))->toBe(1)
        ->and(firstEvent($buffer)['user'])->toBeNull()
        ->and(mb_substr_count($log, 'Ranetrace user resolver failed'))->toBe(1)
        ->and($log)->toContain('"exception":"No session store"')
        ->and($log)->not->toContain('Failed to track event');
})->with([
    'exception' => [new RuntimeException('No session store')],
    'error' => [new Error('No session store')],
]);

test('the url is null under cli because a console process has no url', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext(['HTTP_HOST' => 'app.test', 'REQUEST_URI' => '/checkout'], console: true);
    $tracker->track('checkout_started');

    expect(firstEvent($buffer)['url'])->toBeNull();
});

test('it builds the url from the injected server context and scrubs its query', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext([
        'HTTPS' => 'on',
        'HTTP_HOST' => 'app.test',
        'REQUEST_URI' => '/checkout?token=abc123&page=2',
    ], console: false);
    $tracker->track('checkout_started');

    expect(firstEvent($buffer)['url'])->toBe('https://app.test/checkout?token=[REDACTED]&page=2');
});

test('it falls back to http and a root path when the context says little', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext(['SERVER_NAME' => 'app.test'], console: false);
    $tracker->track('checkout_started');

    expect(firstEvent($buffer)['url'])->toBe('http://app.test/');
});

test('the url is null in a web context that names no host', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext(['REQUEST_URI' => '/checkout'], console: false);
    $tracker->track('checkout_started');

    expect(firstEvent($buffer)['url'])->toBeNull();
});

test('it redacts host declared sensitive path segments from the url', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext(['HTTP_HOST' => 'app.test', 'REQUEST_URI' => '/reset/abc123'], console: false);
    $tracker->setSensitivePathValues(['abc123']);
    $tracker->track('page_view');

    expect(firstEvent($buffer)['url'])->toBe('http://app.test/reset/[REDACTED]');
});

test('it hashes the user agent and the session fingerprint rather than sending them raw', function (): void {
    $buffer = new ArrayBuffer;
    $config = testConfig(['internal_logging' => ['enabled' => false]]);

    $tracker = eventTracker($buffer);
    $tracker->setServerContext([
        'HTTP_HOST' => 'app.test',
        'REQUEST_URI' => '/',
        'HTTP_USER_AGENT' => 'Test Browser',
        'REMOTE_ADDR' => '203.0.113.10',
    ], console: false);
    $tracker->track('page_view');

    $fingerprints = new FingerprintGenerator($config);
    $event = firstEvent($buffer);

    expect($event['user_agent_hash'])->toBe($fingerprints->generateUserAgentHash('Test Browser'))
        ->and($event['session_id_hash'])->toBe($fingerprints->generateSessionIdHash('203.0.113.10', 'Test Browser'))
        ->and($event['user_agent_hash'])->not->toContain('Test Browser')
        ->and($event['session_id_hash'])->toHaveLength(64);
});

test('the user agent hash is null, never an empty string, when the request carried none', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext(['HTTP_HOST' => 'app.test', 'REQUEST_URI' => '/'], console: false);
    $tracker->track('page_view');

    expect(firstEvent($buffer)['user_agent_hash'])->toBeNull();
});

/**
 * A console process has no visitor. A session hash of the date alone would be
 * one value for every console event of the day, which the backend counts as
 * one visitor, so the event says nothing: the keys stay, with null.
 */
test('an event tracked from a console process carries no user agent hash and no session hash, whatever the server context holds', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext([
        'HTTP_USER_AGENT' => 'Symfony',
        'REMOTE_ADDR' => '127.0.0.1',
    ], console: true);
    $tracker->track('invoice_sent');

    $event = firstEvent($buffer);

    expect($event)->toHaveKeys(['user_agent_hash', 'session_id_hash'])
        ->and($event['user_agent_hash'])->toBeNull()
        ->and($event['session_id_hash'])->toBeNull();
});

test('a request without a user agent still carries a session hash, from its address', function (): void {
    $buffer = new ArrayBuffer;

    $tracker = eventTracker($buffer);
    $tracker->setServerContext(['HTTP_HOST' => 'app.test', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '203.0.113.10'], console: false);
    $tracker->track('page_view');

    expect(firstEvent($buffer)['session_id_hash'])->toHaveLength(64);
});

test('an invalid event name throws loudly because it is a developer mistake', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->track('Not Valid');
})->throws(
    InvalidArgumentException::class,
    "Invalid event name 'Not Valid'. Event names must be 3-50 characters, use snake_case format (lowercase with underscores), start with a letter, and only contain letters, numbers, and underscores."
);

test('event name validation accepts and rejects the documented shapes', function (string $name, bool $valid): void {
    expect(EventTracker::validateEventName($name))->toBe($valid);
})->with([
    ['sale', true],
    ['product_added_to_cart', true],
    ['a1_b2', true],
    ['ab', false],
    [str_repeat('a', 51), false],
    [str_repeat('a', 50), true],
    ['Sale', false],
    ['1sale', false],
    ['_sale', false],
    ['sale-now', false],
    ['sale now', false],
    ["sale\n", false],
    ["ab\n", false],
]);

/**
 * Events are usually off on a developer's machine, so a name checked only while
 * they are on would first throw in production.
 */
test('an invalid name throws while nothing is captured too', function (array $overrides): void {
    $buffer = new ArrayBuffer;
    $tracker = eventTracker($buffer, $overrides);

    expect(fn () => $tracker->track('Not Valid'))->toThrow(InvalidArgumentException::class)
        ->and($buffer->count('events'))->toBe(0);
})->with([
    'events disabled' => [['events' => ['enabled' => false]]],
    'sdk disabled' => [['enabled' => false]],
    'no api key' => [['key' => '']],
]);

test('it buffers nothing when the feature or the sdk is off or the key is missing', function (array $overrides): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer, $overrides)->track('page_view');

    expect($buffer->count('events'))->toBe(0);
})->with([
    'events disabled' => [['events' => ['enabled' => false]]],
    'sdk disabled' => [['enabled' => false]],
    'no api key' => [['key' => '']],
]);

test('a rejected buffer write is a silent drop, never an exception into the host', function (): void {
    $buffer = new ArrayBuffer;
    $buffer->rejectWrites = true;

    eventTracker($buffer)->track('page_view');

    expect($buffer->count('events'))->toBe(0);
});

test('a failure inside the capture work is swallowed', function (): void {
    $buffer = new ArrayBuffer;
    $buffer->throwOnWrite = true;

    // Exception and Error are named apart: Pest reads a name that is not a
    // class, such as the Throwable interface, as a message to look for.
    expect(fn () => eventTracker($buffer)->track('page_view'))
        ->not->toThrow(Exception::class)
        ->not->toThrow(Error::class);
});

test('the standard event name constants are the thirteen agreed names', function (): void {
    expect([
        EventTracker::PRODUCT_ADDED_TO_CART,
        EventTracker::PRODUCT_REMOVED_FROM_CART,
        EventTracker::CART_VIEWED,
        EventTracker::CHECKOUT_STARTED,
        EventTracker::CHECKOUT_COMPLETED,
        EventTracker::SALE,
        EventTracker::USER_REGISTERED,
        EventTracker::USER_LOGGED_IN,
        EventTracker::USER_LOGGED_OUT,
        EventTracker::PAGE_VIEW,
        EventTracker::SEARCH,
        EventTracker::NEWSLETTER_SIGNUP,
        EventTracker::CONTACT_FORM_SUBMITTED,
    ])->toBe([
        'product_added_to_cart',
        'product_removed_from_cart',
        'cart_viewed',
        'checkout_started',
        'checkout_completed',
        'sale',
        'user_registered',
        'user_logged_in',
        'user_logged_out',
        'page_view',
        'search',
        'newsletter_signup',
        'contact_form_submitted',
    ]);
});

test('productAddedToCart sends the documented property keys and derives the total value', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->productAddedToCart('sku-1', 'Blue Mug', 12.5, 3);

    $event = firstEvent($buffer);

    expect($event['event_name'])->toBe('product_added_to_cart')
        ->and($event['properties'])->toBe([
            'product_id' => 'sku-1',
            'product_name' => 'Blue Mug',
            'price' => 12.5,
            'quantity' => 3,
            'total_value' => 37.5,
        ]);
});

test('productAddedToCart additional properties override the base properties', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->productAddedToCart('sku-1', 'Blue Mug', 10.0, 2, null, [
        'total_value' => 999.0,
        'source' => 'quick-add',
    ]);

    expect(firstEvent($buffer)['properties'])->toBe([
        'product_id' => 'sku-1',
        'product_name' => 'Blue Mug',
        'price' => 10.0,
        'quantity' => 2,
        'total_value' => 999.0,
        'source' => 'quick-add',
    ]);
});

test('productAddedToCart sets the category after the merge so the named argument wins', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->productAddedToCart('sku-1', 'Blue Mug', 10.0, 1, 'drinkware', [
        'category' => 'smuggled',
    ]);

    expect(firstEvent($buffer)['properties']['category'])->toBe('drinkware');
});

test('productAddedToCart omits the category key entirely when it is null or empty', function (?string $category): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->productAddedToCart('sku-1', 'Blue Mug', 10.0, 1, $category);

    expect(firstEvent($buffer)['properties'])->not->toHaveKey('category');
})->with([
    'null' => [null],
    'empty string' => [''],
]);

test('sale sends the documented property keys and counts the products', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->sale('order-9', 99.95, [['sku' => 'a'], ['sku' => 'b']], 'EUR');

    $event = firstEvent($buffer);

    expect($event['event_name'])->toBe('sale')
        ->and($event['properties'])->toBe([
            'order_id' => 'order-9',
            'total_amount' => 99.95,
            'currency' => 'EUR',
            'products' => [['sku' => 'a'], ['sku' => 'b']],
            'product_count' => 2,
        ]);
});

test('sale defaults the currency to usd and additional properties override the base', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->sale('order-9', 10.0, [], null, ['product_count' => 42]);

    $properties = firstEvent($buffer)['properties'];

    expect($properties['currency'])->toBeNull()
        ->and($properties['product_count'])->toBe(42);

    $other = new ArrayBuffer;

    eventTracker($other)->sale('order-9', 10.0);

    expect(firstEvent($other)['properties']['currency'])->toBe('USD');
});

test('userRegistered and userLoggedIn pass their properties through verbatim and set the user id', function (): void {
    $buffer = new ArrayBuffer;
    $tracker = eventTracker($buffer);

    $tracker->userRegistered(11, ['plan' => 'pro']);
    $tracker->userLoggedIn('user-12', ['via' => 'sso']);

    $events = $buffer->payloads('events');

    expect($events[0]['event_name'])->toBe('user_registered')
        ->and($events[0]['properties'])->toBe(['plan' => 'pro'])
        ->and($events[0]['user'])->toBe(['id' => 11])
        ->and($events[1]['event_name'])->toBe('user_logged_in')
        ->and($events[1]['properties'])->toBe(['via' => 'sso'])
        ->and($events[1]['user'])->toBe(['id' => 'user-12']);
});

test('pageView merges additional properties over the page name', function (): void {
    $buffer = new ArrayBuffer;

    eventTracker($buffer)->pageView('pricing', ['variant' => 'b']);

    $event = firstEvent($buffer);

    expect($event['event_name'])->toBe('page_view')
        ->and($event['properties'])->toBe(['page_name' => 'pricing', 'variant' => 'b']);
});

test('custom validates the event name', function (): void {
    eventTracker(new ArrayBuffer)->custom('NOT VALID');
})->throws(InvalidArgumentException::class);

/**
 * The events endpoint's own limits are far below the per-item budget, so the
 * event is held to them first and the general budget has nothing left to do:
 * the internal log holds the event's own line and not the budget's.
 */
test('an event over the endpoint limits is buffered cut to them, and the per-item budget logs nothing', function (): void {
    $directory = tempDirectory();
    $buffer = new ArrayBuffer;

    eventTracker($buffer, [
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => true, 'level' => 'debug', 'stderr_fallback' => false],
    ])->track('checkout_started', [
        'note' => str_repeat('p', 100_000),
        'cart' => array_map(static fn (int $index): array => ['sku' => "SKU-{$index}", 'name' => "Product {$index}"], range(1, 200)),
    ]);

    $event = firstEvent($buffer);
    $log = internalLogContents($directory);

    expect(array_keys($event))->toBe(EVENT_KEYS)
        ->and($event['properties'])->toBe([
            'note' => str_repeat('p', 485).'... (truncated)',
            'cart' => ['_truncated' => EventLimits::PROPERTY_REPLACED_REASON],
        ])
        ->and(mb_strlen((string) json_encode($event), '8bit'))->toBeLessThanOrEqual(EventLimits::MAX_ITEM_BYTES)
        ->and(mb_substr_count($log, 'Event exceeded the events endpoint limits and was cut'))->toBe(1)
        ->and($log)->toContain('"event_name":"checkout_started"')
        ->and($log)->not->toContain('per-item byte budget');
});

test('a sale with a products list too large for the endpoint arrives with its order, total, currency and count', function (): void {
    $buffer = new ArrayBuffer;
    $products = array_map(static fn (int $index): array => [
        'id' => "PROD-{$index}",
        'name' => "Organic cotton t-shirt, size M, colour number {$index}",
        'sku' => "TS-ORG-M-{$index}",
        'category' => 'Clothing',
        'price' => 29.99,
        'quantity' => 2,
    ], range(1, 40));

    expect(mb_strlen((string) json_encode($products), '8bit'))->toBeGreaterThan(EventLimits::MAX_ITEM_BYTES);

    eventTracker($buffer)->sale('ORD-4821', 2399.20, $products, 'EUR');

    $event = firstEvent($buffer);

    expect($event['event_name'])->toBe('sale')
        ->and($event['properties'])->toBe([
            'order_id' => 'ORD-4821',
            'total_amount' => 2399.20,
            'currency' => 'EUR',
            'products' => ['_truncated' => EventLimits::PROPERTY_REPLACED_REASON],
            'product_count' => 40,
        ])
        ->and(mb_strlen((string) json_encode($event), '8bit'))->toBeLessThanOrEqual(EventLimits::MAX_ITEM_BYTES);
});

test('a sale with more products than the sanitizer reads still arrives with its product count', function (): void {
    $buffer = new ArrayBuffer;
    $products = array_fill(0, 6_000, ['id' => 'PROD-1', 'sku' => 'TS-1', 'price' => 29.99, 'quantity' => 2]);

    eventTracker($buffer)->sale('ORD-4821', 2399.20, $products, 'EUR');

    expect(firstEvent($buffer)['properties'])->toBe([
        'order_id' => 'ORD-4821',
        'total_amount' => 2399.20,
        'currency' => 'EUR',
        'products' => ['_truncated' => EventLimits::PROPERTY_REPLACED_REASON],
        'product_count' => 6_000,
    ]);
});

/**
 * The event a web request to $requestUri on shop.test buffers, or an empty
 * array when none was buffered.
 *
 * @return array<string, mixed>
 */
function eventTrackedAt(string $requestUri): array
{
    $buffer = new ArrayBuffer;
    $tracker = eventTracker($buffer);
    $tracker->setServerContext(['HTTP_HOST' => 'shop.test', 'REQUEST_URI' => $requestUri], console: false);
    $tracker->track('search_performed');

    return $buffer->payloads('events')[0] ?? [];
}

/**
 * The events endpoint takes a `url` of at most 2,000 characters and refuses
 * the event otherwise, so a longer one is cut, as an error's is.
 */
test('an event from a url over 2,000 characters arrives with the url cut to 2,000, the suffix included', function (): void {
    $url = eventTrackedAt('/'.str_repeat('a', 6_000))['url'];

    expect(mb_strlen($url))->toBe(2_000)
        ->and($url)->toBe('http://shop.test/'.str_repeat('a', 1_968).'... (truncated)');
});

test('an event url of exactly 2,000 characters is sent whole', function (): void {
    $requestUri = '/'.str_repeat('a', 2_000 - mb_strlen('http://shop.test/'));

    expect(eventTrackedAt($requestUri)['url'])->toBe('http://shop.test'.$requestUri);
});

/**
 * Built directly: escaped, a URL this long is far over the item limit, so a
 * tracked event carrying it would be dropped after the cut.
 */
test('an event url is counted and cut in characters, not bytes', function (): void {
    $config = testConfig(['internal_logging' => ['enabled' => false]]);
    $url = (new EventItemBuilder(new SecretScrubber($config, new InternalLogger($config))))
        ->build('search_performed', [], null, '2026-11-13T09:30:45+00:00', 'http://shop.test/'.str_repeat('é', 1_990), null, null)['url'];

    expect(mb_strlen($url))->toBe(2_000)
        ->and(mb_check_encoding($url, 'UTF-8'))->toBeTrue()
        ->and($url)->toEndWith('é... (truncated)');
});

/**
 * Cut first, a secret that straddles the boundary would keep its head: the
 * scrubber would no longer see a whole `token=` value to redact.
 */
test('an event url is scrubbed before it is cut, so no part of a secret survives the boundary', function (): void {
    $url = eventTrackedAt('/'.str_repeat('a', 1_950).'?token=supersecretvalue123')['url'];

    expect(mb_strlen($url))->toBeLessThanOrEqual(2_000)
        ->and($url)->not->toContain('super');
});

/**
 * Escaped as the server measures it, each non-ASCII character of a URL takes
 * six bytes, so a URL within its 2,000 characters can still hold the event
 * over 5,120 bytes when nothing else is left to give way.
 */
test('an event whose url fits its 2,000 characters but not the item limit once escaped is not buffered', function (): void {
    expect(eventTrackedAt('/'.str_repeat('é', 1_900)))->toBe([]);
});
