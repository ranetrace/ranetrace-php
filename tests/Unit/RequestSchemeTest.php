<?php

declare(strict_types=1);

use Ranetrace\Php\Errors\ErrorContext;
use Ranetrace\Php\Events\EventTracker;
use Ranetrace\Php\Support\FingerprintGenerator;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\SecretScrubber;
use Ranetrace\Php\Tests\Doubles\ArrayBuffer;

/**
 * @param  array<string, mixed>  $server
 */
function trackedEventUrl(array $server): string
{
    $config = testConfig(['internal_logging' => ['enabled' => false]]);
    $log = new InternalLogger($config);
    $buffer = new ArrayBuffer;

    $tracker = new EventTracker($config, $buffer, new SecretScrubber($config, $log), new FingerprintGenerator($config), $log);
    $tracker->setServerContext($server, console: false);
    $tracker->track('page_view');

    return $buffer->payloads('events')[0]['url'];
}

test('an error and an event of one request name the same scheme', function (array $server, string $scheme): void {
    $server += ['HTTP_HOST' => 'shop.test', 'REQUEST_URI' => '/orders'];

    expect(ErrorContext::fromServer($server, isConsole: false)->url)->toBe($scheme.'://shop.test/orders')
        ->and(trackedEventUrl($server))->toBe($scheme.'://shop.test/orders');
})->with([
    'HTTPS on' => [['HTTPS' => 'on'], 'https'],
    'HTTPS off' => [['HTTPS' => 'OFF'], 'http'],
    'HTTPS empty, as some servers set it on a plain request' => [['HTTPS' => ''], 'http'],
    'only REQUEST_SCHEME' => [['REQUEST_SCHEME' => 'HTTPS'], 'https'],
    'only port 443' => [['SERVER_PORT' => '443'], 'https'],
    'a REQUEST_SCHEME that disagrees with the port' => [['REQUEST_SCHEME' => 'http', 'SERVER_PORT' => '443'], 'http'],
    'port 80' => [['SERVER_PORT' => '80'], 'http'],
    'nothing at all' => [[], 'http'],
    'a header the client can set' => [['HTTP_X_FORWARDED_PROTO' => 'https', 'HTTP_FORWARDED' => 'proto=https'], 'http'],
]);
