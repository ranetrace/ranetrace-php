<?php

declare(strict_types=1);

use Monolog\Logger;
use Ranetrace\Php\Tests\Doubles\FakeHttpClient;

/*
 * A plain PHP host can set `mb_internal_encoding()` to something other than
 * UTF-8 in its bootstrap, as older codebases do. The SDK's items are UTF-8
 * whatever the host works in, so every length it counts and every cut it
 * makes has to be the same there: a count in bytes cuts a field short, and a
 * cut inside a character leaves a string JSON cannot encode.
 */

/**
 * One item of each type, captured and sent while the host's internal encoding
 * is $encoding, without the fields that differ from run to run: the ids, the
 * times, and the text trace, which spells out this function's argument.
 *
 * @return array<string, list<array<string, mixed>>>
 */
function itemsCapturedUnder(string $encoding): array
{
    $http = FakeHttpClient::respondingWith(200);
    $long = str_repeat('ü€日本', 5_000);
    $previous = mb_internal_encoding();

    mb_internal_encoding($encoding);

    try {
        $sdk = capturingSdk($http, [
            'environment' => 'tëst-'.str_repeat('é', 60),
            'project_root' => dirname(__DIR__, 2),
            'logging' => ['enabled' => true],
            'javascript_errors' => ['enabled' => true],
        ]);

        $sdk->report(new RuntimeException("Fout bij {$long} password=gëheim"));
        $sdk->trackEvent('checkout_completed', ['note' => str_repeat('é', 600), 'customer' => 'Zoë']);
        (new Logger('betalingen-'.str_repeat('é', 300), [$sdk->monologHandler()]))
            ->error("Betaling mislukt {$long}", ['customer' => 'Zoë', 'reason' => $long]);
        $sdk->relay()->handleRequest(
            ['HTTP_USER_AGENT' => 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'],
            [
                'message' => 'Fout '.str_repeat('é', 1_990),
                'url' => 'https://app.test/'.str_repeat('ü', 1_900),
                'stack' => str_repeat('日本', 4_990),
                'type' => str_repeat('é', 99),
                'filename' => 'https://app.test/'.str_repeat('ü', 480).'.js',
                'breadcrumbs' => [['timestamp' => 'now', 'category' => str_repeat('é', 99), 'message' => str_repeat('é', 499)]],
            ],
        );

        $sdk->flush();
    } finally {
        mb_internal_encoding($previous);
    }

    $items = [];

    foreach ($http->requests as $index => $request) {
        foreach ($http->payload($index) as $type => $sent) {
            foreach ($sent as $item) {
                unset($item['id'], $item['timestamp'], $item['time'], $item['trace']);
                $items[$type][] = $item;
            }
        }
    }

    ksort($items);

    return $items;
}

test('a host with a non-UTF-8 internal encoding sends the items a UTF-8 host sends', function (string $encoding): void {
    // One call site for both, so the frames of the two errors are the same.
    [$expected, $items] = array_map(itemsCapturedUnder(...), ['UTF-8', $encoding]);

    expect(array_keys($expected))->toBe(['errors', 'events', 'javascript_errors', 'logs'])
        ->and(array_keys($items))->toBe(array_keys($expected));

    foreach ($expected as $type => $sent) {
        expect($items[$type])->toBe($sent);
    }
})->with(['ISO-8859-1', 'SJIS', 'ASCII']);
