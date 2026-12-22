<?php

declare(strict_types=1);

/*
 * What the flush at the end of a request does to the response of the host.
 * The CLI has no function that closes a response, so a script can define its
 * own, which says when it was called. Under php-fpm the visitor has the page at
 * that moment.
 */

const RESPONSE_CLOSER = <<<'PHP'
    function fastcgi_finish_request(): bool
    {
        echo 'response closed, session ', session_status() === PHP_SESSION_ACTIVE ? 'open' : 'closed', "\n";

        return true;
    }

    PHP;

/**
 * Run $code as the request of a host with the shutdown flush on, whose
 * transport prints the type of each batch it is given, and return what the
 * process printed.
 */
function shutdownOutput(string $code, ?string $directory = null, string $key = 'test-api-key-12345'): string
{
    $directory ??= tempDirectory();
    $settings = var_export([
        'key' => $key,
        'buffer_path' => $directory,
        'internal_logging' => ['enabled' => false],
    ], true);

    // Strict mode, on by default from PHP 8.6, replaces the session id a script picks.
    $run = runPhp(['-d', 'session.save_path='.$directory, '-d', 'session.use_strict_mode=0', '-d', 'session.use_cookies=0', '-d', 'session.cache_limiter=', '-r', <<<PHP
        require 'vendor/autoload.php';

        \$ranetrace = Ranetrace\\Php\\Ranetrace::init({$settings})->withHttpClient(new class implements Ranetrace\\Php\\Http\\HttpClientInterface
        {
            public function post(string \$url, array \$headers, string \$body, int \$connectTimeout, int \$timeout): Ranetrace\\Php\\Http\\RawResponse
            {
                echo 'sent ', basename(dirname(\$url)), "\\n";

                return new Ranetrace\\Php\\Http\\RawResponse(200, '{"success":true,"items":{"received":1,"processed":1}}');
            }
        });

        {$code}
        PHP]);

    expect($run['stderr'])->toBe('')
        ->and($run['status'])->toBe(0);

    return $run['stdout'];
}

test('the response and the session are closed once, before the first batch is sent', function (): void {
    $directory = tempDirectory();

    $output = shutdownOutput(RESPONSE_CLOSER.<<<'PHP'
        session_id('visitor');
        session_start();
        $_SESSION['cart'] = 'three mugs';
        $ranetrace->report(new RuntimeException('boom'));
        $ranetrace->trackEvent('page_view');
        PHP, $directory);

    expect($output)->toBe("response closed, session closed\nsent errors\nsent events\n")
        ->and((string) file_get_contents($directory.'/sess_visitor'))->toContain('three mugs');
});

test('a response closed by LiteSpeed is closed first too', function (): void {
    $output = shutdownOutput(str_replace('fastcgi_', 'litespeed_', RESPONSE_CLOSER).'$ranetrace->trackEvent("page_view");');

    expect($output)->toBe("response closed, session closed\nsent events\n");
});

test('a request that sends nothing keeps its response and its session', function (string $code, string $key = 'test-api-key-12345'): void {
    $directory = tempDirectory();
    spoolItem($directory);

    $output = shutdownOutput(RESPONSE_CLOSER.$code.<<<'PHP'

        session_start();
        final class LateWriter
        {
            public function __destruct()
            {
                echo 'session ', session_status() === PHP_SESSION_ACTIVE ? 'open' : 'closed', "\n";
            }
        }
        $lateWriter = new LateWriter;
        PHP, $directory, $key);

    expect($output)->toBe("session open\n");
})->with([
    'nothing waits' => ['$ranetrace->buffer()->clear("errors");'],
    'the feature is paused' => ['$ranetrace->pauses()->pauseFeature("errors", 900, "network");'],
    'everything is paused' => ['$ranetrace->pauses()->pauseGlobal(900, "401");'],
    'no key' => ['', ''],
]);

test('a server that cannot close a response still gets the session back before the send', function (): void {
    $output = shutdownOutput(<<<'PHP'
        session_start();
        $ranetrace->trackEvent('page_view');
        $ranetrace->withHttpClient(new class implements Ranetrace\Php\Http\HttpClientInterface
        {
            public function post(string $url, array $headers, string $body, int $connectTimeout, int $timeout): Ranetrace\Php\Http\RawResponse
            {
                echo 'session ', session_status() === PHP_SESSION_ACTIVE ? 'open' : 'closed', ' while sending';

                return new Ranetrace\Php\Http\RawResponse(200, '{"success":true,"items":{"received":1,"processed":1}}');
            }
        });
        PHP);

    expect($output)->toBe('session closed while sending');
});

test('a flush the host asks for during the request leaves the response alone', function (): void {
    $output = shutdownOutput(RESPONSE_CLOSER.<<<'PHP'
        session_start();
        $ranetrace->trackEvent('page_view');
        $ranetrace->flush();
        echo 'session ', session_status() === PHP_SESSION_ACTIVE ? 'open' : 'closed', "\n";
        PHP);

    expect($output)->toBe("sent events\nsession open\n");
});

/**
 * Closing the response runs the host's output callbacks, and closing the
 * session its session handler. Either can throw.
 */
test('the batch is sent when the host throws while its response is closed', function (): void {
    $output = shutdownOutput(<<<'PHP'
        function fastcgi_finish_request(): bool
        {
            throw new RuntimeException('The output callback broke');
        }

        $ranetrace->trackEvent('page_view');
        PHP);

    expect($output)->toBe("sent events\n");
});

/**
 * A newer SDK takes over the flush of an older one on the same buffer. Another
 * application in the process, with a key and a buffer of its own, keeps its.
 */
test('every buffer in the process is flushed once, whatever the number of SDKs on it', function (): void {
    $output = shutdownOutput(sprintf(<<<'PHP'
        $transport = new class implements Ranetrace\Php\Http\HttpClientInterface
        {
            public function post(string $url, array $headers, string $body, int $connectTimeout, int $timeout): Ranetrace\Php\Http\RawResponse
            {
                echo $headers['Authorization'], ' ', count(json_decode($body, true)['events']), "\n";

                return new Ranetrace\Php\Http\RawResponse(200, '{"success":true,"items":{"received":1,"processed":1}}');
            }
        };
        $settings = $ranetrace->config()->all();
        $ranetrace->trackEvent('page_view');

        $newer = (new Ranetrace\Php\Ranetrace($settings))->withHttpClient($transport);
        $newer->trackEvent('page_view');

        $other = (new Ranetrace\Php\Ranetrace(['key' => 'other-key', 'buffer_path' => %s] + $settings))->withHttpClient($transport);
        $other->trackEvent('page_view');
        PHP, var_export(tempDirectory(), true)));

    expect($output)->toBe("Bearer test-api-key-12345 2\nBearer other-key 1\n");
});
