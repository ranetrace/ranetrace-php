<?php

declare(strict_types=1);

namespace Ranetrace\Php\Http;

use Ranetrace\Php\Support\Diagnostics;
use Throwable;

/**
 * The transport of the flush at the end of a request: it hands the visitor the
 * finished response before the first batch goes out, so nobody waits for the
 * API.
 *
 * It wraps the transport rather than the flush, because only a request to the
 * API is worth closing the response for. A flush that finds nothing to send, no
 * key or a pause never gets here, and that response ends as the host left it.
 *
 * PHP-FPM, FrankenPHP and LiteSpeed can close a response. Under Apache's module
 * the visitor waits until the script ends, whatever runs last in it.
 */
final class AfterResponseHttpClient implements HttpClientInterface
{
    private bool $isResponseClosed = false;

    public function __construct(
        private readonly HttpClientInterface $http,
        private readonly Diagnostics $log,
    ) {}

    public function post(string $url, array $headers, string $body, int $connectTimeout, int $timeout): RawResponse
    {
        if (! $this->isResponseClosed) {
            $this->isResponseClosed = true;

            $this->attempt($this->closeSession(...));
            $this->attempt($this->closeResponse(...));
        }

        return $this->http->post($url, $headers, $body, $connectTimeout, $timeout);
    }

    /**
     * PHP holds the lock on an open session until the script has ended, so the
     * visitor's next request would wait for this send instead.
     */
    private function closeSession(): void
    {
        if (function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
    }

    /**
     * PHP ends a script that writes output nobody receives any more, unless it
     * ignores that. What the host still runs after this, such as a destructor,
     * has to run to its end.
     */
    private function closeResponse(): void
    {
        foreach (['fastcgi_finish_request', 'litespeed_finish_request'] as $close) {
            if (function_exists($close)) {
                ignore_user_abort(true);
                $close();

                return;
            }
        }
    }

    /**
     * Closing either runs code of the host: a session handler, or the
     * callbacks of its output buffers.
     */
    private function attempt(callable $step): void
    {
        try {
            $step();
        } catch (Throwable $failure) {
            $this->log->warning('Could not close the response before sending', ['exception' => $failure->getMessage()]);
        }
    }
}
