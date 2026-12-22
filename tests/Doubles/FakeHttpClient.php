<?php

declare(strict_types=1);

namespace Ranetrace\Php\Tests\Doubles;

use Ranetrace\Php\Http\HttpClientInterface;
use Ranetrace\Php\Http\RawResponse;
use RuntimeException;

/**
 * Records every request and replays queued responses. The transport seam is
 * where the wire contract is asserted, so tests hold this rather than a mock:
 * the recorded request is the exact URL, headers and body the API would see.
 */
class FakeHttpClient implements HttpClientInterface
{
    /** @var array<int, array{url: string, headers: array<string, string>, body: string, connect_timeout: int, timeout: int}> */
    public array $requests = [];

    /** @var array<int, RawResponse> */
    public array $responses = [];

    private ?string $throws = null;

    public function __construct(RawResponse ...$responses)
    {
        $this->responses = $responses;
    }

    /**
     * Without a $body, a 200 is the API's own: see {@see answerOfTheApi()}.
     *
     * @param  array<string, string>  $headers  Response headers, lowercased keys.
     */
    public static function respondingWith(int $status, mixed $body = null, array $headers = []): self
    {
        if ($status === 200 && $body === null) {
            return new self;
        }

        $body ??= ['success' => false];

        return new self(new RawResponse($status, is_string($body) ? $body : (string) json_encode($body), $headers));
    }

    /**
     * A transport whose every request throws a RuntimeException with $message,
     * before anything is recorded.
     */
    public static function throwing(string $message = 'transport exploded'): self
    {
        $client = new self;
        $client->throws = $message;

        return $client;
    }

    public function post(string $url, array $headers, string $body, int $connectTimeout, int $timeout): RawResponse
    {
        if ($this->throws !== null) {
            throw new RuntimeException($this->throws);
        }

        $this->requests[] = [
            'url' => $url,
            'headers' => $headers,
            'body' => $body,
            'connect_timeout' => $connectTimeout,
            'timeout' => $timeout,
        ];

        return array_shift($this->responses) ?? self::answerOfTheApi($body);
    }

    /**
     * The decoded body of a recorded request.
     *
     * @return array<string, mixed>
     */
    public function payload(int $index = 0): array
    {
        $decoded = json_decode($this->requests[$index]['body'] ?? '', true);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * What the API answers when all is well: the counters of a batch, every
     * item processed, or a bare success for a heartbeat.
     */
    private static function answerOfTheApi(string $body): RawResponse
    {
        $items = array_find((array) json_decode($body, true), static fn (mixed $value): bool => is_array($value));

        return new RawResponse(200, (string) json_encode([
            'success' => true,
            ...$items === null ? [] : ['items' => ['received' => count($items), 'processed' => count($items)]],
        ]));
    }
}
