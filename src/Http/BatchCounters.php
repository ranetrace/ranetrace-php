<?php

declare(strict_types=1);

namespace Ranetrace\Php\Http;

/**
 * The per-item tallies a 200 carries back.
 *
 * Absent counters are zero: the server omits `ignored`, `failed` and
 * `unprocessed` when they are zero, so every one of them is read with a zero
 * default rather than expected as a key. `processed + ignored + failed +
 * unprocessed` always equals `received`.
 */
final readonly class BatchCounters
{
    public function __construct(
        public int $received,
        public int $processed,
        public int $ignored,
        public int $failed,
        public int $unprocessed,
    ) {}

    /**
     * Whether the body of a 200 is the API's answer to a batch. That always
     * counts what was received and what was processed, so a page of a proxy, an
     * empty body and JSON of another kind are told apart from it here.
     *
     * @param  array<array-key, mixed>  $body  The decoded body, empty when it was not JSON.
     */
    public static function areIn(array $body): bool
    {
        $counters = $body['items'] ?? null;

        return is_array($counters) && is_int($counters['received'] ?? null) && is_int($counters['processed'] ?? null);
    }

    /**
     * @param  array<string, mixed>  $body  The decoded 200 body.
     */
    public static function fromResponseBody(array $body): self
    {
        $counters = is_array($body['items'] ?? null) ? $body['items'] : [];

        return new self(
            self::count($counters, 'received'),
            self::count($counters, 'processed'),
            self::count($counters, 'ignored'),
            self::count($counters, 'failed'),
            self::count($counters, 'unprocessed'),
        );
    }

    /**
     * Items the server refused or failed to store, each on its own. Terminal by
     * design: it would fail them again, so re-sending would loop forever.
     */
    public function hasFailures(): bool
    {
        return $this->failed > 0;
    }

    /**
     * Items the server accepted but ran out of time to process. These come back
     * to the spool, named by their index in the batch that was sent.
     */
    public function hasUnprocessed(): bool
    {
        return $this->unprocessed > 0;
    }

    /**
     * @param  array<array-key, mixed>  $counters
     */
    private static function count(array $counters, string $key): int
    {
        $value = $counters[$key] ?? 0;

        return is_numeric($value) ? (int) $value : 0;
    }
}
