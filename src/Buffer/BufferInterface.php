<?php

declare(strict_types=1);

namespace Ranetrace\Php\Buffer;

/**
 * The per-type FIFO buffer capture writes into and the worker drains.
 *
 * Feature code (errors, logs, events, JavaScript relay) type-hints this
 * interface rather than the file implementation so it can be tested against an
 * in-memory double, and so a host with a better store can swap one in without
 * touching the capture path.
 */
interface BufferInterface
{
    /**
     * Append one payload. Returns false when the item could not be buffered
     * (lock contention, unwritable path); capture code treats that as a silent
     * drop after internal logging, never as an exception.
     *
     * @param  array<string, mixed>  $data
     */
    public function addItem(string $type, array $data): bool;

    /**
     * Append many payloads in arrival order under a single lock.
     *
     * @param  array<int, array<string, mixed>>  $items
     */
    public function addItems(string $type, array $items): bool;

    /**
     * Atomically remove and return up to $limit envelopes from the head.
     *
     * Envelope shape: ['id' => string, 'data' => array, 'timestamp' => int].
     * Items leave the buffer before any send is attempted; what was not
     * delivered goes back through returnItems(), which is what makes delivery
     * at-least-once.
     *
     * @return array<int, array{id: string, data: array<string, mixed>, timestamp: int}>
     */
    public function take(string $type, int $limit): array;

    /**
     * Put envelopes taken with take() back at the head of the buffer, in the
     * order given and unchanged (same id, data and timestamp), so a batch that
     * was not delivered keeps its ids and capture times and is sent before
     * anything captured since. A buffer over its maximum size keeps its newest
     * items, so the returned ones are dropped first.
     *
     * The caller has nowhere else to keep the items, so a failure to put them
     * back is logged here as their loss, which is why nothing is returned.
     *
     * @param  array<int, array{id: string, data: array<string, mixed>, timestamp: int}>  $envelopes
     */
    public function returnItems(string $type, array $envelopes): void;

    public function count(string $type): int;

    /**
     * Whether nothing waits for a type. The worker asks this on every run,
     * the shutdown flush of a request that captured nothing included, so it has
     * to answer without reading the items.
     */
    public function isEmpty(string $type): bool;

    /**
     * The buffer types this SDK captures.
     *
     * @return list<string>
     */
    public function types(): array;
}
