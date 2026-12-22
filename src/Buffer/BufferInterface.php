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
     * Take up to $limit envelopes from the head, and no more than $maxBytes of
     * JSON, but always one when there is one. A buffer may hand out fewer, for
     * instance when they would take too much memory: only an empty answer means
     * that there is nothing to take.
     *
     * Envelope shape: ['id' => string, 'data' => array, 'timestamp' => int].
     * Nobody else is given what was taken, and it is not counted as waiting.
     * It stays the buffer's all the same until settle() says what became of
     * it: a buffer that outlives the process puts it back at the head when the
     * process ends without saying so, which is what makes delivery
     * at-least-once.
     *
     * @return list<array{id: string, data: array<string, mixed>, timestamp: int}>
     */
    public function take(string $type, int $limit, ?int $maxBytes = null): array;

    /**
     * Say what became of everything this object took of a type since the last
     * call. The envelopes in $undelivered go back to the head, unchanged (same
     * id, data and timestamp) and in the order they were taken, so they are
     * sent before anything captured since. The others are done with: delivered,
     * or not worth sending again.
     *
     * A buffer over its maximum size keeps its newest items, so the ones that
     * come back are dropped first.
     *
     * @param  array<int, array{id: string, data: array<string, mixed>, timestamp: int}>  $undelivered
     */
    public function settle(string $type, array $undelivered = []): void;

    /**
     * How many items wait. What a live process has taken does not.
     */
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
