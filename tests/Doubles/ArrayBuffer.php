<?php

declare(strict_types=1);

namespace Ranetrace\Php\Tests\Doubles;

use Ranetrace\Php\Buffer\BufferInterface;
use RuntimeException;

/**
 * In-memory buffer for feature tests: same contract as the file buffer, none
 * of the filesystem. Tests assert on $items directly.
 */
class ArrayBuffer implements BufferInterface
{
    /** @var array<string, array<int, array{id: string, data: array<string, mixed>, timestamp: int}>> */
    public array $items = [];

    public bool $rejectWrites = false;

    /** Makes every write throw a RuntimeException, as a buffer failing in a way it does not report would. */
    public bool $throwOnWrite = false;

    public function addItem(string $type, array $data): bool
    {
        return $this->addItems($type, [$data]);
    }

    public function addItems(string $type, array $items): bool
    {
        if ($this->throwOnWrite) {
            throw new RuntimeException('buffer exploded');
        }

        if ($this->rejectWrites) {
            return false;
        }

        foreach ($items as $data) {
            $this->items[$type][] = [
                'id' => bin2hex(random_bytes(8)),
                'data' => $data,
                'timestamp' => time(),
            ];
        }

        return true;
    }

    public function take(string $type, int $limit, ?int $maxBytes = null): array
    {
        $taken = [];
        $bytes = 0;

        foreach (array_slice($this->items[$type] ?? [], 0, $limit) as $envelope) {
            $size = mb_strlen((string) json_encode($envelope), '8bit');

            if ($bytes > 0 && $maxBytes !== null && $bytes + $size > $maxBytes) {
                break;
            }

            $taken[] = $envelope;
            $bytes += $size;
        }

        $this->items[$type] = array_slice($this->items[$type] ?? [], count($taken));

        return $taken;
    }

    public function settle(string $type, array $undelivered = []): void
    {
        if ($this->rejectWrites) {
            return;
        }

        $this->items[$type] = [...array_values($undelivered), ...$this->items[$type] ?? []];
    }

    public function count(string $type): int
    {
        return count($this->items[$type] ?? []);
    }

    public function isEmpty(string $type): bool
    {
        return ($this->items[$type] ?? []) === [];
    }

    public function types(): array
    {
        return ['errors', 'events', 'logs', 'javascript_errors'];
    }

    /**
     * The raw payloads buffered for a type, unwrapped from their envelopes.
     *
     * @return array<int, array<string, mixed>>
     */
    public function payloads(string $type): array
    {
        return array_column($this->items[$type] ?? [], 'data');
    }
}
