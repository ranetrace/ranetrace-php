<?php

declare(strict_types=1);

namespace Ranetrace\Php\Buffer;

use Ranetrace\Php\Config;
use Ranetrace\Php\Support\FileLock;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\JsonFile;
use Ranetrace\Php\Support\Quietly;
use Ranetrace\Php\Support\Uuid;

/**
 * The default spool: one JSON file per buffer type, guarded by `flock`.
 *
 * Ported from `ranetrace/ranetrace-laravel` (`src/Services/RanetraceBatchBuffer.php`),
 * which spooled into the host application's cache store. That is exactly the
 * design this class exists to replace. A cache store is per-process for the
 * `array` driver and per-machine for the `file` driver, so on a multi-worker
 * PHP-FPM box the Laravel SDK could buffer an item in one process that no other
 * process could ever drain. A file on disk is the smallest thing every PHP
 * process on a machine can agree on.
 *
 * Three invariants carry the correctness:
 *
 * 1. Every read-modify-write happens under an exclusive `flock` on a sidecar
 *    `.lock` file, taken through `Support\FileLock`, which records why the lock
 *    is on a sidecar rather than on the data file.
 * 2. Writes are temp-file-plus-rename through `Support\JsonFile`, so a
 *    concurrent reader sees either the whole old buffer or the whole new one,
 *    never a half-written file.
 * 3. `take()` removes items before anything is sent. Delivery is therefore
 *    at-least-once: a failed send puts its envelopes back through
 *    `returnItems()`, and the worst case is a duplicate rather than a silent
 *    loss.
 *
 * No HTTP ever happens inside the lock; critical sections are sub-millisecond.
 */
final class FileBuffer implements BufferInterface
{
    /**
     * Every type this SDK spools. `page_visits` is deliberately absent: website
     * analytics needs request middleware, which a framework-agnostic SDK cannot
     * install.
     *
     * @var list<string>
     */
    private const array TYPES = ['errors', 'events', 'logs', 'javascript_errors'];

    public function __construct(
        private readonly Config $config,
        private readonly InternalLogger $log,
    ) {}

    public function addItem(string $type, array $data): bool
    {
        return $this->addItems($type, [$data]);
    }

    public function addItems(string $type, array $items): bool
    {
        if (! $this->isKnownType($type)) {
            return false;
        }

        if ($items === []) {
            return true;
        }

        if (! $this->ensureDirectory()) {
            return false;
        }

        $lock = $this->lock($type);
        $handle = $lock->acquire();

        if ($handle === null) {
            // The item is not buffered. Callers treat a false return as a silent
            // drop after internal logging rather than raising: contention here is
            // rare, and the capture path must never break the host application.
            $this->log->warning('Could not acquire buffer lock to add items', [
                'type' => $type,
                'count' => count($items),
            ]);

            return false;
        }

        try {
            $buffer = $this->read($type);

            if ($buffer === null) {
                $this->log->warning('Could not read the buffer file, items not added', [
                    'type' => $type,
                    'count' => count($items),
                ]);

                return false;
            }

            foreach ($items as $data) {
                $buffer[] = [
                    'id' => Uuid::v4(),
                    'data' => $data,
                    'timestamp' => time(),
                ];
            }

            return $this->writeWithinMaxSize($type, $buffer);
        } finally {
            $lock->release($handle);
        }
    }

    /**
     * Takes the lock with the same `batch.lock_wait` as capture, where the
     * Laravel SDK waits longer: its cache lock can outlive a holder that died,
     * while `flock` is released by the OS when its holder dies. A miss here is
     * contention or an unwritable path, and waiting longer cures neither.
     */
    public function returnItems(string $type, array $envelopes): void
    {
        if (! $this->isKnownType($type) || $envelopes === []) {
            return;
        }

        if (! $this->ensureDirectory()) {
            $this->logReturnLost($type, $envelopes);

            return;
        }

        $lock = $this->lock($type);
        $handle = $lock->acquire();

        if ($handle === null) {
            $this->logReturnLost($type, $envelopes);

            return;
        }

        try {
            $buffer = $this->read($type);

            if ($buffer === null || ! $this->writeWithinMaxSize($type, [...array_values($envelopes), ...$buffer])) {
                $this->logReturnLost($type, $envelopes);
            }
        } finally {
            $lock->release($handle);
        }
    }

    public function take(string $type, int $limit): array
    {
        if (! $this->isKnownType($type) || $limit < 1) {
            return [];
        }

        if (! $this->ensureDirectory()) {
            return [];
        }

        $lock = $this->lock($type);
        $handle = $lock->acquire();

        if ($handle === null) {
            // Harmless for a drain: the items stay spooled and the next run
            // picks them up.
            $this->log->warning('Could not acquire buffer lock to take items', ['type' => $type]);

            return [];
        }

        try {
            $buffer = $this->read($type) ?? [];

            if ($buffer === []) {
                return [];
            }

            $taken = array_slice($buffer, 0, $limit);
            $remaining = array_slice($buffer, $limit);

            if (count($remaining) < $this->maxBufferSize()) {
                // The drain ended the overflow cycle, so the next overflow is
                // worth logging again.
                $this->clearOverflowFlag($type);
            }

            if (! $this->write($type, $remaining)) {
                // The remainder could not be persisted, so the file still holds
                // everything. Handing the caller items that are also still on
                // disk would duplicate them on the next run; returning nothing
                // loses nothing.
                $this->log->error('Could not persist buffer after take, items left in place', ['type' => $type]);

                return [];
            }

            return $taken;
        } finally {
            $lock->release($handle);
        }
    }

    public function count(string $type): int
    {
        if (! $this->isKnownType($type)) {
            return 0;
        }

        return count($this->read($type) ?? []);
    }

    /**
     * Answered from the file's size alone, because a full spool can take more
     * memory to decode than a request may use. A drained buffer has no file, so
     * a file with contents holds items, or something `take()` will discard.
     */
    public function isEmpty(string $type): bool
    {
        if (! $this->isKnownType($type)) {
            return true;
        }

        $file = $this->file($type);

        clearstatcache(true, $file);

        return ! is_file($file) || Quietly::call(static fn (): int|false => filesize($file)) === 0;
    }

    public function types(): array
    {
        return self::TYPES;
    }

    /**
     * Unix timestamp of the oldest spooled item, or null when the buffer is
     * empty. Captures append, drains take from the head and put-backs return
     * to the head, so the head is the oldest. Lets diagnostics tell a buffer
     * that is simply waiting for its next drain apart from one that is
     * genuinely stalled.
     *
     * The worker takes no run lock, so two overlapping runs (cron plus a
     * shutdown flush) can each take a slice. A slice returned by one of them is
     * then not always older than everything still buffered, and this reads the
     * head regardless.
     */
    public function oldestTimestamp(string $type): ?int
    {
        $buffer = $this->isKnownType($type) ? $this->read($type) : null;

        return $buffer[0]['timestamp'] ?? null;
    }

    /**
     * Discard everything spooled for a type, for operators who need to abandon
     * a poisoned backlog. It takes the lock, because a capture that read the
     * backlog before the delete would write it back after.
     */
    public function clear(string $type): void
    {
        if (! $this->isKnownType($type) || ! is_dir($this->directory())) {
            return;
        }

        $lock = $this->lock($type);
        $handle = $lock->acquire();

        if ($handle === null) {
            $this->log->warning('Could not acquire buffer lock to clear items', ['type' => $type]);

            return;
        }

        try {
            JsonFile::delete($this->file($type));
            $this->clearOverflowFlag($type);
        } finally {
            $lock->release($handle);
        }
    }

    /**
     * Why this process cannot use the spool, or null when nothing stands in its
     * way. The spool is for one user, so a process running as another user,
     * such as a cron flush set up for the wrong account, finds a directory or
     * files it may not touch, and every capture or drain then fails quietly.
     * This lets that process say so.
     *
     * It only inspects: nothing is created, and no lock is taken, so a lock
     * another process holds is not a problem. A buffer path that does not exist
     * is not one either, as long as this process could create it: as far as it
     * can see, nothing was captured.
     *
     * @return string|null A reason in lower case, without a closing full stop.
     */
    public function accessProblem(): ?string
    {
        $directory = $this->directory();

        clearstatcache();

        if (! file_exists($directory)) {
            return self::canCreate($directory) ? null : 'the buffer directory does not exist and this user cannot create it';
        }

        if (! is_dir($directory) || ! is_writable($directory) || ! is_executable($directory)) {
            return 'the buffer path is not a directory this user can write to';
        }

        foreach (self::TYPES as $type) {
            $lockFile = $this->lockFile($type);

            if (file_exists($lockFile) && ! is_writable($lockFile)) {
                return 'the lock file '.basename($lockFile).' is not writable';
            }

            $file = $this->file($type);

            if (file_exists($file) && ! is_readable($file)) {
                return 'the buffer file '.basename($file).' is not readable';
            }
        }

        return null;
    }

    /**
     * Whether this process could create a directory that does not exist, along
     * with any missing parent: the nearest parent that does exist decides. A
     * symlink to nowhere on the way is in the way of `mkdir()`.
     */
    private static function canCreate(string $directory): bool
    {
        while (! file_exists($directory)) {
            $parent = dirname($directory);

            if (is_link($directory) || $parent === $directory) {
                return false;
            }

            $directory = $parent;
        }

        return is_dir($directory) && is_writable($directory) && is_executable($directory);
    }

    private static function isEnvelope(mixed $candidate): bool
    {
        return is_array($candidate)
            && is_string($candidate['id'] ?? null)
            && is_array($candidate['data'] ?? null)
            && is_int($candidate['timestamp'] ?? null);
    }

    /**
     * Read the spool for a type, however long it has sat untouched.
     *
     * Nothing here expires. Each envelope carries its own capture time, which
     * the API stores and accepts however old it is, so a backlog that waited
     * for a stopped worker is still worth delivering, and dropping it would
     * also hide the stalled drain `oldestTimestamp()` exists to reveal.
     * `batch.max_buffer_size` is the only bound.
     *
     * Null means that the file is there and this process cannot read it. That
     * is not an empty buffer: a write would replace items another process can
     * still deliver, because the rename needs no access to the file itself.
     *
     * @return array<int, array{id: string, data: array<string, mixed>, timestamp: int}>|null
     */
    private function read(string $type): ?array
    {
        $file = $this->file($type);

        clearstatcache(true, $file);

        if (! is_file($file)) {
            return [];
        }

        $contents = Quietly::call(static fn (): mixed => file_get_contents($file));

        if (! is_string($contents)) {
            return null;
        }

        if ($contents === '') {
            return [];
        }

        $decoded = json_decode($contents, true);

        if (! is_array($decoded)) {
            $this->log->error('Buffer file was unreadable and has been discarded', ['type' => $type]);

            JsonFile::delete($file);

            return [];
        }

        /** @var array<int, array{id: string, data: array<string, mixed>, timestamp: int}> $envelopes */
        $envelopes = array_values(array_filter($decoded, self::isEnvelope(...)));

        return $envelopes;
    }

    /**
     * Persist a buffer atomically through `JsonFile`. An empty buffer is spelled
     * as no file at all rather than as `[]`.
     *
     * The encode happens here rather than inside `JsonFile::write()` because an
     * unencodable buffer is the one failure worth naming in the diagnostics log:
     * it means a captured payload carries something JSON cannot express, which
     * no amount of retrying fixes.
     *
     * @param  array<int, array{id: string, data: array<string, mixed>, timestamp: int}>  $envelopes
     */
    private function write(string $type, array $envelopes): bool
    {
        $file = $this->file($type);

        if ($envelopes === []) {
            return JsonFile::delete($file);
        }

        $encoded = json_encode($envelopes);

        if (! is_string($encoded)) {
            $this->log->error('Could not encode buffer contents', ['type' => $type]);

            return false;
        }

        return JsonFile::writeEncoded($file, $encoded);
    }

    /**
     * Persist a buffer, keeping only its newest `batch.max_buffer_size` items.
     * Under sustained overflow the recent past describes the incident better
     * than the start of the backlog. Must be called under the type's lock.
     *
     * @param  array<int, array{id: string, data: array<string, mixed>, timestamp: int}>  $buffer
     */
    private function writeWithinMaxSize(string $type, array $buffer): bool
    {
        $maxSize = $this->maxBufferSize();

        if (count($buffer) > $maxSize) {
            $dropped = count($buffer) - $maxSize;
            $buffer = array_slice($buffer, -$maxSize);

            $this->logOverflowOnce($type, $dropped, $maxSize);
        }

        return $this->write($type, $buffer);
    }

    /**
     * @param  array<int, array{id: string, data: array<string, mixed>, timestamp: int}>  $envelopes
     */
    private function logReturnLost(string $type, array $envelopes): void
    {
        $this->log->error('Could not return items to the buffer, items lost', [
            'type' => $type,
            'count' => count($envelopes),
        ]);
    }

    /**
     * Log an overflow drop at most once per overflow cycle. A flag file next to
     * the buffer records that the cycle is open; `take()` clears it once a drain
     * brings the buffer back under capacity. Without this, a host that is
     * overflowing is also the host whose disk fills with identical log lines.
     */
    private function logOverflowOnce(string $type, int $dropped, int $maxSize): void
    {
        $flag = $this->overflowFlagFile($type);

        if (is_file($flag)) {
            return;
        }

        Quietly::call(static fn (): mixed => file_put_contents($flag, (string) time()));

        $this->log->warning('Ranetrace buffer overflow: oldest items dropped', [
            'type' => $type,
            'dropped' => $dropped,
            'max' => $maxSize,
        ]);
    }

    private function clearOverflowFlag(string $type): void
    {
        $flag = $this->overflowFlagFile($type);

        if (is_file($flag)) {
            JsonFile::delete($flag);
        }
    }

    /**
     * The exclusive lock guarding one type's spool file, waiting up to
     * `batch.lock_wait` seconds for it.
     */
    private function lock(string $type): FileLock
    {
        return new FileLock($this->lockFile($type), $this->config->lockWait());
    }

    private function ensureDirectory(): bool
    {
        $directory = $this->directory();

        if (JsonFile::ensureDirectory($directory)) {
            return true;
        }

        $this->log->error('Buffer directory is not writable', ['path' => $directory]);

        return false;
    }

    private function isKnownType(string $type): bool
    {
        if (in_array($type, self::TYPES, true)) {
            return true;
        }

        // Default reject: an unknown type would also be an unvalidated path
        // segment in the buffer directory.
        $this->log->warning('Ignored an unknown buffer type', ['type' => $type]);

        return false;
    }

    private function file(string $type): string
    {
        return $this->directory().'/'.$type.'.json';
    }

    private function lockFile(string $type): string
    {
        return $this->directory().'/'.$type.'.lock';
    }

    private function overflowFlagFile(string $type): string
    {
        return $this->directory().'/'.$type.'.overflow';
    }

    private function directory(): string
    {
        return $this->config->bufferPath();
    }

    private function maxBufferSize(): int
    {
        $max = $this->config->get('batch.max_buffer_size', 5000);

        return is_numeric($max) && (int) $max > 0 ? (int) $max : 5000;
    }
}
