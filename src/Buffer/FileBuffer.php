<?php

declare(strict_types=1);

namespace Ranetrace\Php\Buffer;

use FilesystemIterator;
use Generator;
use Ranetrace\Php\Config;
use Ranetrace\Php\Support\BufferDirectory;
use Ranetrace\Php\Support\FileLock;
use Ranetrace\Php\Support\InternalLogger;
use Ranetrace\Php\Support\JsonFile;
use Ranetrace\Php\Support\Quietly;
use Ranetrace\Php\Support\Uuid;

/**
 * The default spool: files in one directory that every PHP process of the
 * application on this machine shares, guarded by `flock`.
 *
 * Ported from `ranetrace/ranetrace-laravel` (`src/Services/RanetraceBatchBuffer.php`),
 * which spooled into the host application's cache store. That is exactly the
 * design this class exists to replace. A cache store is per-process for the
 * `array` driver and per-machine for the `file` driver, so on a multi-worker
 * PHP-FPM box the Laravel SDK could buffer an item in one process that no other
 * process could ever drain. A file on disk is the smallest thing every PHP
 * process on a machine can agree on.
 *
 * The files of a type, here for `errors`, in the order they are sent:
 *
 * - `errors.batch-{number}.jsonl`: a batch that was taken. While it is being
 *   sent, its sender holds a lock on the file itself. A batch nobody holds is
 *   one that was not delivered, or one whose sender died, and it goes out
 *   again before anything else. When several wait, the next run first brings
 *   them together in the oldest one.
 * - `errors.backlog`: what an older release left in `errors.json`, one JSON
 *   array that has to be decoded whole. It is moved here, from this directory
 *   or from the default one of those releases, and rewritten once.
 * - `errors.jsonl`: the queue. Captures are added at the end.
 * - `errors.lock`: the lock on all of this. `errors.overflow` marks an overflow
 *   that was already logged.
 *
 * All but the last two are a {@see SpoolFile}, which can add a line, count its
 * lines and remove lines from its start without reading the others. So a
 * capture costs the same however much waits, and a run holds one batch in
 * memory, of a size that fits, and never the backlog. The invariants that carry
 * the correctness:
 *
 * 1. Everything that adds, takes, drops or looks happens under an exclusive
 *    `flock` on the sidecar `.lock` file, taken through `Support\FileLock`. No
 *    HTTP ever happens under it, and neither does the rewrite of a backlog,
 *    which can take seconds: captures made in that time have to get in.
 * 2. `take()` moves items to a batch file, it does not remove them. The batch
 *    is deleted in `settle()`, when the API has answered. Whether a sender is
 *    slow or dead is read from its lock, which the system releases when the
 *    process ends for whatever reason, and never from the age of the file. So a
 *    slow send is not sent twice, and a killed one is sent by the next run. A
 *    batch file is only deleted or replaced by the process that holds its lock.
 * 3. An item is in one file at a time, wherever a process is killed. A queue
 *    that fits in one batch becomes the batch by a rename. Otherwise the items
 *    are copied to the batch, and the one write that moves the start of the
 *    queue is what takes them out of it. The batch says where in the queue it
 *    was cut from, so when the queue still starts there that write never
 *    came: the copy is thrown away and the queue has the items. Batches are
 *    brought together the same way, the other way around: the one write that
 *    adds the items also says which file they came from, so that file is thrown
 *    away when it is still there.
 * 4. A run takes from one file, and from a queue only when no batch waits. A
 *    batch that fails again is then the same batch again, so however long the
 *    API is away, there are no more files than processes that sent at the same
 *    time, and a capture, which has to count them, stays cheap.
 *
 * What is left is a process killed between the API's answer and `settle()`:
 * that batch is sent again. The worst case is a duplicate rather than a silent
 * loss.
 *
 * The buffer is not on a schedule of its own: nothing here expires. Each
 * envelope carries its own capture time, which the API stores and accepts
 * however old it is, so a backlog that waited for a stopped worker is still
 * worth delivering, and dropping it would also hide the stalled drain
 * `oldestTimestamp()` exists to reveal. `batch.max_buffer_size` is the only
 * bound, over everything that waits. A batch that is being sent does not count,
 * because it is about to be gone, and dropping others to make room for it would
 * lose them for nothing.
 *
 * @phpstan-import-type Envelope from SpoolFile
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

    /**
     * The JSON nesting an item may have. PHP decodes one level less than it
     * encodes, and an item that cannot be read back would be lost at the send.
     */
    private const int MAX_DEPTH = 511;

    /**
     * The batches this object took and has not settled, per type, with the ids
     * it handed out. Those are in the first `lines` of the file, up to `to`.
     *
     * @var array<string, list<array{file: SpoolFile, ids: array<string, true>, to: int, lines: int}>>
     */
    private array $taken = [];

    private bool $isListingFailureLogged = false;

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

        $this->log->warnAboutSettings();

        $lines = $this->encode($type, $items);

        if ($lines === null || ! $this->ensureDirectory()) {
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
            // A queue this process cannot open is left alone: another process
            // can still deliver what is in it.
            $queue = SpoolFile::openOrCreate($this->queueFile($type));

            if ($queue === null) {
                $this->log->warning('Could not read the buffer file, items not added', [
                    'type' => $type,
                    'count' => count($items),
                ]);

                return false;
            }

            if (! $queue->append($lines, count($items))) {
                $this->log->warning('Could not write to the buffer file, items not added', [
                    'type' => $type,
                    'count' => count($items),
                ]);

                return false;
            }

            $queue->close();

            $this->keepWithinMaxSize($type);
        } finally {
            $lock->release($handle);
        }

        return true;
    }

    public function take(string $type, int $limit, ?int $maxBytes = null): array
    {
        if (! $this->isKnownType($type) || $limit < 1) {
            return [];
        }

        $this->createDirectoryForOldFile($type);

        if (! $this->ensureDirectory()) {
            return [];
        }

        $this->takeOverOldFile($type);

        $lock = $this->lock($type);
        $handle = $lock->acquire();

        if ($handle === null) {
            // Harmless for a drain: the items stay spooled and the next run
            // picks them up.
            $this->log->warning('Could not acquire buffer lock to take items', ['type' => $type]);

            return [];
        }

        try {
            $files = $this->waitingFiles($type);

            // Without the batches, there is no telling what comes first, nor
            // which name is free for the next one.
            if ($files === null) {
                $this->logListingFailure($type);

                return [];
            }

            $waiting = self::countIn($files);
            $taken = [];

            // Only a file that turns out to hold nothing is passed over.
            foreach ($this->withBatchesTogether($type, $files) as $file) {
                $taken = $this->takeFrom($type, $file, $limit, $maxBytes);

                if ($taken !== []) {
                    break;
                }
            }

            if ($taken !== [] && $waiting - count($taken) < $this->maxBufferSize()) {
                // The drain ended the overflow cycle, so the next overflow is
                // worth logging again.
                $this->clearOverflowFlag($type);
            }

            return $taken;
        } finally {
            $lock->release($handle);
        }
    }

    /**
     * This needs no lock on the type, because it only touches files this
     * process holds. The lock is taken to keep to the maximum size, and when it
     * cannot be had, the next capture does that.
     */
    public function settle(string $type, array $undelivered = []): void
    {
        $batches = $this->taken[$type] ?? [];
        unset($this->taken[$type]);

        if ($batches === []) {
            return;
        }

        $back = array_fill_keys(array_column($undelivered, 'id'), true);

        foreach ($batches as ['file' => $file, 'ids' => $ids, 'to' => $to, 'lines' => $lines]) {
            $returned = count(array_intersect_key($ids, $back));

            if ($returned > 0 && ! $file->isInPlace()) {
                $this->log->error('A batch was removed by something else while it was being sent, its undelivered items are lost', ['type' => $type, 'count' => $returned]);
            } elseif ($returned === 0 && ! $file->discardUpTo($to, $lines)) {
                $this->log->error('Could not remove a delivered batch, it is sent again', ['type' => $type, 'count' => count($ids)]);
            } elseif ($returned > 0 && $returned < count($ids) && ! $file->rewriteKeeping(
                static fn (array $envelope): bool => isset($back[$envelope['id']]),
                $to,
                $lines,
            )) {
                $this->log->error('Could not take the delivered items out of a batch, all of it is sent again', ['type' => $type, 'count' => count($ids)]);
            }

            // From here on the next run may take what is left of it.
            $file->close();
        }

        if ($undelivered === []) {
            return;
        }

        $lock = $this->lock($type);
        $handle = $lock->acquire();

        if ($handle === null) {
            return;
        }

        try {
            $this->keepWithinMaxSize($type);
        } finally {
            $lock->release($handle);
        }
    }

    /**
     * When the directory cannot be listed, the batches in it are not known. That
     * counts as one more item, so that nobody takes the buffer for empty.
     */
    public function count(string $type): int
    {
        if (! $this->isKnownType($type)) {
            return 0;
        }

        return $this->look($type, function () use ($type): int {
            $files = $this->waitingFiles($type, onlyLook: true);
            $known = $files ?? $this->queues($type, onlyLook: true);

            return self::countIn($known) + iterator_count($this->oldItems($type)) + ($files === null ? 1 : 0);
        });
    }

    /**
     * Answered from the size of the files alone, unless a batch is all there
     * is: that one waits only when nobody is sending it. A directory that cannot
     * be listed is not empty, as far as anyone knows.
     */
    public function isEmpty(string $type): bool
    {
        if (! $this->isKnownType($type)) {
            return true;
        }

        if (SpoolFile::holdsLines($this->queueFile($type)) || self::hasContents($this->backlogFile($type)) || $this->oldFiles($type) !== []) {
            return false;
        }

        return $this->batchFiles($type) === [] || $this->look($type, function () use ($type): bool {
            $files = $this->waitingFiles($type, onlyLook: true);

            return $files !== null && self::countIn($files) === 0;
        });
    }

    public function types(): array
    {
        return self::TYPES;
    }

    /**
     * Unix timestamp of the oldest spooled item, or null when the buffer is
     * empty. Every file has its oldest item first, so only those are read. Lets
     * diagnostics tell a buffer that is simply waiting for its next drain apart
     * from one that is genuinely stalled. When the directory cannot be listed,
     * an item of now stands for the batches in it.
     */
    public function oldestTimestamp(string $type): ?int
    {
        if (! $this->isKnownType($type)) {
            return null;
        }

        return $this->look($type, function () use ($type): ?int {
            $files = $this->waitingFiles($type, onlyLook: true);
            $timestamps = array_map(
                static fn (SpoolFile $file): ?int => $file->read(1)['envelopes'][0]['timestamp'] ?? null,
                $files ?? $this->queues($type, onlyLook: true),
            );

            if ($files === null) {
                $timestamps[] = time();
            }

            foreach ($this->oldItems($type) as $item) {
                $timestamps[] = SpoolFile::decodeEnvelope($item)['timestamp'] ?? null;

                break;
            }

            $timestamps = array_filter($timestamps, is_int(...));

            return $timestamps === [] ? null : min($timestamps);
        });
    }

    /**
     * Discard everything that waits for a type, for operators who need to
     * abandon a poisoned backlog. A batch that is being sent is its sender's.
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
            $files = $this->waitingFiles($type);

            if ($files === null) {
                $this->logListingFailure($type);

                return;
            }

            foreach ($files as $file) {
                $file->delete();
            }

            JsonFile::delete($this->backlogFile($type));
            array_map(JsonFile::delete(...), $this->oldFiles($type));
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

        if ($this->batchFiles(self::TYPES[0]) === null) {
            return 'the files in the buffer directory cannot be listed';
        }

        foreach (self::TYPES as $type) {
            $lockFile = $this->lockFile($type);

            if (file_exists($lockFile) && ! is_writable($lockFile)) {
                return 'the lock file '.basename($lockFile).' is not writable';
            }

            foreach ([...$this->batchFiles($type) ?? [], $this->backlogFile($type), $this->oldFilePath($type), $this->queueFile($type)] as $file) {
                if (file_exists($file) && ! is_readable($file)) {
                    return 'the buffer file '.basename($file).' is not readable';
                }

                if (file_exists($file) && ! is_writable($file)) {
                    return 'the buffer file '.basename($file).' is not writable';
                }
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

    /**
     * Whether a file is there and is not empty.
     */
    private static function hasContents(string $path): bool
    {
        clearstatcache(true, $path);

        return is_file($path) && Quietly::call(static fn (): int|false => filesize($path)) > 0;
    }

    private static function belongsToThisUser(string $path): bool
    {
        return ! function_exists('posix_geteuid') || Quietly::call(static fn (): int|false => fileowner($path)) === posix_geteuid();
    }

    /**
     * @param  list<SpoolFile>  $files
     */
    private static function countIn(array $files): int
    {
        return array_sum(array_map(static fn (SpoolFile $file): int => $file->count(), $files));
    }

    /**
     * The payloads as the lines they are stored in, or null when one of them
     * cannot be: it carries something JSON cannot express, which no amount of
     * retrying fixes.
     *
     * @param  array<int, array<string, mixed>>  $items
     */
    private function encode(string $type, array $items): ?string
    {
        $lines = '';

        foreach ($items as $data) {
            $line = json_encode(['id' => Uuid::v4(), 'data' => $data, 'timestamp' => time()], depth: self::MAX_DEPTH);

            if (! is_string($line)) {
                $this->log->error('Could not encode buffer contents', ['type' => $type]);

                return null;
            }

            $lines .= $line."\n";
        }

        return $lines;
    }

    /**
     * Run $look under the type's lock, for an answer that no other process is
     * changing meanwhile. A lock file that is not there is not created, because
     * looking has to leave the directory as it is: the process that asks may
     * belong to another user than the buffer. A lock that cannot be had is no
     * reason to give no answer.
     *
     * @template TAnswer
     *
     * @param  callable(): TAnswer  $look
     * @return TAnswer
     */
    private function look(string $type, callable $look): mixed
    {
        $lock = $this->lock($type);
        $handle = is_file($this->lockFile($type)) ? $lock->acquire() : null;

        try {
            return $look();
        } finally {
            if ($handle !== null) {
                $lock->release($handle);
            }
        }
    }

    /**
     * The files that hold waiting items, oldest first. Must be called under the
     * type's lock. The batches in it are locked by this process until they are
     * closed or let go; the ones another process is sending are left out.
     *
     * A batch can be a copy that a killed process left: its items were not taken
     * out of the queue yet, or they are in an older batch already. It is deleted
     * here, before anything moves the start of a file, which is what tells.
     *
     * @param  bool  $onlyLook  Whether to leave every file as it is.
     * @return list<SpoolFile>|null Null when the directory cannot be listed, so nobody knows which batches there are.
     */
    private function waitingFiles(string $type, bool $onlyLook = false): ?array
    {
        $paths = $this->batchFiles($type);

        if ($paths === null) {
            return null;
        }

        $open = $onlyLook ? SpoolFile::inspect(...) : SpoolFile::open(...);
        $queues = $this->queues($type, $onlyLook);
        $own = array_map(static fn (array $batch): string => $batch['file']->path(), $this->taken[$type] ?? []);

        // Locked before anything of it is read or put right.
        $batches = array_values(array_filter(array_map(
            static fn (string $path): ?SpoolFile => $open($path, isBatch: true),
            array_diff($paths, $own),
        )));

        $positions = array_map(static fn (SpoolFile $file): string => $file->position(), [...$batches, ...$queues]);
        $joined = array_map(static fn (SpoolFile $batch): ?string => $batch->joined(), $batches);

        foreach ($batches as $index => $batch) {
            if (! in_array($batch->cutFrom(), $positions, true) && ! in_array($batch->position(), $joined, true)) {
                continue;
            }

            if (! $onlyLook) {
                $batch->delete();
            }

            unset($batches[$index]);
        }

        return [...$batches, ...$queues];
    }

    /**
     * The files items are taken from into a batch, oldest first. Must be called
     * under the type's lock.
     *
     * @param  bool  $onlyLook  Whether to leave every file as it is.
     * @return list<SpoolFile>
     */
    private function queues(string $type, bool $onlyLook = false): array
    {
        $open = $onlyLook ? SpoolFile::inspect(...) : SpoolFile::open(...);
        $files = [];

        if (is_file($this->backlogFile($type)) && SpoolFile::recognises($this->backlogFile($type))) {
            $files[] = $open($this->backlogFile($type));
        }

        if (is_file($this->queueFile($type))) {
            $files[] = $open($this->queueFile($type));
        }

        return array_values(array_filter($files));
    }

    /**
     * The same files with every batch that waits brought together in the oldest
     * one. Must be called under the type's lock.
     *
     * @param  list<SpoolFile>  $files  From {@see waitingFiles()}.
     * @return list<SpoolFile>
     */
    private function withBatchesTogether(string $type, array $files): array
    {
        $oldest = array_shift($files);

        if ($oldest === null) {
            return [];
        }

        while (isset($files[0]) && $this->isBatchFile($type, $files[0]->path())) {
            if (! $oldest->join($files[0])) {
                $this->log->error('Could not bring the waiting batches together, they are sent one by one', ['type' => $type]);

                break;
            }

            // One that stays is known as a copy by where the oldest one says
            // its last items came from, so nothing may be added after them.
            if (! array_shift($files)->delete()) {
                break;
            }
        }

        return [$oldest, ...$files];
    }

    /**
     * Take the first items of a waiting file, and leave them in a batch this
     * process holds. Must be called under the type's lock.
     *
     * @return list<Envelope> Empty when the file holds none, and when they are still where they were.
     */
    private function takeFrom(string $type, SpoolFile $file, int $limit, ?int $maxBytes): array
    {
        $read = $file->read($limit, $maxBytes);

        if ($read['failed']) {
            $this->log->error('Could not read the buffer file, items left in place', ['type' => $type]);
        }

        if ($read['unreadable'] > 0) {
            $this->log->error('Skipped buffered items that could not be read', ['type' => $type, 'count' => $read['unreadable']]);
        }

        if ($read['envelopes'] === []) {
            if ($read['complete']) {
                $file->delete();
            }

            return [];
        }

        $batch = $file;

        if (! $this->isBatchFile($type, $file->path())) {
            $path = $this->freeBatchFile($type);

            $batch = $read['complete'] ? null : $this->copyToBatch($file, $path, $read['to'], $read['lines']);

            // A full disk has no room for a copy. The whole queue is then the
            // batch, and what was not read of it waits until that is settled.
            $batch ??= $file->becomeBatch($path) ? $file : null;
        }

        if ($batch === null) {
            // The items could not be taken out of the queue. Handing the caller
            // items that are also still in it would send them twice; returning
            // nothing loses nothing.
            $this->log->error('Could not persist buffer after take, items left in place', ['type' => $type]);

            return [];
        }

        $this->taken[$type][] = [
            'file' => $batch,
            'ids' => array_fill_keys(array_column($read['envelopes'], 'id'), true),
            'to' => $batch === $file ? $read['to'] : $batch->end(),
            'lines' => $read['lines'],
        ];

        return $read['envelopes'];
    }

    private function copyToBatch(SpoolFile $queue, string $path, int $to, int $lines): ?SpoolFile
    {
        $batch = SpoolFile::create($path, cutFrom: $queue->position());

        if ($batch === null) {
            return null;
        }

        if (! $batch->lock() || ! $batch->appendFrom($queue, $to, $lines) || ! $queue->removeUpTo($to, $lines)) {
            $batch->delete();

            return null;
        }

        $queue->compact();

        return $batch;
    }

    /**
     * Drop the oldest of what waits beyond `batch.max_buffer_size`. Under
     * sustained overflow the recent past describes the incident better than the
     * start of the backlog. Must be called under the type's lock.
     *
     * When the batches are not known, the queues are held to it by themselves.
     * What that drops would have to go in any case.
     */
    private function keepWithinMaxSize(string $type): void
    {
        $files = $this->waitingFiles($type);

        if ($files === null) {
            $this->logListingFailure($type);

            $files = $this->queues($type);
        }

        $maxSize = $this->maxBufferSize();
        $excess = self::countIn($files) - $maxSize;

        if ($excess <= 0) {
            return;
        }

        $this->logOverflowOnce($type, $excess, $maxSize);

        foreach ($files as $file) {
            if ($excess >= $file->count()) {
                $excess -= $file->count();
                $file->delete();

                continue;
            }

            if ($excess > 0) {
                $file->dropOldest($excess);
                $file->compact();
            }

            return;
        }
    }

    /**
     * Create the directory in a process that otherwise leaves that to the first
     * capture (see {@see BufferDirectory}), when a file of an older release has
     * to be moved into it. That file belongs to the user that captured, so a
     * process of the same user creates the directory for the right one.
     */
    private function createDirectoryForOldFile(string $type): void
    {
        if (! BufferDirectory::isToStayMissing($this->config) || ! function_exists('posix_geteuid')) {
            return;
        }

        if (array_any($this->oldFiles($type), self::belongsToThisUser(...))) {
            JsonFile::ensureDirectory($this->directory());
        }
    }

    /**
     * Move a file an older release left, and rewrite it in the format of this
     * one. The move is under the lock that release took too, so one of its
     * processes that still runs is not halfway a change to the file. The
     * rewrite is not: whoever does it holds a lock on the file itself, and the
     * others pass it by until it is done. A rewrite that is cut short leaves
     * the moved file as it was, for the next flush.
     */
    private function takeOverOldFile(string $type): void
    {
        $backlog = $this->backlogFile($type);
        $old = $this->oldFiles($type)[0] ?? null;

        if ($old !== null && ! is_file($backlog)) {
            $lock = $this->lock($type);
            $handle = $lock->acquire();

            if ($handle === null) {
                return;
            }

            try {
                if (! is_file($backlog)) {
                    $this->moveToBacklog($old, $backlog);
                }
            } finally {
                $lock->release($handle);
            }
        }

        clearstatcache(true, $backlog);

        if (is_file($backlog) && ! SpoolFile::recognises($backlog)) {
            $this->rewriteBacklog($type, $backlog);
        }
    }

    /**
     * Must be called under the type's lock. A file in another directory has a
     * lock of its own there, which is held as well.
     */
    private function moveToBacklog(string $old, string $backlog): void
    {
        if (dirname($old) === $this->directory()) {
            Quietly::call(static fn (): bool => rename($old, $backlog));

            return;
        }

        $lock = new FileLock(dirname($old).'/'.basename($old, '.json').'.lock', $this->config->lockWait());
        $handle = $lock->acquire();

        if ($handle === null) {
            return;
        }

        Quietly::call(static fn (): bool => rename($old, $backlog));

        $lock->release($handle);
    }

    private function rewriteBacklog(string $type, string $path): void
    {
        $handle = Quietly::call(static fn (): mixed => fopen($path, 'rb'));

        if (! is_resource($handle)) {
            return;
        }

        try {
            if (! SpoolFile::lockOpened($handle, $path)) {
                return;
            }

            $free = Quietly::call(fn (): float|false => disk_free_space($this->directory()));
            $size = fstat($handle)['size'] ?? 0;

            if (is_float($free) && $free < $size) {
                $this->log->error('Not enough disk space to rewrite the buffer file of an older release, its items wait', ['type' => $type, 'bytes' => $size]);

                return;
            }

            $rewritten = SpoolFile::create($path.'.tmp');

            foreach ($rewritten === null ? [] : OldSpoolFile::items($handle) as $item) {
                if (! $rewritten->append($item."\n", 1)) {
                    $rewritten = null;

                    break;
                }
            }

            if ($rewritten !== null && $rewritten->count() === 0) {
                $this->log->error('Buffer file was unreadable and has been discarded', ['type' => $type]);

                $rewritten->delete();
                JsonFile::delete($path);

                return;
            }

            if ($rewritten === null || ! $rewritten->moveTo($path)) {
                $this->log->error('Could not rewrite the buffer file of an older release, its items wait', ['type' => $type]);

                JsonFile::delete($path.'.tmp');
            }
        } finally {
            Quietly::call(static fn (): bool => fclose($handle));
        }
    }

    /**
     * What waits in the format of an older release, as JSON.
     *
     * @return Generator<int, string>
     */
    private function oldItems(string $type): Generator
    {
        $backlog = $this->backlogFile($type);
        $paths = $this->oldFiles($type);

        if (is_file($backlog) && ! SpoolFile::recognises($backlog)) {
            array_unshift($paths, $backlog);
        }

        foreach ($paths as $path) {
            $handle = Quietly::call(static fn (): mixed => fopen($path, 'rb'));

            if (is_resource($handle)) {
                yield from OldSpoolFile::items($handle);

                fclose($handle);
            }
        }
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

    /**
     * Once per process, since every capture and every type meets the same
     * failure.
     */
    private function logListingFailure(string $type): void
    {
        if ($this->isListingFailureLogged) {
            return;
        }

        $this->isListingFailureLogged = true;

        $this->log->error('Could not list the buffer directory, what waits in it stays there', ['type' => $type, 'path' => $this->directory()]);
    }

    private function ensureDirectory(): bool
    {
        if (BufferDirectory::ensure($this->config)) {
            return true;
        }

        $this->log->error('Buffer directory is not writable', ['path' => $this->directory()]);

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

    private function queueFile(string $type): string
    {
        return $this->directory().'/'.$type.'.jsonl';
    }

    private function backlogFile(string $type): string
    {
        return $this->directory().'/'.$type.'.backlog';
    }

    /**
     * Where the releases before this format keep the buffer.
     */
    private function oldFilePath(string $type): string
    {
        return $this->directory().'/'.$type.'.json';
    }

    /**
     * The files older releases left that this process can read: in this
     * directory, and in the one they shared between all keys. Whichever process
     * comes first takes what is in that one, as it did when they shared it. A
     * directory of another user is left alone, since anyone can make one of
     * that name in the temp directory.
     *
     * One of their processes that still runs can leave another file.
     *
     * @return list<string>
     */
    private function oldFiles(string $type): array
    {
        $files = [$this->oldFilePath($type)];
        $former = $this->config->formerBufferPath();

        if ($former !== null && is_file($former.'/'.$type.'.json') && self::belongsToThisUser($former)) {
            $files[] = $former.'/'.$type.'.json';
        }

        return array_values(array_filter($files, static fn (string $file): bool => self::hasContents($file) && is_readable($file)));
    }

    /**
     * Every batch file of a type, oldest first, or null when the directory
     * cannot be listed. That is no reason to think there are none: a process
     * that has too many files open cannot list it either.
     *
     * An iterator, because a host can switch `scandir()` off, and because
     * `glob()` reads a bracket in the buffer path as a pattern.
     *
     * @return list<string>|null
     */
    private function batchFiles(string $type): ?array
    {
        $directory = $this->directory();

        if (! is_dir($directory)) {
            return [];
        }

        $paths = Quietly::call(static fn (): array => iterator_to_array(new FilesystemIterator($directory, FilesystemIterator::CURRENT_AS_PATHNAME), preserve_keys: false));

        if (! is_array($paths)) {
            return null;
        }

        $paths = array_filter($paths, fn (string $path): bool => $this->isBatchFile($type, $path));
        sort($paths);

        return $paths;
    }

    private function isBatchFile(string $type, string $path): bool
    {
        return preg_match('/\A'.$type.'\.batch-\d{10}\.jsonl\z/', basename($path)) === 1;
    }

    /**
     * The path of the next batch: a free one behind every batch there is. Must
     * be called under the type's lock, which is what keeps it free.
     */
    private function freeBatchFile(string $type): string
    {
        $batches = $this->batchFiles($type) ?? [];
        $number = $batches === [] ? 0 : (int) mb_substr($batches[count($batches) - 1], -16, 10, '8bit');

        do {
            $path = sprintf('%s/%s.batch-%010d.jsonl', $this->directory(), $type, ++$number);
        } while (file_exists($path));

        return $path;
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
