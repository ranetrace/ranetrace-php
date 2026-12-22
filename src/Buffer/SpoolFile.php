<?php

declare(strict_types=1);

namespace Ranetrace\Php\Buffer;

use Ranetrace\Php\Support\JsonFile;
use Ranetrace\Php\Support\Quietly;

/**
 * One file of envelopes: a header line of fixed width, then one line of JSON
 * per envelope, oldest first. {@see FileBuffer} says which files there are and
 * who may touch them when; this class only knows how one is read and written.
 *
 * The header says where the first waiting line starts (`head`), where the last
 * one ends (`end`) and how many there are (`count`). Items leave by moving
 * `head`, so neither an append nor a removal touches the other lines, and a
 * count never reads them.
 *
 * An append writes its lines first and the header after. What lies past `end`
 * is therefore an append that was cut short. In a queue those are captures that
 * are nowhere else, so its complete lines are counted in when the file is next
 * opened, and the line that was cut is dropped. A batch is only ever added to
 * from another file, which still has the lines, so there all of them are
 * dropped. A header that cannot be read is rebuilt by counting every line, which
 * at worst sends an item again. JSON escapes a newline, so a newline always ends
 * an item.
 *
 * @internal
 *
 * @phpstan-type Envelope array{id: string, data: array<string, mixed>, timestamp: int}
 */
final class SpoolFile
{
    /**
     * A longer line is not an item: the API takes no request over 5 MB. It is
     * what a disk that lost power, or a file that lost a newline, leaves.
     */
    public const int MAX_LINE_BYTES = 8_388_608;

    /**
     * Within the first page of the file, so that a killed process leaves the
     * old header or the new one, never half of each.
     */
    private const int HEADER_BYTES = 256;

    private const int VERSION = 1;

    /**
     * The least number of bytes of removed items worth copying a file for.
     */
    private const int COMPACT_FROM_BYTES = 1_048_576;

    private const int CHUNK_BYTES = 65_536;

    /**
     * The memory the items of one read may take once they are decoded, in a
     * process that has plenty left, see {@see memoryForItems()}.
     */
    private const int MAX_READ_MEMORY = 25_165_824;

    /**
     * What a single item may take, which is read even when it is over the
     * former. One over this could not be sent and would end every flush.
     */
    private const int MAX_ITEM_MEMORY = 50_331_648;

    /**
     * Unlike any other file's, so that a position names one file only.
     */
    private string $generation = '';

    private int $head = self::HEADER_BYTES;

    private int $end = self::HEADER_BYTES;

    private int $count = 0;

    private ?string $cutFrom = null;

    private ?string $joined = null;

    /**
     * @param  resource  $handle
     */
    private function __construct(
        private string $path,
        private readonly mixed $handle,
        private readonly bool $writable = true,
    ) {}

    /**
     * An existing file, to change. Null when it is not there or this process
     * may not read and write it.
     *
     * @param  bool  $isBatch  A batch is locked first, see {@see lock()}. Null then as well when that fails.
     */
    public static function open(string $path, bool $isBatch = false): ?self
    {
        return self::load($path, 'r+b', isBatch: $isBatch);
    }

    public static function openOrCreate(string $path): ?self
    {
        return self::load($path, 'c+b');
    }

    /**
     * An existing file, to look at. Nothing is repaired on disk.
     */
    public static function inspect(string $path, bool $isBatch = false): ?self
    {
        return self::load($path, 'rb', writable: false, isBatch: $isBatch);
    }

    /**
     * A new, empty file. One that is there already is replaced.
     *
     * @param  ?string  $cutFrom  The {@see position()} its items are about to be removed from.
     */
    public static function create(string $path, ?string $cutFrom = null): ?self
    {
        $handle = Quietly::call(static fn (): mixed => fopen($path, 'w+b'));

        if (! is_resource($handle)) {
            return null;
        }

        $file = new self($path, $handle);
        $file->generation = bin2hex(random_bytes(8));
        $file->cutFrom = $cutFrom;

        return $file->writeHeader() ? $file : null;
    }

    /**
     * Whether a file that is there holds more than a header, by its size alone.
     */
    public static function holdsLines(string $path): bool
    {
        clearstatcache(true, $path);

        return is_file($path) && Quietly::call(static fn (): int|false => filesize($path)) > self::HEADER_BYTES;
    }

    /**
     * Whether the file is one of these, and not in the format before it.
     */
    public static function recognises(string $path): bool
    {
        $start = Quietly::call(static fn (): string|false => file_get_contents($path, length: self::HEADER_BYTES));

        return is_string($start) && self::decodeHeader($start) !== null;
    }

    /**
     * Lock an open file of any format, without waiting. The lock lasts until the
     * file is closed or the process ends, however it ends. False when another
     * process holds it, or when the path no longer leads to this file: its
     * holder may have deleted or replaced it after it was opened here.
     *
     * @param  resource  $handle
     */
    public static function lockOpened(mixed $handle, string $path): bool
    {
        return Quietly::call(static fn (): bool => flock($handle, LOCK_EX | LOCK_NB)) === true
            && self::leadsTo($path, $handle);
    }

    /**
     * An item as it was captured, or null when the line holds none, or one that
     * is too large to send.
     *
     * @param  ?int  $memory  What decoding it takes, when that is known already.
     * @return Envelope|null
     */
    public static function decodeEnvelope(string $line, ?int $memory = null): ?array
    {
        if (($memory ?? self::memoryToDecode($line)) > self::MAX_ITEM_MEMORY) {
            return null;
        }

        $envelope = json_decode($line, true);

        if (! is_array($envelope)
            || ! is_string($envelope['id'] ?? null)
            || ! is_array($envelope['data'] ?? null)
            || ! is_int($envelope['timestamp'] ?? null)) {
            return null;
        }

        /** @var Envelope $envelope */
        return $envelope;
    }

    public function count(): int
    {
        return $this->count;
    }

    /**
     * Where the first waiting item is, as a name no other place in any file has.
     */
    public function position(): string
    {
        return $this->generation.':'.$this->head;
    }

    /**
     * The position its items were copied from. A file that still starts there
     * was not told that they left, so this one is a copy.
     */
    public function cutFrom(): ?string
    {
        return $this->cutFrom;
    }

    /**
     * The position of the file whose items were last added to this one, all of
     * them. A file that is still there with that position is a copy.
     */
    public function joined(): ?string
    {
        return $this->joined;
    }

    public function end(): int
    {
        return $this->end;
    }

    /**
     * Whether the path still leads to this file, and not to nothing or to
     * another one.
     */
    public function isInPlace(): bool
    {
        return self::leadsTo($this->path, $this->handle);
    }

    /**
     * Lock the file itself, see {@see lockOpened()}.
     */
    public function lock(): bool
    {
        return self::lockOpened($this->handle, $this->path);
    }

    public function close(): void
    {
        Quietly::call(fn (): bool => fclose($this->handle));
    }

    /**
     * Add complete lines. False when they or the header did not all reach the
     * disk, and then none of them is kept.
     */
    public function append(string $lines, int $count): bool
    {
        fseek($this->handle, $this->end);

        $length = mb_strlen($lines, '8bit');

        return $this->accept(Quietly::call(fn (): int|false => fwrite($this->handle, $lines)), $length, $count);
    }

    /**
     * Add $count items of another file, from $from or else the first that waits
     * up to $to, without loading them. The same answer as `append()`.
     */
    public function appendFrom(self $source, int $to, int $count, ?int $from = null): bool
    {
        $from ??= $source->head;
        $length = $to - $from;

        fseek($this->handle, $this->end);

        return $this->accept(Quietly::call(fn (): int|false => stream_copy_to_stream($source->handle, $this->handle, $length, $from)), $length, $count);
    }

    /**
     * Add every waiting item of another file, which is to be deleted next. The
     * same answer as `append()`. The write that takes them in also says which
     * file they came from, so when the process is killed before that file is
     * gone, its items are known to be here.
     */
    public function join(self $other): bool
    {
        $joined = $this->joined;
        $this->joined = $other->position();

        if ($this->appendFrom($other, $other->end, $other->count)) {
            return true;
        }

        $this->joined = $joined;

        return false;
    }

    /**
     * The first waiting items: at most $limit of them, no more than $maxBytes of
     * JSON and no more than a process has the memory for, but always one.
     * Nothing is removed.
     *
     * A line that holds no envelope is passed over and only counted. `to` is
     * where reading stopped and `lines` how many lines that was; `complete`
     * says whether it was the last of the file, and `failed` whether the file
     * gave up before that.
     *
     * @return array{envelopes: list<Envelope>, to: int, lines: int, unreadable: int, complete: bool, failed: bool}
     */
    public function read(int $limit, ?int $maxBytes = null): array
    {
        $envelopes = [];
        $to = $this->head;
        $bytes = 0;
        $memory = 0;
        $lines = 0;
        $unreadable = 0;
        $failed = false;
        $maxMemory = self::memoryForItems();

        fseek($this->handle, $this->head);

        while (count($envelopes) < $limit && $to < $this->end) {
            [$line, $length] = $this->nextLine();

            if ($length === 0) {
                $failed = true;

                break;
            }

            $needed = self::memoryToDecode($line);

            if ($envelopes !== [] && ($bytes + $length > ($maxBytes ?? PHP_INT_MAX) || $memory + $needed > $maxMemory)) {
                break;
            }

            $to += $length;
            $lines++;

            $envelope = self::decodeEnvelope($line, $needed);

            if ($envelope === null) {
                $unreadable++;

                continue;
            }

            $bytes += $length;
            $memory += $needed;
            $envelopes[] = $envelope;
        }

        return [
            'envelopes' => $envelopes,
            'to' => $to,
            'lines' => $lines,
            'unreadable' => $unreadable,
            'complete' => $to >= $this->end,
            'failed' => $failed,
        ];
    }

    /**
     * Remove the first $lines waiting items, which end at $to, and the file with
     * them when they are all there is. False when that could not be written, and
     * then they still wait.
     */
    public function discardUpTo(int $to, int $lines): bool
    {
        if ($to >= $this->end) {
            return $this->delete();
        }

        if (! $this->removeUpTo($to, $lines)) {
            return false;
        }

        $this->compact();

        return true;
    }

    /**
     * Remove the first $lines waiting items, which end at $to. False when that
     * could not be written, and then they still wait.
     */
    public function removeUpTo(int $to, int $lines): bool
    {
        [$head, $count] = [$this->head, $this->count];

        $this->head = $to;
        $this->count = max(0, $count - $lines);

        if ($this->writeHeader()) {
            return true;
        }

        [$this->head, $this->count] = [$head, $count];

        return false;
    }

    /**
     * Remove up to $number of the oldest items.
     */
    public function dropOldest(int $number): void
    {
        $to = $this->head;
        $dropped = 0;

        fseek($this->handle, $this->head);

        while ($dropped < $number && $to < $this->end) {
            $piece = fgets($this->handle, self::CHUNK_BYTES);

            if (! is_string($piece)) {
                break;
            }

            $to += mb_strlen($piece, '8bit');
            $dropped += str_ends_with($piece, "\n") ? 1 : 0;
        }

        $this->removeUpTo($to, $dropped);
    }

    /**
     * Replace the file by one without the items $keep answers false for, of the
     * first $lines waiting ones, which end at $to. The new file is not locked,
     * so it waits for the next run from the moment it is there. False when it
     * could not be written: this file is then as it was.
     *
     * @param  callable(Envelope): bool  $keep
     */
    public function rewriteKeeping(callable $keep, int $to, int $lines): bool
    {
        $kept = '';
        $count = 0;

        fseek($this->handle, $this->head);

        for ($at = $this->head; $at < $to; $at += $length) {
            [$line, $length] = $this->nextLine();

            if ($length === 0) {
                return false;
            }

            $envelope = self::decodeEnvelope($line);

            if ($envelope !== null && $keep($envelope)) {
                $kept .= $line;
                $count++;
            }
        }

        return $this->replaceWith(fn (self $copy): bool => $copy->append($kept, $count)
            && ($to >= $this->end || $copy->appendFrom($this, $this->end, $this->count - $lines, from: $to)));
    }

    /**
     * Give the disk back the room of removed items, once that is at least as
     * much as what still waits: every byte is then copied once at most for each
     * byte that was removed. This object describes the old file afterwards.
     */
    public function compact(): void
    {
        $removed = $this->head - self::HEADER_BYTES;

        if ($removed < self::COMPACT_FROM_BYTES || $removed < $this->end - $this->head) {
            return;
        }

        $this->replaceWith(fn (self $copy): bool => $copy->appendFrom($this, $this->end, $this->count));
    }

    /**
     * Make a queue a batch: the header has to be on disk first, because a batch
     * is read by it alone. False when the file is as it was.
     */
    public function becomeBatch(string $path): bool
    {
        return $this->lock() && $this->writeHeader() && $this->moveTo($path);
    }

    /**
     * Give the file another path, over whatever is there. A lock on it stays.
     */
    public function moveTo(string $path): bool
    {
        if (Quietly::call(fn (): bool => rename($this->path, $path)) !== true) {
            return false;
        }

        $this->path = $path;

        return true;
    }

    public function path(): string
    {
        return $this->path;
    }

    /**
     * Delete the file, or empty it when it cannot be deleted. When something
     * else on the host removed it, its path can belong to another file by now.
     */
    public function delete(): bool
    {
        if (! $this->isInPlace()) {
            return true;
        }

        JsonFile::delete($this->path.'.tmp');

        return JsonFile::delete($this->path)
            || Quietly::call(fn (): bool => ftruncate($this->handle, 0)) === true;
    }

    /**
     * @param  resource  $handle
     */
    private static function leadsTo(string $path, mixed $handle): bool
    {
        clearstatcache(true, $path);

        $there = Quietly::call(static fn (): array|false => stat($path));
        $here = fstat($handle);

        // Without inode numbers, a path that is still there has to do.
        return is_array($there) && is_array($here) && ($here['ino'] === 0 || $here['ino'] === $there['ino']);
    }

    private static function load(string $path, string $mode, bool $writable = true, bool $isBatch = false): ?self
    {
        $handle = Quietly::call(static fn (): mixed => fopen($path, $mode));

        if (! is_resource($handle)) {
            return null;
        }

        $file = new self($path, $handle, $writable);

        if ($isBatch && ! $file->lock()) {
            $file->close();

            return null;
        }

        $file->readHeader($isBatch);

        return $file;
    }

    /**
     * @return array{generation: string, head: int, end: int, count: int, cut_from: ?string, joined: ?string}|null
     */
    private static function decodeHeader(string $start): ?array
    {
        $header = mb_strlen($start, '8bit') === self::HEADER_BYTES ? json_decode($start, true) : null;

        if (! is_array($header)
            || ($header['ranetrace_buffer'] ?? null) !== self::VERSION
            || ! is_string($header['generation'] ?? null)
            || ! is_int($header['head'] ?? null)
            || ! is_int($header['end'] ?? null)
            || ! is_int($header['count'] ?? null)
            || $header['head'] < self::HEADER_BYTES
            || $header['end'] < $header['head']) {
            return null;
        }

        return [
            'generation' => $header['generation'],
            'head' => $header['head'],
            'end' => $header['end'],
            'count' => $header['count'],
            'cut_from' => is_string($header['cut_from'] ?? null) ? $header['cut_from'] : null,
            'joined' => is_string($header['joined'] ?? null) ? $header['joined'] : null,
        ];
    }

    /**
     * The memory the items of one read may take. A flush at the end of a web
     * request gets what the application left of `memory_limit`, and needs up to
     * twice as much again to encode the items and send them.
     */
    private static function memoryForItems(): int
    {
        $limit = ini_parse_quantity((string) ini_get('memory_limit'));

        if ($limit <= 0) {
            return self::MAX_READ_MEMORY;
        }

        return min(self::MAX_READ_MEMORY, intdiv(max(0, $limit - memory_get_usage()), 3));
    }

    /**
     * The memory PHP takes for a line of JSON once it is decoded, from the line
     * alone. An array takes 216 bytes with one item in it, and one with string
     * keys 376. After that every item takes its place in the array, which is
     * doubled whenever it is full. On what a browser or an application sends
     * this comes to between the real number and twice that.
     */
    private static function memoryToDecode(string $line): int
    {
        // Without what is escaped, a string is all there is between two quotes.
        $bare = preg_replace('/"[^"]*+"/', '"', str_replace(['\\\\', '\\"'], '', $line)) ?? $line;

        return mb_strlen($line, '8bit')
            + 216 * mb_substr_count($bare, '[', '8bit')
            + 376 * mb_substr_count($bare, '{', '8bit')
            + 80 * mb_substr_count($bare, ':', '8bit')
            + 32 * (mb_substr_count($bare, ',', '8bit') + mb_substr_count($bare, '"', '8bit'));
    }

    /**
     * The line at the place the file was left at, and its length: 0 when there
     * is none. One that is too long to be an item is read past, not returned.
     *
     * @return array{string, int}
     */
    private function nextLine(): array
    {
        $line = '';
        $length = 0;

        while (is_string($piece = fgets($this->handle, self::CHUNK_BYTES))) {
            $length += mb_strlen($piece, '8bit');
            $line = $length > self::MAX_LINE_BYTES ? '' : $line.$piece;

            if (str_ends_with($piece, "\n")) {
                break;
            }
        }

        return [$line, $length];
    }

    /**
     * Put a new file in the place of this one, once $fill has written its
     * lines. False when that failed: this file is then as it was.
     *
     * @param  callable(self): bool  $fill
     */
    private function replaceWith(callable $fill): bool
    {
        if (! $this->isInPlace()) {
            return false;
        }

        $copy = self::create($this->path.'.tmp');

        if ($copy !== null && $fill($copy) && $copy->moveTo($this->path)) {
            return true;
        }

        JsonFile::delete($this->path.'.tmp');

        return false;
    }

    /**
     * Read the header, and bring it in line with a file it does not match.
     */
    private function readHeader(bool $isBatch): void
    {
        $size = fstat($this->handle)['size'] ?? 0;
        $header = self::decodeHeader((string) Quietly::call(fn (): string|false => stream_get_contents($this->handle, self::HEADER_BYTES, 0)));

        $this->generation = $header['generation'] ?? bin2hex(random_bytes(8));
        $this->head = $header['head'] ?? self::HEADER_BYTES;
        $this->end = $header['end'] ?? self::HEADER_BYTES;
        $this->count = $header['count'] ?? 0;
        $this->cutFrom = $header['cut_from'] ?? null;
        $this->joined = $header['joined'] ?? null;

        if ($header !== null && $size === $this->end) {
            return;
        }

        if ($size < $this->end) {
            // The file lost its tail, so its count is of lines that are gone.
            $this->head = max(self::HEADER_BYTES, min($this->head, $size));
            $this->end = $this->head;
            $this->count = 0;
        }

        // Of a batch with a header, the lines past the end are a copy.
        if (! $isBatch || $header === null || $size < $header['end']) {
            $this->countLinesPastTheEnd();
        }

        if ($this->writable) {
            Quietly::call(fn (): bool => ftruncate($this->handle, $this->end));

            $this->writeHeader();
        }
    }

    private function countLinesPastTheEnd(): void
    {
        fseek($this->handle, $this->end);

        $at = $this->end;

        while (is_string($piece = fgets($this->handle, self::CHUNK_BYTES))) {
            $at += mb_strlen($piece, '8bit');

            if (str_ends_with($piece, "\n")) {
                $this->end = $at;
                $this->count++;
            }
        }
    }

    /**
     * Take lines just written past the end into the file, or cut them off when
     * they are not all there.
     */
    private function accept(mixed $written, int $length, int $count): bool
    {
        [$end, $this->end] = [$this->end, $this->end + $length];
        $this->count += $count;

        if ($written === $length && $this->writeHeader()) {
            return true;
        }

        $this->end = $end;
        $this->count -= $count;

        Quietly::call(fn (): bool => ftruncate($this->handle, $this->end));

        return false;
    }

    private function writeHeader(): bool
    {
        $header = mb_str_pad((string) json_encode([
            'ranetrace_buffer' => self::VERSION,
            'generation' => $this->generation,
            'head' => $this->head,
            'end' => $this->end,
            'count' => $this->count,
            'cut_from' => $this->cutFrom,
            'joined' => $this->joined,
        ]), self::HEADER_BYTES - 1, encoding: '8bit')."\n";

        fseek($this->handle, 0);

        return Quietly::call(fn (): int|false => fwrite($this->handle, $header)) === self::HEADER_BYTES;
    }
}
