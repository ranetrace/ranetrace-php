<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

/**
 * The write half of the SDK's on-disk state: atomic JSON writes, the directory
 * they live in, and quiet deletes.
 *
 * Reading is deliberately not here. The buffer, the pause store and the worker
 * state each answer "file missing", "file empty" and "file is not the shape I
 * expect" differently: one discards and logs, one resolves to "not paused", one
 * returns an empty array. Folding those into a shared reader would force a
 * single policy on three call sites that need three, so each keeps its own.
 */
final class JsonFile
{
    /**
     * The mode the SDK asks for when it creates the buffer directory. Both
     * writers that can get there first, `ensureDirectory()` and the internal
     * log, use it, so the directory's mode does not depend on which one did.
     */
    public const int DIRECTORY_MODE = 0770;

    /**
     * Encode a value and write it atomically.
     *
     * False covers both halves: a value that cannot be encoded and a write that
     * did not land. Callers that need to tell the two apart encode themselves
     * and call `writeEncoded()`.
     */
    public static function write(string $file, mixed $data): bool
    {
        $encoded = json_encode($data);

        if (! is_string($encoded)) {
            return false;
        }

        return self::writeEncoded($file, $encoded);
    }

    /**
     * Write already-encoded contents atomically: a temp file in the same
     * directory, then `rename` over the target. `rename` within one filesystem
     * is atomic, so a concurrent reader sees either the whole old file or the
     * whole new one, never a half-written one. The temp file shares the target's
     * directory so the rename cannot cross a filesystem boundary, and carries a
     * random suffix so two concurrent writers cannot collide on it.
     *
     * A failed write leaves nothing behind: the temp file is removed on both
     * failure paths.
     */
    public static function writeEncoded(string $file, string $contents): bool
    {
        $temp = $file.'.'.bin2hex(random_bytes(6)).'.tmp';

        if (Quietly::call(static fn (): mixed => file_put_contents($temp, $contents)) === false) {
            self::delete($temp);

            return false;
        }

        if (Quietly::call(static fn (): bool => rename($temp, $file)) !== true) {
            self::delete($temp);

            return false;
        }

        return true;
    }

    /**
     * Create the directory when it is missing, and report whether it is there
     * afterwards.
     *
     * The directory is asked for as `DIRECTORY_MODE` and gets what the process
     * umask leaves of it: `0750` under the common `022`, `0700` under `077`.
     * The files in it get the umask's mode for a new file (`0644` under `022`),
     * so it is the directory that keeps the captured payloads, which can hold
     * request data, from other users. The spool is for one user: the web
     * process and the flush run as the same user. Nothing here forces a mode
     * against the umask.
     *
     * The result is read back with `is_dir` rather than taken from `mkdir`,
     * because a concurrent process creating the same directory first makes
     * `mkdir` fail on a directory that does exist.
     */
    public static function ensureDirectory(string $directory): bool
    {
        if (is_dir($directory)) {
            return true;
        }

        Quietly::call(static fn (): bool => mkdir($directory, self::DIRECTORY_MODE, true));

        return is_dir($directory);
    }

    /**
     * Remove a file, best effort, and report whether it is gone afterwards. One
     * that was not there counts as gone, one that cannot be deleted is left
     * where it is.
     */
    public static function delete(string $file): bool
    {
        if (Quietly::call(static fn (): bool => unlink($file)) === true) {
            return true;
        }

        clearstatcache(true, $file);

        return ! file_exists($file);
    }
}
