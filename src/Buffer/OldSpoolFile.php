<?php

declare(strict_types=1);

namespace Ranetrace\Php\Buffer;

use Generator;

/**
 * Reads the buffer file of the releases before {@see SpoolFile}: every envelope
 * of a type in one JSON array on one line. Such a file can be larger than the
 * memory a process may use, so it is read in chunks and handed out one item at
 * a time, as the JSON it was written in.
 *
 * Only strings and brackets are followed, which is enough to tell where an item
 * ends. Everything between the items is passed over, so a file that was damaged
 * still gives up the items that are whole. What goes on for longer than an item
 * can be is passed over as well, and is not kept in memory.
 *
 * @internal
 */
final class OldSpoolFile
{
    private const int CHUNK_BYTES = 262_144;

    /**
     * @param  resource  $handle
     * @return Generator<int, string>
     */
    public static function items(mixed $handle): Generator
    {
        $item = '';
        $isTooLong = false;
        $depth = 0;
        $inString = false;
        $escaped = false;

        while (is_string($chunk = fread($handle, self::CHUNK_BYTES)) && $chunk !== '') {
            $length = mb_strlen($chunk, '8bit');
            $start = 0;

            for ($at = 0; $at < $length; $at++) {
                if ($escaped) {
                    $escaped = false;

                    continue;
                }

                $at += strcspn($chunk, match (true) {
                    $inString => '"\\',
                    $depth === 0 => '{',
                    default => '"{}[]',
                }, $at);

                if ($at >= $length) {
                    break;
                }

                if ($inString) {
                    $escaped = $chunk[$at] === '\\';
                    $inString = $escaped;

                    continue;
                }

                if ($chunk[$at] === '"') {
                    $inString = true;

                    continue;
                }

                if ($chunk[$at] === '}' || $chunk[$at] === ']') {
                    $depth--;

                    if ($depth === 0) {
                        if (! $isTooLong) {
                            // A newline in valid JSON only ever stands between two
                            // tokens, and here it would end the line.
                            yield str_replace(["\r", "\n"], ' ', $item.mb_substr($chunk, $start, $at - $start + 1, '8bit'));
                        }

                        $item = '';
                        $isTooLong = false;
                    }

                    continue;
                }

                if ($depth === 0) {
                    $start = $at;
                }

                $depth++;
            }

            if ($depth > 0 && ! $isTooLong) {
                $item .= mb_substr($chunk, $start, null, '8bit');
                $isTooLong = mb_strlen($item, '8bit') > SpoolFile::MAX_LINE_BYTES;
                $item = $isTooLong ? '' : $item;
            }
        }
    }
}
