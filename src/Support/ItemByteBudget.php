<?php

declare(strict_types=1);

namespace Ranetrace\Php\Support;

use Ranetrace\Php\Errors\ErrorItemShedder;

/**
 * Holds one captured item to the per-item JSON byte budget, on its way to the
 * buffer.
 *
 * Ported from `ranetrace/ranetrace-laravel`
 * (`src/Jobs/BaseRanetraceJob::capItemBytes()`), where every capture path runs
 * through one base job. The budget, the per-field budget, the truncation suffix
 * and the drop decision are shared semantics and must not drift between the two
 * SDKs: the same oversize item has to be shrunk or dropped identically, or the
 * two produce different payloads for the same input and the difference surfaces
 * as a backend rejection rather than as a test failure here.
 *
 * Why the budget exists at all: the worker's batch trimmer always keeps at
 * least one item, because a single item cannot be split. So one item above the
 * budget is sent anyway, draws a 413, and takes the whole batch with it plus a
 * fifteen-minute pause of that type. Each capture path already caps its own
 * free-form fields, but a missing rule on any one of them should not be able to
 * poison a batch of up to a thousand items, so the budget is enforced here as
 * well.
 *
 * This SDK has no base job, and the four capture paths (errors, events, logs,
 * JavaScript relay) each hand their finished item to the buffer themselves, so
 * there is no single call site to hook. The policy therefore lives in this one
 * class and is applied at each of the four buffer handoffs, immediately before
 * `addItem()`. The buffer implementations stay generic on purpose: they are a
 * FIFO spool a host may swap out, and burying wire policy in one of them would
 * lose the policy with it.
 *
 * The handoff is also the right moment because values arriving here have
 * already been scrubbed, so cutting a string cannot expose a secret past a
 * redaction.
 */
final class ItemByteBudget
{
    /**
     * Per-item budget, JSON-encoded. Mirrors `client_item_policy.max_item_bytes`
     * in `contract/envelope.json`, which the contract suite asserts.
     */
    public const int MAX_ITEM_BYTES = 71_680; // 70 KB

    /**
     * Per-field budget, applied only to an item that is already over
     * {@see MAX_ITEM_BYTES}. Free-form strings are where the bulk always is, so
     * shrinking them keeps the item's structure, and its identifying fields,
     * intact.
     */
    public const int MAX_ITEM_FIELD_BYTES = 8_192; // 8 KB

    private const string FIELD_TRUNCATION_REASON = 'Field exceeded the per-item budget and was removed';

    /**
     * The error item's structured frame fields. The backend refuses a
     * `_truncated` marker inside them, so they are shed by
     * {@see ErrorItemShedder} and never handed to the generic per-field cut.
     *
     * @var list<string>
     */
    private const array ERROR_FRAME_FIELDS = ['frames', 'previous'];

    /**
     * The error item's throw-site source: the lines around the line that
     * threw, each ending in a newline but perhaps the last, as one string
     * that {@see ERROR_THROW_SITE_LINE_FIELD} points into. It holds the line a
     * reader looks at first, so {@see shrunkError()} keeps it whole while
     * shedding from the frames can pay for it, and otherwise cuts it to the
     * lines around that one.
     */
    private const string ERROR_THROW_SITE_FIELD = 'context';

    /**
     * The 1-based position of the line that threw within
     * {@see ERROR_THROW_SITE_FIELD}.
     */
    private const string ERROR_THROW_SITE_LINE_FIELD = 'highlight_line';

    public function __construct(private readonly Diagnostics $log) {}

    /**
     * Return the item as it should be buffered, or null when it must not be
     * buffered at all.
     *
     * Within budget the item is returned untouched, byte for byte. Over budget,
     * an error item is first shrunk by {@see shrunkError()}, which keeps as
     * much of the error as fits, and is returned when that makes it fit; its
     * strings, `frames` and `previous` are exempt from the cut below.
     * {@see shrunkError()} has cut every string it should, and a string cut
     * short of the field budget at a character boundary is over it with its
     * suffix, so a second cut would keep part of that suffix. Then oversize
     * strings of the other item types are cut to the per-field budget, and
     * oversize sub-arrays are replaced wholesale by
     * {@see PayloadSizer::capBytes()} (truncating a structure mid-way yields
     * invalid JSON).
     *
     * An item still over budget after both is dropped outright, and is NOT
     * replaced with a marker payload: the wire shape is an allow-list per type,
     * so a top-level marker key belongs to no type and the backend's strict
     * field matching would refuse the item anyway, out of the SDK's sight.
     * Dropping it here loses the same one item, and the internal log keeps
     * that loss visible. The nested `_truncated`
     * marker inside a free-shape field is a different thing and stays allowed;
     * `contract/envelope.json` records both rules.
     *
     * An item JSON cannot encode is over every budget, never zero bytes, so it
     * takes the same path, past both early returns of an error item: an
     * unencodable array field gets the `_truncated` marker from
     * {@see PayloadSizer::capBytes()}, and an item that still
     * cannot be encoded after that is dropped. Kept, it would fail the encode
     * of the buffer it is written to or of the batch it is sent in.
     *
     * @param  string  $type  Buffer type, for the diagnostics entry.
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>|null Null when the item is irreducibly over budget.
     */
    public function cap(string $type, array $payload): ?array
    {
        $bytes = PayloadSizer::encodedBytes($payload);

        if ($bytes !== null && $bytes <= self::MAX_ITEM_BYTES) {
            return $payload;
        }

        $encodable = $bytes !== null;
        $isError = $type === 'errors';

        if ($isError) {
            $payload = self::shrunkError($payload);

            if ($encodable && self::fits($payload)) {
                $this->log->warning('Captured item exceeded the per-item byte budget and was shrunk', [
                    'type' => $type,
                    'max_bytes' => self::MAX_ITEM_BYTES,
                ]);

                return $payload;
            }
        }

        foreach ($payload as $key => $value) {
            if ($isError && (is_string($value) || in_array($key, self::ERROR_FRAME_FIELDS, true))) {
                continue;
            }

            if (is_string($value)) {
                $payload[$key] = self::cutString($value);

                continue;
            }

            if (is_array($value)) {
                $payload[$key] = PayloadSizer::capBytes($value, self::MAX_ITEM_FIELD_BYTES, self::FIELD_TRUNCATION_REASON);
            }
        }

        $bytes = PayloadSizer::encodedBytes($payload);

        if ($bytes === null) {
            $this->log->warning('Captured item could not be encoded as JSON and was dropped', ['type' => $type]);

            return null;
        }

        if ($bytes > self::MAX_ITEM_BYTES) {
            $this->log->warning('Captured item exceeded the per-item byte budget and was dropped', [
                'type' => $type,
                'max_bytes' => self::MAX_ITEM_BYTES,
            ]);

            return null;
        }

        if (! $encodable) {
            $this->log->warning('Captured item could not be encoded as JSON and a field was removed', ['type' => $type]);

            return $payload;
        }

        $this->log->warning('Captured item exceeded the per-item byte budget and was shrunk', [
            'type' => $type,
            'max_bytes' => self::MAX_ITEM_BYTES,
        ]);

        return $payload;
    }

    /**
     * An over-budget error item after the steps that keep as much of it as
     * fits, tried in this order and stopped at the first that fits:
     *
     * 1. Its long text is cut: every top-level string over the per-field
     *    budget, the throw-site source apart. That is the message, and a
     *    trace made mostly of multibyte characters. The end of a long message
     *    is cheaper to lose than a frame.
     * 2. Frame sources, frames and previous exceptions are shed through
     *    {@see ErrorItemShedder}, with the throw-site source whole: it holds
     *    the line that threw, so a frame's source goes before it does.
     * 3. When that does not fit, the throw-site source is itself what is too
     *    large, and no shedding pays for it: eleven lines of 2,000 characters
     *    outside ASCII encode to about 130 KB. The shedding is undone, the
     *    throw-site source is cut to the whole lines around the line that
     *    threw that fit the per-field budget ({@see withThrowSiteCut()}), and
     *    only what then still has to go is shed.
     *
     * What comes back from the last step may still be over budget, because of
     * the item's array fields: the caller's generic cut handles those.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private static function shrunkError(array $payload): array
    {
        foreach ($payload as $key => $value) {
            if (is_string($value) && $key !== self::ERROR_THROW_SITE_FIELD) {
                $payload[$key] = self::cutString($value);
            }
        }

        if (self::fits($payload)) {
            return $payload;
        }

        $shed = ErrorItemShedder::shed($payload, self::MAX_ITEM_BYTES);
        $throwSite = $payload[self::ERROR_THROW_SITE_FIELD] ?? null;

        if (self::fits($shed) || ! is_string($throwSite) || mb_strlen($throwSite, '8bit') <= self::MAX_ITEM_FIELD_BYTES) {
            return $shed;
        }

        $payload = self::withThrowSiteCut($payload, $throwSite);

        return self::fits($payload) ? $payload : ErrorItemShedder::shed($payload, self::MAX_ITEM_BYTES);
    }

    /**
     * The error item with its throw-site source cut to the field budget.
     *
     * The backend splits the source into lines, shows the one the highlight
     * names as the line that threw, and numbers the first line
     * `line - highlight_line + 1`. A highlight outside the lines shows no
     * source at all. So the cut keeps whole lines around the line that threw:
     * one before and one after in turn while both sides have lines, each side
     * stopping at its first line that does not fit. The highlight moves up by
     * the lines dropped above it. The window takes no truncation suffix,
     * which would be shown as a line of source.
     *
     * The line that threw alone over the field budget is kept alone, cut,
     * with a highlight of 1. A highlight that is not the position of one of
     * the lines leaves no line to keep around: the source is cut from its end
     * and the highlight left as it is.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private static function withThrowSiteCut(array $payload, string $throwSite): array
    {
        $lines = self::linesOf($throwSite);
        $highlightLine = $payload[self::ERROR_THROW_SITE_LINE_FIELD] ?? null;

        if (! is_int($highlightLine) || $highlightLine < 1 || $highlightLine > count($lines)) {
            $payload[self::ERROR_THROW_SITE_FIELD] = self::cutString($throwSite);

            return $payload;
        }

        $first = $last = $highlightLine - 1;
        $bytes = mb_strlen($lines[$first], '8bit');

        if ($bytes > self::MAX_ITEM_FIELD_BYTES) {
            $payload[self::ERROR_THROW_SITE_FIELD] = self::cutString($lines[$first]);
            $payload[self::ERROR_THROW_SITE_LINE_FIELD] = 1;

            return $payload;
        }

        $growsBefore = $first > 0;
        $growsAfter = $last < count($lines) - 1;
        $beforesTurn = true;

        while ($growsBefore || $growsAfter) {
            if ($growsBefore && ($beforesTurn || ! $growsAfter)) {
                $lineBytes = mb_strlen($lines[$first - 1], '8bit');
                $growsBefore = $bytes + $lineBytes <= self::MAX_ITEM_FIELD_BYTES;

                if ($growsBefore) {
                    $first--;
                    $bytes += $lineBytes;
                    $growsBefore = $first > 0;
                }

                $beforesTurn = false;

                continue;
            }

            $lineBytes = mb_strlen($lines[$last + 1], '8bit');
            $growsAfter = $bytes + $lineBytes <= self::MAX_ITEM_FIELD_BYTES;

            if ($growsAfter) {
                $last++;
                $bytes += $lineBytes;
                $growsAfter = $last < count($lines) - 1;
            }

            $beforesTurn = true;
        }

        $payload[self::ERROR_THROW_SITE_FIELD] = implode('', array_slice($lines, $first, $last - $first + 1));
        $payload[self::ERROR_THROW_SITE_LINE_FIELD] = $highlightLine - $first;

        return $payload;
    }

    /**
     * The lines of a text, each with the newline that ends it.
     *
     * @return list<string>
     */
    private static function linesOf(string $text): array
    {
        $lines = explode("\n", $text);
        $lastLine = array_pop($lines);
        $lines = array_map(static fn (string $line): string => $line."\n", $lines);

        if ($lastLine !== '') {
            $lines[] = $lastLine;
        }

        return $lines;
    }

    /**
     * Whether the payload encodes as JSON and is within {@see MAX_ITEM_BYTES}.
     *
     * @param  array<string, mixed>  $payload
     */
    private static function fits(array $payload): bool
    {
        $bytes = PayloadSizer::encodedBytes($payload);

        return $bytes !== null && $bytes <= self::MAX_ITEM_BYTES;
    }

    /**
     * The string cut to {@see MAX_ITEM_FIELD_BYTES} bytes and suffixed when it
     * is longer, otherwise unchanged.
     */
    private static function cutString(string $value): string
    {
        if (mb_strlen($value, '8bit') <= self::MAX_ITEM_FIELD_BYTES) {
            return $value;
        }

        return mb_strcut($value, 0, self::MAX_ITEM_FIELD_BYTES, encoding: 'UTF-8').StringLimit::SUFFIX;
    }
}
